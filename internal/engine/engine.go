package engine

import (
	"fmt"
	"sort"
	"strconv"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/events"
)

// Engine runs the detectors. Create it once with New and reuse it.
type Engine struct {
	Cfg         config.DetectConfig
	Internal    *netSet
	Allow       *Allowlist
	Providers   *ProviderCatalog
	Inventory   *Inventory
	JA4         JA4List
	Tagger      *Tagger
	Calibration Calibration
	Store       Store
}

// New builds an engine from config, loading the inventory, allowlist,
// provider and calibration files it names. store may be nil (in-memory,
// single run).
func New(cfg config.DetectConfig, store Store) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	e := &Engine{Cfg: cfg, Tagger: NewTagger(cfg.Tagging), Store: store}
	var err error
	if e.Internal, err = newNetSet(cfg.InternalNets); err != nil {
		return nil, err
	}
	if e.Allow, err = NewAllowlist(cfg.Allowlist); err != nil {
		return nil, err
	}
	if e.Providers, err = NewProviderCatalog(cfg.Egress.ProvidersFile, cfg.Egress.ProviderCIDRsFile); err != nil {
		return nil, err
	}
	if e.Inventory, err = LoadInventory(cfg.Egress.InventoryFile); err != nil {
		return nil, err
	}
	if e.JA4, err = LoadJA4List(cfg.Egress.JA4File); err != nil {
		return nil, err
	}
	if e.Calibration, err = LoadCalibration(cfg.CalibrationFile); err != nil {
		return nil, err
	}
	if e.Store == nil {
		e.Store = NewMemStore()
	}
	return e, nil
}

// Report is the outcome of one engine run.
type Report struct {
	Findings []Finding `json:"findings"`
	// Candidates are every scored entity, including those below threshold
	// (used by `aegis calibrate`). Not serialized by default.
	Candidates []Candidate    `json:"-"`
	Tags       map[string]int `json:"flow_tags"`
	Suppressed map[string]int `json:"suppressed"`
	Counts     map[string]int `json:"input_records"`
	// NewKeys lists findings that are new or more severe than what the
	// store already held (used by watch mode to alert only once).
	NewKeys map[string]bool `json:"-"`
}

// Candidate is one scored entity, whether or not it produced a finding.
type Candidate struct {
	Detector string
	Class    string
	Host     string
	Peer     string
	PeerName string
	Score    float64
	Fired    bool
}

// Alerts returns findings at low severity or above.
func (r *Report) Alerts() []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if IsAlert(f.Severity) {
			out = append(out, f)
		}
	}
	return out
}

// ctx holds per-run indexes over the evidence.
type ctx struct {
	set     *events.Set
	tags    []string          // per Conn index
	uidName map[string]string // uid → SNI or HTTP host
	uidJA4  map[string]string
	// dnsAnswers: client → answered address → names (with time)
	dnsAnswers map[string]map[string][]dnsHit
}

type dnsHit struct {
	name string
	ts   float64
}

func (e *Engine) buildCtx(set *events.Set) *ctx {
	c := &ctx{set: set, uidName: map[string]string{}, uidJA4: map[string]string{}, dnsAnswers: map[string]map[string][]dnsHit{}}
	c.tags = make([]string, len(set.Conns))
	for i := range set.Conns {
		c.tags[i] = e.Tagger.Tag(&set.Conns[i])
	}
	for _, t := range set.TLS {
		if t.UID != "" && t.SNI != "" {
			c.uidName[t.UID] = t.SNI
		}
		if t.UID != "" && t.JA4 != "" {
			c.uidJA4[t.UID] = t.JA4
		}
	}
	for _, h := range set.HTTP {
		if h.UID != "" && h.Host != "" {
			if _, ok := c.uidName[h.UID]; !ok {
				c.uidName[h.UID] = stripPort(h.Host)
			}
		}
	}
	for _, d := range set.DNS {
		m := c.dnsAnswers[d.OrigH]
		if m == nil {
			m = map[string][]dnsHit{}
			c.dnsAnswers[d.OrigH] = m
		}
		for _, a := range d.Answers {
			m[a] = append(m[a], dnsHit{name: d.Query, ts: d.TS})
		}
	}
	return c
}

// resolvedName returns the name a client resolved to addr within the
// preceding 24 hours of ts.
func (c *ctx) resolvedName(client, addr string, ts float64) string {
	hits := c.dnsAnswers[client][addr]
	best := ""
	bestTS := 0.0
	for _, h := range hits {
		if h.ts <= ts+1 && ts-h.ts <= 86400 && h.ts >= bestTS {
			best, bestTS = h.name, h.ts
		}
	}
	return best
}

func stripPort(h string) string {
	for i := len(h) - 1; i >= 0; i-- {
		if h[i] == ':' {
			if _, err := strconv.Atoi(h[i+1:]); err == nil && h[0] != '[' {
				return h[:i]
			}
			break
		}
		if h[i] < '0' || h[i] > '9' {
			break
		}
	}
	return h
}

// Run runs every enabled detector over set.
func (e *Engine) Run(set *events.Set) (*Report, error) {
	set.Sort()
	set.AttachSeries()
	c := e.buildCtx(set)
	rep := &Report{Tags: map[string]int{}, Suppressed: map[string]int{}, Counts: set.Counts(), NewKeys: map[string]bool{}}
	for _, t := range c.tags {
		if t != TagNone {
			rep.Tags[t]++
		}
	}
	var findings []Finding
	if e.Cfg.Egress.Enabled {
		findings = append(findings, e.detectEgress(c, rep)...)
	}
	if e.Cfg.Operator.Enabled {
		findings = append(findings, e.detectOperator(c, rep)...)
	}
	if e.Cfg.Beacon.Enabled {
		fs, err := e.detectBeacons(c, rep)
		if err != nil {
			return nil, err
		}
		findings = append(findings, fs...)
	}
	for i := range findings {
		e.applyCalibration(&findings[i])
		findings[i].finalize()
	}
	if e.Cfg.Correlation.Enabled {
		corr, err := e.correlate(findings)
		if err != nil {
			return nil, err
		}
		findings = append(findings, corr...)
	}
	for i := range findings {
		addTriage(&findings[i], e)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if findings[i].Confidence != findings[j].Confidence {
			return findings[i].Confidence > findings[j].Confidence
		}
		return findings[i].ID < findings[j].ID
	})
	fresh, err := e.Store.SaveFindings(findings)
	if err != nil {
		return nil, fmt.Errorf("saving findings: %w", err)
	}
	for _, k := range fresh {
		rep.NewKeys[k] = true
	}
	rep.Findings = findings
	return rep, nil
}

func (e *Engine) singleSeverity() string { return e.Cfg.Correlation.SingleSignalSeverity }
