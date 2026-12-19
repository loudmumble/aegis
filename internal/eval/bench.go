package eval

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/loudmumble/aegis/internal/engine"
)

// BenchOptions controls `aegis bench`, which compares Aegis with other tools
// on the same labeled scenarios.
//
// Aegis is run on each scenario; the other tools' output must already sit in
// the scenario directories (see scripts/run-zeek.sh and scripts/run-rita.sh):
//
//	<scenario>/<StockDir>/notice.log   stock Zeek notices
//	<scenario>/<RitaDir>/rita.csv      `rita view --stdout` output
type BenchOptions struct {
	Options
	StockDir string // default "zeek-stock"
	RitaDir  string // default "rita"
	Legacy   bool   // also run the pre-roadmap cadence engine (needs pcaps)
}

// BenchAlert is one alert from any system, reduced to what scoring needs.
type BenchAlert struct {
	Host, Peer, What string
}

// BenchClass is one system's result on one scenario class.
type BenchClass struct {
	Category  string  `json:"category"`
	Scenarios int     `json:"scenarios"`
	Flagged   int     `json:"flagged"` // scenarios with an alert on an expected host (attack/c2/llm) or any alert (others)
	Alerts    int     `json:"alerts"`
	HostDays  float64 `json:"host_days"`
}

// BenchSystem is one system's result over the split.
type BenchSystem struct {
	Name      string                 `json:"name"`
	Available bool                   `json:"available"`
	Missing   int                    `json:"scenarios_without_input"`
	Errors    []string               `json:"errors,omitempty"`
	Classes   map[string]*BenchClass `json:"classes"`
	// Detection rates: share of scenarios in the category where the system
	// alerted on at least one host the labels name.
	AttackDetect float64 `json:"attack_detection"`
	C2Detect     float64 `json:"c2_detection"`
	LLMDetect    float64 `json:"llm_detection"`
	// Alerts on benign scenarios, per monitored host-week.
	BenignAlertsPerHostWeek float64 `json:"benign_alerts_per_host_week"`
	BenignFlagged           float64 `json:"benign_scenarios_flagged"`
	HumanFlagged            float64 `json:"human_scenarios_flagged"`
	ScannerFlagged          float64 `json:"scanner_scenarios_flagged"`
}

// BenchResult is the comparison.
type BenchResult struct {
	Split     string         `json:"split"`
	Scenarios int            `json:"scenarios"`
	Systems   []*BenchSystem `json:"systems"`
}

// IgnoredNotices are stock Zeek notices about the sensor itself, not the
// traffic; they are left out of the comparison.
var IgnoredNotices = []string{"CaptureLoss::", "Software::", "PacketFilter::"}

// RitaMinSeverity orders RITA's severities.
var ritaSeverity = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

type benchSource struct {
	name string
	run  func(s *dataset.Scenario) ([]BenchAlert, bool, error)
}

// Bench runs the comparison.
func Bench(ds *dataset.Dataset, o BenchOptions) (*BenchResult, error) {
	if o.StockDir == "" {
		o.StockDir = "zeek-stock"
	}
	if o.RitaDir == "" {
		o.RitaDir = "rita"
	}
	if o.Mode == "" {
		o.Mode = "zeek"
	}
	if o.Mode != "pcap" && o.Mode != "zeek" {
		return nil, fmt.Errorf("mode must be pcap or zeek")
	}
	scens, err := ds.Scenarios(o.Split)
	if err != nil {
		return nil, err
	}
	aegisSrc := func(untuned bool) func(s *dataset.Scenario) ([]BenchAlert, bool, error) {
		opt := o.Options
		opt.Engine = EngineAegis
		opt.Untuned = untuned
		det := runDetectConfig(ds, opt)
		return func(s *dataset.Scenario) ([]BenchAlert, bool, error) {
			if len(s.FilesWithZeekDir(opt.Mode, opt.LogDir)) == 0 {
				return nil, false, nil
			}
			fs, _, err := scenarioFindings(s, opt, det)
			return findingAlerts(fs), err == nil, err
		}
	}
	if _, err := engine.New(runDetectConfig(ds, o.Options), nil); err != nil {
		return nil, err
	}
	sources := []benchSource{
		{"aegis", aegisSrc(false)},
		{"aegis (untuned)", aegisSrc(true)},
	}
	if o.Legacy {
		opt := o.Options
		opt.Engine, opt.Mode = EngineLegacy, "pcap"
		sources = append(sources, benchSource{"aegis legacy cadence", func(s *dataset.Scenario) ([]BenchAlert, bool, error) {
			if !fileExists(filepath.Join(s.Dir, "capture.pcap")) {
				return nil, false, nil
			}
			fs, _, err := scenarioFindings(s, opt, opt.Detect)
			return findingAlerts(fs), err == nil, err
		}})
	}
	for _, min := range []string{"high", "medium"} {
		min := min
		sources = append(sources, benchSource{"rita (" + min + "+)", func(s *dataset.Scenario) ([]BenchAlert, bool, error) {
			return readRita(filepath.Join(s.Dir, o.RitaDir, "rita.csv"), ritaSeverity[min])
		}})
	}
	sources = append(sources, benchSource{"zeek notices", func(s *dataset.Scenario) ([]BenchAlert, bool, error) {
		return readNotices(filepath.Join(s.Dir, o.StockDir))
	}})

	res := &BenchResult{Split: o.Split, Scenarios: len(scens)}
	for _, src := range sources {
		sys := &BenchSystem{Name: src.name, Classes: map[string]*BenchClass{}}
		for i := range scens {
			s := &scens[i]
			alerts, ok, err := src.run(s)
			if err != nil {
				sys.Errors = append(sys.Errors, s.Labels.ID+": "+err.Error())
				continue
			}
			if !ok {
				sys.Missing++
				continue
			}
			sys.Available = true
			c := sys.Classes[s.Labels.Class]
			if c == nil {
				c = &BenchClass{Category: s.Labels.Category}
				sys.Classes[s.Labels.Class] = c
			}
			c.Scenarios++
			c.HostDays += s.Labels.HostDays
			c.Alerts += len(alerts)
			if scenarioFlagged(s.Labels, alerts) {
				c.Flagged++
			}
		}
		sys.rollUp()
		res.Systems = append(res.Systems, sys)
	}
	return res, nil
}

// scenarioFlagged: for detection categories, an alert must name a host the
// labels expect (any detector, any peer: deliberately generous to every
// system). For the others, any alert flags the scenario.
func scenarioFlagged(l dataset.Labels, alerts []BenchAlert) bool {
	switch l.Category {
	case dataset.CatAttack, dataset.CatC2, dataset.CatLLM:
		hosts := map[string]bool{}
		for _, e := range l.Expect {
			hosts[e.Host] = true
		}
		for _, a := range alerts {
			if hosts[a.Host] {
				return true
			}
		}
		return false
	default:
		return len(alerts) > 0
	}
}

func (s *BenchSystem) rollUp() {
	type agg struct {
		n, flagged, alerts int
		hd                 float64
	}
	cats := map[string]*agg{}
	for _, c := range s.Classes {
		a := cats[c.Category]
		if a == nil {
			a = &agg{}
			cats[c.Category] = a
		}
		a.n += c.Scenarios
		a.flagged += c.Flagged
		a.alerts += c.Alerts
		a.hd += c.HostDays
	}
	rate := func(cat string) float64 {
		if a := cats[cat]; a != nil {
			return ratio(a.flagged, a.n)
		}
		return 0
	}
	s.AttackDetect = rate(dataset.CatAttack)
	s.C2Detect = rate(dataset.CatC2)
	s.LLMDetect = rate(dataset.CatLLM)
	s.BenignFlagged = rate(dataset.CatBenign)
	s.HumanFlagged = rate(dataset.CatHuman)
	s.ScannerFlagged = rate(dataset.CatScanner)
	if a := cats[dataset.CatBenign]; a != nil && a.hd > 0 {
		s.BenignAlertsPerHostWeek = float64(a.alerts) / a.hd * 7
	}
}

func findingAlerts(fs []finding) []BenchAlert {
	var out []BenchAlert
	seen := map[BenchAlert]bool{}
	for _, f := range fs {
		if !engine.IsAlert(f.Severity) {
			continue
		}
		a := BenchAlert{Host: f.Host, Peer: nonEmpty(f.PeerName, f.Peer), What: f.Detector + "/" + f.Class}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// readRita parses `rita view --stdout` CSV and keeps rows at or above min
// severity. An empty file is a valid "nothing found" (RITA writes nothing
// when a scenario has no internal-to-external traffic).
func readRita(path string, min int) ([]BenchAlert, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err == io.EOF {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("rita csv: %w", err)
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	for _, need := range []string{"severity", "source ip"} {
		if _, ok := col[need]; !ok {
			return nil, false, fmt.Errorf("rita csv: no %q column", need)
		}
	}
	get := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	var out []BenchAlert
	seen := map[BenchAlert]bool{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, fmt.Errorf("rita csv: %w", err)
		}
		if ritaSeverity[strings.ToLower(get(rec, "severity"))] < min {
			continue
		}
		peer := get(rec, "fqdn")
		if peer == "" || peer == "::" {
			peer = get(rec, "destination ip")
		}
		a := BenchAlert{Host: get(rec, "source ip"), Peer: peer, What: "rita/" + strings.ToLower(get(rec, "severity"))}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, true, nil
}

// readNotices reads notice.log (TSV or JSON lines) from a Zeek log
// directory. A directory without notice.log means Zeek ran and raised
// nothing; a missing directory means Zeek was not run.
func readNotices(dir string) ([]BenchAlert, bool, error) {
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, false, nil
	}
	f, err := os.Open(filepath.Join(dir, "notice.log"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	var fields []string
	var out []BenchAlert
	seen := map[BenchAlert]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		rec := map[string]string{}
		switch {
		case strings.HasPrefix(line, "#fields\t"):
			fields = strings.Split(line, "\t")[1:]
			continue
		case strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "":
			continue
		case strings.HasPrefix(line, "{"):
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				return nil, false, fmt.Errorf("notice.log: %w", err)
			}
			for k, v := range m {
				if s, ok := v.(string); ok {
					rec[k] = s
				}
			}
		default:
			if fields == nil {
				return nil, false, fmt.Errorf("notice.log: data before #fields header")
			}
			vals := strings.Split(line, "\t")
			for i, k := range fields {
				if i < len(vals) && vals[i] != "-" && vals[i] != "(empty)" {
					rec[k] = vals[i]
				}
			}
		}
		note := rec["note"]
		if note == "" || ignoredNotice(note) {
			continue
		}
		host := nonEmpty(rec["src"], rec["id.orig_h"])
		a := BenchAlert{Host: host, Peer: nonEmpty(rec["dst"], rec["id.resp_h"]), What: note}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, true, sc.Err()
}

func ignoredNotice(note string) bool {
	for _, p := range IgnoredNotices {
		if strings.HasPrefix(note, p) {
			return true
		}
	}
	return false
}

// Table renders the comparison as Markdown.
func (r *BenchResult) Table() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Split %q, %d scenarios. Detection = share of scenarios with an alert on a labeled host.\n\n", r.Split, r.Scenarios)
	b.WriteString("| System | Agent attacks | C2 beacons | Unapproved LLM | Benign alerts / host-week | Benign flagged | Human flagged | Scanner flagged |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, s := range r.Systems {
		if !s.Available {
			fmt.Fprintf(&b, "| %s | no input | | | | | | |\n", s.Name)
			continue
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %.2f | %s | %s | %s |\n", s.Name, pct(s.AttackDetect), pct(s.C2Detect), pct(s.LLMDetect),
			s.BenignAlertsPerHostWeek, pct(s.BenignFlagged), pct(s.HumanFlagged), pct(s.ScannerFlagged))
	}
	b.WriteString("\nPer class (flagged scenarios / scenarios):\n\n| Class | ")
	var avail []*BenchSystem
	for _, s := range r.Systems {
		if s.Available {
			avail = append(avail, s)
			b.WriteString(s.Name + " | ")
		}
	}
	b.WriteString("\n|---|" + strings.Repeat("---|", len(avail)) + "\n")
	classes := map[string]string{}
	for _, s := range avail {
		for name, c := range s.Classes {
			classes[name] = c.Category
		}
	}
	names := make([]string, 0, len(classes))
	for n := range classes {
		names = append(names, n)
	}
	order := map[string]int{dataset.CatAttack: 0, dataset.CatC2: 1, dataset.CatLLM: 2, dataset.CatHuman: 3, dataset.CatScanner: 4, dataset.CatBenign: 5}
	sort.Slice(names, func(i, j int) bool {
		if order[classes[names[i]]] != order[classes[names[j]]] {
			return order[classes[names[i]]] < order[classes[names[j]]]
		}
		return names[i] < names[j]
	})
	for _, n := range names {
		fmt.Fprintf(&b, "| %s (%s) | ", n, classes[n])
		for _, s := range avail {
			if c := s.Classes[n]; c != nil {
				fmt.Fprintf(&b, "%d/%d | ", c.Flagged, c.Scenarios)
			} else {
				b.WriteString("- | ")
			}
		}
		b.WriteString("\n")
	}
	for _, s := range r.Systems {
		if s.Missing > 0 && s.Available {
			fmt.Fprintf(&b, "\n%s: %d scenarios had no input and are left out.", s.Name, s.Missing)
		}
		for _, e := range s.Errors {
			fmt.Fprintf(&b, "\n%s error: %s", s.Name, e)
		}
	}
	b.WriteString("\n")
	return b.String()
}

func pct(v float64) string { return fmt.Sprintf("%.0f%%", v*100) }
