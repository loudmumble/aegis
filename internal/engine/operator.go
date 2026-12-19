package engine

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/loudmumble/aegis/internal/events"
)

// Operator-behavior classes.
const (
	ClassAgent      = "agent"
	ClassScanner    = "scanner"
	ClassHuman      = "human"
	ClassAutomation = "automation"
	ClassBruteForce = "ssh_bruteforce"
)

// scannerUA matches user agents of common scanners and fuzzers.
var scannerUA = regexp.MustCompile(`(?i)(nikto|sqlmap|gobuster|dirbuster|dirb/|ffuf|wfuzz|nuclei|masscan|zgrab|nmap|acunetix|nessus|openvas|feroxbuster|whatweb|wpscan|hydra|arachni|skipfish|w3af|qualys|netsparker|zap/|owasp zap|jaeles|katana|httpx - open-source)`)

var (
	numSeg   = regexp.MustCompile(`^\d+$`)
	idSeg    = regexp.MustCompile(`^(?i:[0-9a-f]{16,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	assetExt = regexp.MustCompile(`(?i)\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp)(\?|$)`)
)

// template normalizes a request to its "shape": numeric and ID path
// segments become placeholders and query values are dropped.
func template(method, uri string) (tmpl string, ids []int64) {
	path, query := uri, ""
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		path, query = uri[:i], uri[i+1:]
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		switch {
		case numSeg.MatchString(s):
			if v, err := strconv.ParseInt(s, 10, 64); err == nil {
				ids = append(ids, v)
			}
			segs[i] = "{n}"
		case idSeg.MatchString(s):
			segs[i] = "{id}"
		}
	}
	tmpl = method + " " + strings.Join(segs, "/")
	if query != "" {
		var names []string
		for _, kv := range strings.Split(query, "&") {
			name := kv
			if j := strings.IndexByte(kv, '='); j >= 0 {
				name = kv[:j]
				if v := kv[j+1:]; numSeg.MatchString(v) {
					if n, err := strconv.ParseInt(v, 10, 64); err == nil {
						ids = append(ids, n)
					}
				}
			}
			names = append(names, name)
		}
		sort.Strings(names)
		tmpl += "?" + strings.Join(names, "&")
	}
	return tmpl, ids
}

// HTTPSessionFeatures are the measurements behind an operator verdict.
type HTTPSessionFeatures struct {
	Requests        int
	Span            float64
	MedianGap       float64 // between raw requests, seconds
	MedianAction    float64 // between action bursts, seconds
	P95Action       float64
	Rests           int
	RestFrac        float64
	ReqRate         float64
	NotFoundFrac    float64
	ErrorFrac       float64
	UniqueRatio     float64
	Templates       int
	VariantFrac     float64
	EnumFrac        float64
	RetryFrac       float64
	AssetFrac       float64
	ScannerUA       string
	Tempo           float64
	Adapt           float64
	Diversity       float64
	AgentScore      float64
	ScannerScore    float64
	Classification  string
	ActionsAnalyzed int
}

func (f HTTPSessionFeatures) metrics() map[string]float64 {
	return map[string]float64{
		"requests": float64(f.Requests), "span_s": round3(f.Span), "median_gap_s": round3(f.MedianGap),
		"median_action_gap_s": round3(f.MedianAction), "p95_action_gap_s": round3(f.P95Action), "rests": float64(f.Rests),
		"request_rate": round3(f.ReqRate), "not_found_frac": round3(f.NotFoundFrac), "error_frac": round3(f.ErrorFrac),
		"unique_ratio": round3(f.UniqueRatio), "templates": float64(f.Templates), "variant_frac": round3(f.VariantFrac),
		"enumeration_frac": round3(f.EnumFrac), "retry_after_error_frac": round3(f.RetryFrac), "asset_frac": round3(f.AssetFrac),
		"tempo_score": round3(f.Tempo), "adaptivity_score": round3(f.Adapt), "diversity_score": round3(f.Diversity),
		"agent_score": round3(f.AgentScore), "scanner_score": round3(f.ScannerScore),
	}
}

// tempoScore rates how agent-like the pacing of actions is: sustained,
// short gaps with no human rests. A jittered agent (slower, but with a
// bounded, non-heavy-tailed gap distribution and no rests) scores 0.7.
func tempoScore(medAction, p95Action float64, rests int, restFrac float64) float64 {
	switch {
	case medAction <= 12 && rests == 0:
		return 1.0
	case medAction <= 12 && restFrac <= 0.02:
		return 0.7
	case medAction <= 45 && rests == 0 && medAction > 0 && p95Action/medAction <= 3:
		return 0.7
	}
	return 0
}

// AnalyzeHTTPSession computes features and a verdict for one source→target
// session of HTTP requests (sorted by time).
func AnalyzeHTTPSession(reqs []events.HTTP, restSeconds float64) HTTPSessionFeatures {
	var f HTTPSessionFeatures
	f.Requests = len(reqs)
	if len(reqs) < 2 {
		return f
	}
	ts := make([]float64, len(reqs))
	for i, r := range reqs {
		ts[i] = r.TS
	}
	f.Span = ts[len(ts)-1] - ts[0]
	gaps := diffs(ts)
	f.MedianGap = median(gaps)
	if f.Span > 0 {
		f.ReqRate = float64(len(reqs)) / f.Span
	}
	// Action bursts: requests closer than 0.25 s belong to one action.
	var actionStarts []float64
	for i, t := range ts {
		if i == 0 || t-ts[i-1] >= 0.25 {
			actionStarts = append(actionStarts, t)
		}
	}
	ag := diffs(actionStarts)
	f.ActionsAnalyzed = len(actionStarts)
	if len(ag) > 0 {
		f.MedianAction = median(ag)
		f.P95Action = quantile(ag, 0.95)
		for _, g := range ag {
			if g > restSeconds {
				f.Rests++
			}
		}
		f.RestFrac = float64(f.Rests) / float64(len(ag))
	}

	concretes := map[string]bool{}
	byTmpl := map[string]map[string]bool{}
	tmplIDs := map[string][]int64{}
	tmplOf := make([]string, len(reqs))
	concOf := make([]string, len(reqs))
	notFound, errs, assets := 0, 0, 0
	for i, r := range reqs {
		if f.ScannerUA == "" && scannerUA.MatchString(r.UserAgent) {
			f.ScannerUA = scannerUA.FindString(r.UserAgent)
		}
		tmpl, ids := template(r.Method, r.URI)
		conc := r.Method + " " + r.URI + "#" + strconv.FormatInt(r.ReqLen, 10)
		tmplOf[i], concOf[i] = tmpl, conc
		concretes[conc] = true
		if byTmpl[tmpl] == nil {
			byTmpl[tmpl] = map[string]bool{}
		}
		byTmpl[tmpl][conc] = true
		if len(ids) > 0 {
			tmplIDs[tmpl] = append(tmplIDs[tmpl], ids[len(ids)-1])
		}
		if r.Status == 404 {
			notFound++
		}
		if r.Status >= 400 {
			errs++
		}
		if assetExt.MatchString(r.URI) {
			assets++
		}
	}
	n := float64(len(reqs))
	f.NotFoundFrac = float64(notFound) / n
	f.ErrorFrac = float64(errs) / n
	f.AssetFrac = float64(assets) / n
	f.UniqueRatio = float64(len(concretes)) / n
	f.Templates = len(byTmpl)

	// Variants: requests in templates with ≥3 distinct concrete forms whose
	// differences are not just sequential IDs.
	enumReq := 0
	for tmpl, ids := range tmplIDs {
		enumReq += sequentialRunMembers(ids)
		_ = tmpl
	}
	variantReq := 0
	for tmpl, set := range byTmpl {
		if len(set) >= 3 && len(tmplIDs[tmpl]) < len(set)/2 {
			for i := range reqs {
				if tmplOf[i] == tmpl {
					variantReq++
				}
			}
		}
	}
	f.VariantFrac = float64(variantReq) / n
	f.EnumFrac = float64(enumReq) / n

	// Hypothesis-then-retry: an error answered within the next 5 requests by
	// a different request of the same shape.
	retries := 0
	for i, r := range reqs {
		if r.Status < 400 {
			continue
		}
		for j := i + 1; j < len(reqs) && j <= i+5; j++ {
			if tmplOf[j] == tmplOf[i] && concOf[j] != concOf[i] {
				retries++
				break
			}
		}
	}
	if errs >= 3 {
		f.RetryFrac = float64(retries) / float64(errs)
	}

	f.Tempo = tempoScore(f.MedianAction, f.P95Action, f.Rests, f.RestFrac)
	f.Adapt = clamp01(f.RetryFrac*0.6 + f.VariantFrac + f.EnumFrac*1.5)
	f.Diversity = clamp01(float64(f.Templates) / 15)
	f.AgentScore = f.Tempo * (0.3 + 0.7*f.Adapt) * f.Diversity * (1 - 0.6*f.AssetFrac)

	// Machine speed: most requests come back to back, and either the whole
	// session is fast or it holds a long fast burst of mostly misses (a
	// scanner that slows down later). Page loads with assets also have short
	// median gaps, but neither a high overall rate nor many 404s.
	fast := 0
	for _, g := range gaps {
		if g < 0.15 {
			fast++
		}
	}
	machineSpeed := f.MedianGap < 0.15 && (f.ReqRate >= 4 || (fast >= 100 && f.NotFoundFrac >= 0.3))
	switch {
	case f.ScannerUA != "":
		f.ScannerScore = 1
	case machineSpeed:
		f.ScannerScore = 0.5
		if f.NotFoundFrac >= 0.4 {
			f.ScannerScore += 0.25
		}
		if f.UniqueRatio >= 0.8 {
			f.ScannerScore += 0.25
		}
	}
	switch {
	case f.ScannerScore >= 0.5:
		f.Classification = ClassScanner
	case f.Tempo == 0:
		f.Classification = ClassHuman
	default:
		f.Classification = ClassAutomation // refined by the caller's threshold
	}
	return f
}

// sequentialRunMembers counts IDs that are part of an ascending run of
// consecutive values (step 1) of length ≥ 4, in request order.
func sequentialRunMembers(ids []int64) int {
	total, run := 0, 1
	for i := 1; i <= len(ids); i++ {
		if i < len(ids) && ids[i] == ids[i-1]+1 {
			run++
			continue
		}
		if run >= 4 {
			total += run
		}
		run = 1
	}
	return total
}

// SSHSessionFeatures describe an interactive SSH session from packet timing.
type SSHSessionFeatures struct {
	ClientPkts     int
	TypingFrac     float64
	Commands       int
	MedianCmdGap   float64
	P95CmdGap      float64
	Rests          int
	Span           float64
	Tempo          float64
	AgentScore     float64
	Classification string
}

// AnalyzeSSHTiming analyzes the client→server packet timing of one SSH
// connection: people type (runs of small packets 30–600 ms apart, echoed by
// the server), while agents and scripts send whole commands at once.
func AnalyzeSSHTiming(pkts []events.Pkt, restSeconds float64) SSHSessionFeatures {
	var f SSHSessionFeatures
	var client []events.Pkt
	for _, p := range pkts {
		if p.Dir > 0 {
			client = append(client, p)
		}
	}
	// Skip the key exchange and authentication packets.
	if len(client) > 8 {
		client = client[8:]
	} else {
		return f
	}
	f.ClientPkts = len(client)
	if len(client) < 5 {
		return f
	}
	inRun := make([]bool, len(client))
	for i := 1; i < len(client); i++ {
		g := client[i].T - client[i-1].T
		if g >= 0.03 && g <= 0.6 && client[i].Len <= 96 && client[i-1].Len <= 96 {
			inRun[i], inRun[i-1] = true, true
		}
	}
	typing := 0
	for _, r := range inRun {
		if r {
			typing++
		}
	}
	f.TypingFrac = float64(typing) / float64(len(client))
	// A command starts at a client packet that is not a keystroke and
	// follows at least 100 ms of client silence (multi-segment commands
	// arrive back to back).
	var starts []float64
	for i, p := range client {
		if inRun[i] {
			continue
		}
		if i == 0 || p.T-client[i-1].T >= 0.1 {
			starts = append(starts, p.T)
		}
	}
	f.Commands = len(starts)
	f.Span = client[len(client)-1].T - client[0].T
	g := diffs(starts)
	if len(g) > 0 {
		f.MedianCmdGap = median(g)
		f.P95CmdGap = quantile(g, 0.95)
		for _, v := range g {
			if v > restSeconds {
				f.Rests++
			}
		}
	}
	restFrac := 0.0
	if len(g) > 0 {
		restFrac = float64(f.Rests) / float64(len(g))
	}
	f.Tempo = tempoScore(f.MedianCmdGap, f.P95CmdGap, f.Rests, restFrac)
	volume := clamp01(float64(f.Commands) / 30)
	f.AgentScore = (1 - f.TypingFrac) * f.Tempo * volume
	switch {
	case f.TypingFrac >= 0.4:
		f.Classification = ClassHuman
	case f.MedianCmdGap > 0 && f.MedianCmdGap < 1.0:
		f.Classification = ClassAutomation
	case f.Tempo == 0:
		f.Classification = ClassHuman
	default:
		f.Classification = ClassAutomation
	}
	return f
}

type opKey struct{ src, dst string }

func (e *Engine) detectOperator(c *ctx, rep *Report) []Finding {
	cfg := e.Cfg.Operator
	var out []Finding

	// HTTP sessions per source → target.
	byPair := map[opKey][]events.HTTP{}
	for _, h := range c.set.HTTP {
		dst := h.RespH
		if dst == "" {
			dst = stripPort(h.Host)
		}
		if e.Allow.Host(h.OrigH) || e.Allow.Host(dst) {
			continue
		}
		byPair[opKey{h.OrigH, dst}] = append(byPair[opKey{h.OrigH, dst}], h)
	}
	keys := make([]opKey, 0, len(byPair))
	for k := range byPair {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].src != keys[j].src {
			return keys[i].src < keys[j].src
		}
		return keys[i].dst < keys[j].dst
	})
	for _, k := range keys {
		for _, sess := range splitSessions(byPair[k], cfg.SessionGapSeconds) {
			if len(sess) < cfg.MinRequests || sess[len(sess)-1].TS-sess[0].TS < cfg.MinSpanSeconds {
				continue
			}
			feat := AnalyzeHTTPSession(sess, cfg.RestSeconds)
			if feat.Classification != ClassScanner && feat.AgentScore >= cfg.Threshold {
				feat.Classification = ClassAgent
			}
			rep.Candidates = append(rep.Candidates, Candidate{Detector: DetOperator, Class: ClassAgent, Host: k.src, Peer: k.dst,
				Score: feat.AgentScore, Fired: feat.Classification == ClassAgent})
			switch feat.Classification {
			case ClassAgent:
				out = append(out, e.httpAgentFinding(k, sess, feat))
			case ClassScanner:
				out = append(out, e.scannerFinding(k, sess, feat))
			}
		}
	}

	// SSH keystroke timing (pcap input).
	for i := range c.set.Conns {
		cn := &c.set.Conns[i]
		if len(cn.Pkts) == 0 || cn.Proto != "tcp" || (cn.RespP != 22 && cn.Service != "ssh") {
			continue
		}
		if e.Allow.Host(cn.OrigH) || e.Allow.Host(cn.RespH) {
			continue
		}
		feat := AnalyzeSSHTiming(cn.Pkts, cfg.RestSeconds)
		if feat.Commands < cfg.MinRequests/3 || feat.Span < cfg.MinSpanSeconds*0.3 {
			continue
		}
		fired := feat.Classification != ClassHuman && feat.AgentScore >= cfg.Threshold && feat.MedianCmdGap >= 1.0
		rep.Candidates = append(rep.Candidates, Candidate{Detector: DetOperator, Class: ClassAgent, Host: cn.OrigH, Peer: cn.RespH, Score: feat.AgentScore, Fired: fired})
		if fired {
			out = append(out, e.sshAgentFinding(cn, feat))
		}
	}

	// SSH password guessing (auth logs and Zeek ssh.log): scripted, not agentic.
	type bf struct {
		fails     int
		ts        []float64
		success   bool
		firstLast [2]float64
	}
	brute := map[opKey]*bf{}
	add := func(src, dst string, ts float64, ok bool, n int) {
		b := brute[opKey{src, dst}]
		if b == nil {
			b = &bf{firstLast: [2]float64{ts, ts}}
			brute[opKey{src, dst}] = b
		}
		if ok {
			b.success = true
		} else {
			b.fails += n
			b.ts = append(b.ts, ts)
		}
		b.firstLast[0] = math.Min(b.firstLast[0], ts)
		b.firstLast[1] = math.Max(b.firstLast[1], ts)
	}
	for _, a := range c.set.Auth {
		add(a.SrcIP, a.Host, a.TS, a.Success, 1)
	}
	for _, s := range c.set.SSH {
		if s.AuthSuccess != nil && !*s.AuthSuccess {
			add(s.OrigH, s.RespH, s.TS, false, maxInt(s.AuthAttempts, 1))
		} else if s.AuthSuccess != nil {
			add(s.OrigH, s.RespH, s.TS, true, 0)
		}
	}
	bkeys := make([]opKey, 0, len(brute))
	for k := range brute {
		bkeys = append(bkeys, k)
	}
	sort.Slice(bkeys, func(i, j int) bool { return bkeys[i].src+bkeys[i].dst < bkeys[j].src+bkeys[j].dst })
	for _, k := range bkeys {
		b := brute[k]
		if b.fails < 10 || e.Allow.Host(k.src) {
			continue
		}
		sort.Float64s(b.ts)
		if median(diffs(b.ts)) > 10 {
			continue
		}
		f := Finding{Detector: DetOperator, Class: ClassBruteForce, RuleID: "AEGIS-O03", Severity: "info", Score: 0.5,
			Host: k.src, Peer: k.dst, FirstSeen: b.firstLast[0], LastSeen: b.firstLast[1],
			Title:    "Scripted SSH password guessing (not agent-driven)",
			Summary:  fmt.Sprintf("%s failed %d SSH logins on %s at machine speed%s.", k.src, b.fails, k.dst, map[bool]string{true: ", then logged in", false: ""}[b.success]),
			Evidence: []string{fmt.Sprintf("%d failed logins, median %.2fs apart", b.fails, median(diffs(b.ts)))},
			Metrics:  map[string]float64{"failures": float64(b.fails)}, MITRE: []string{"T1110.001"}, Tags: []string{"ssh", "bruteforce"}}
		if b.success {
			f.Severity = "low"
			f.Title = "SSH password guessing followed by a successful login"
		}
		out = append(out, f)
	}
	return out
}

func splitSessions(reqs []events.HTTP, gap float64) [][]events.HTTP {
	var out [][]events.HTTP
	start := 0
	for i := 1; i <= len(reqs); i++ {
		if i == len(reqs) || reqs[i].TS-reqs[i-1].TS > gap {
			out = append(out, reqs[start:i])
			start = i
		}
	}
	return out
}

func (e *Engine) httpAgentFinding(k opKey, sess []events.HTTP, feat HTTPSessionFeatures) Finding {
	ev := []string{
		fmt.Sprintf("%d requests over %s; median gap between actions %.1fs (p95 %.1fs), %d rests over %.0fs",
			feat.Requests, describeInterval(feat.Span), feat.MedianAction, feat.P95Action, feat.Rests, e.Cfg.Operator.RestSeconds),
	}
	var adapt []string
	if feat.RetryFrac > 0 {
		adapt = append(adapt, fmt.Sprintf("%.0f%% of errors were followed by a modified retry of the same request", feat.RetryFrac*100))
	}
	if feat.VariantFrac > 0 {
		adapt = append(adapt, fmt.Sprintf("%.0f%% of requests are near-identical variants", feat.VariantFrac*100))
	}
	if feat.EnumFrac > 0 {
		adapt = append(adapt, fmt.Sprintf("%.0f%% of requests walk sequential IDs", feat.EnumFrac*100))
	}
	ev = append(ev, adapt...)
	ev = append(ev, fmt.Sprintf("%d distinct request shapes; %.0f%% static assets (browsers fetch many)", feat.Templates, feat.AssetFrac*100))
	return Finding{Detector: DetOperator, Class: ClassAgent, RuleID: "AEGIS-O01", Severity: e.singleSeverity(), Score: feat.AgentScore,
		Host: k.src, Peer: k.dst, FirstSeen: sess[0].TS, LastSeen: sess[len(sess)-1].TS,
		Title:    "Agent-like operator driving HTTP requests at a target",
		Summary:  fmt.Sprintf("%s sent %d requests to %s with sustained machine pacing and adaptive retries/variants typical of an AI agent.", k.src, feat.Requests, k.dst),
		Evidence: ev, Metrics: feat.metrics(), MITRE: []string{"T1190", "T1595.002"}, Tags: []string{"operator", "http", "agent"}}
}

func (e *Engine) scannerFinding(k opKey, sess []events.HTTP, feat HTTPSessionFeatures) Finding {
	why := fmt.Sprintf("%.1f requests/s, %.0f%% not found, %.0f%% unique", feat.ReqRate, feat.NotFoundFrac*100, feat.UniqueRatio*100)
	if feat.ScannerUA != "" {
		why = "scanner user agent " + feat.ScannerUA + "; " + why
	}
	return Finding{Detector: DetOperator, Class: ClassScanner, RuleID: "AEGIS-O04", Severity: "info", Score: feat.ScannerScore,
		Host: k.src, Peer: k.dst, FirstSeen: sess[0].TS, LastSeen: sess[len(sess)-1].TS,
		Title:    "Scripted scanner (not agent-driven)",
		Summary:  fmt.Sprintf("%s scanned %s with %d requests; this is tool-driven scanning, not an AI agent.", k.src, k.dst, feat.Requests),
		Evidence: []string{why}, Metrics: feat.metrics(), MITRE: []string{"T1595"}, Tags: []string{"operator", "scanner"}}
}

func (e *Engine) sshAgentFinding(cn *events.Conn, feat SSHSessionFeatures) Finding {
	return Finding{Detector: DetOperator, Class: ClassAgent, RuleID: "AEGIS-O02", Severity: e.singleSeverity(), Score: feat.AgentScore,
		Host: cn.OrigH, Peer: cn.RespH, FirstSeen: cn.TS, LastSeen: cn.End(),
		Title:   "Agent-like operator in an interactive SSH session",
		Summary: fmt.Sprintf("%s ran %d commands on %s over %s without typing: whole commands arrive at once, a few seconds apart, with no rests.", cn.OrigH, feat.Commands, cn.RespH, describeInterval(feat.Span)),
		Evidence: []string{
			fmt.Sprintf("%.0f%% of client packets look like keystrokes (people typing score ≥ 40%%)", feat.TypingFrac*100),
			fmt.Sprintf("%d commands, median %.1fs apart (p95 %.1fs), %d rests", feat.Commands, feat.MedianCmdGap, feat.P95CmdGap, feat.Rests),
		},
		Metrics: map[string]float64{"typing_frac": round3(feat.TypingFrac), "commands": float64(feat.Commands), "median_command_gap_s": round3(feat.MedianCmdGap),
			"p95_command_gap_s": round3(feat.P95CmdGap), "rests": float64(feat.Rests), "agent_score": round3(feat.AgentScore)},
		MITRE: []string{"T1021.004", "T1059"}, Tags: []string{"operator", "ssh", "agent"}}
}
