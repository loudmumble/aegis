package engine

import (
	"fmt"
	"sort"
	"strings"
)

// Egress finding classes.
const (
	ClassUnapprovedAPI   = "unapproved_api"
	ClassChatUI          = "chat_ui"
	ClassSelfHosted      = "self_hosted_inference"
	ClassStreamUnknown   = "llm_stream_unknown_endpoint"
	ClassDNSOnly         = "dns_lookup_only"
	providerUnknownShape = "unknown-endpoint"
	providerSelfHosted   = "self-hosted"
)

// Evidence strengths (raw score contribution) for each egress signal.
var egressStrength = map[string]float64{
	"sni": 0.95, "http-host": 0.95, "host-sensor": 0.9, "dns": 0.85, "http-path": 0.8,
	"ip-range": 0.7, "stream-shape": 0.0 /* uses the shape score */, "port": 0.4, "ja4": 0.3, "dns-only": 0.3,
}

type egressAgg struct {
	host, provider, category, peer, peerName string
	signals                                  map[string]int
	first, last                              float64
	conns                                    int
	bytes                                    int64
	shapeScore                               float64
	processes                                map[string]bool
	ja4Labels                                map[string]bool
	evidence                                 []string
}

func (e *Engine) detectEgress(c *ctx, rep *Report) []Finding {
	aggs := map[string]*egressAgg{}
	get := func(host string, p Provider, peer, peerName string, ts float64) *egressAgg {
		day := dayOf(ts)
		key := host + "|" + p.Name + "|" + day
		if p.Name == providerUnknownShape || p.Name == providerSelfHosted {
			key += "|" + peer
		}
		a := aggs[key]
		if a == nil {
			a = &egressAgg{host: host, provider: p.Name, category: p.Category, peer: peer, peerName: peerName,
				signals: map[string]int{}, first: ts, last: ts, processes: map[string]bool{}, ja4Labels: map[string]bool{}}
			aggs[key] = a
		}
		if ts < a.first {
			a.first = ts
		}
		if ts > a.last {
			a.last = ts
		}
		if a.peerName == "" {
			a.peerName = peerName
		}
		return a
	}
	internal := func(h string) bool { return e.Internal.contains(h) }
	countedUID := map[string]bool{}

	for _, t := range c.set.TLS {
		if !internal(t.OrigH) {
			continue
		}
		p, ok := e.Providers.Match(t.SNI)
		if !ok {
			continue
		}
		if why := e.Allow.Why(t.OrigH, t.RespH, t.RespP, "tcp", t.SNI, t.JA4); why != "" {
			rep.Suppressed["allowlist"]++
			continue
		}
		a := get(t.OrigH, p, t.RespH, t.SNI, t.TS)
		a.signals["sni"]++
		if l, ok := e.JA4[t.JA4]; ok {
			a.ja4Labels[l] = true
		}
		countedUID[t.UID] = true
	}
	for _, h := range c.set.HTTP {
		if !internal(h.OrigH) {
			continue
		}
		host := stripPort(h.Host)
		if p, ok := e.Providers.Match(host); ok {
			if e.Allow.Why(h.OrigH, h.RespH, h.RespP, "tcp", host, "") != "" {
				rep.Suppressed["allowlist"]++
				continue
			}
			a := get(h.OrigH, p, h.RespH, host, h.TS)
			a.signals["http-host"]++
			countedUID[h.UID] = true
			continue
		}
		if inferencePaths.MatchString(h.URI) {
			if e.Allow.Why(h.OrigH, h.RespH, h.RespP, "tcp", host, "") != "" {
				rep.Suppressed["allowlist"]++
				continue
			}
			p := Provider{Name: providerSelfHosted, Category: CatInference}
			a := get(h.OrigH, p, h.RespH, host, h.TS)
			a.signals["http-path"]++
			a.evidence = appendUnique(a.evidence, fmt.Sprintf("inference API path %s %s on %s:%d", h.Method, trimQuery(h.URI), h.RespH, h.RespP))
			countedUID[h.UID] = true
		}
	}
	for i := range c.set.Conns {
		cn := &c.set.Conns[i]
		if !internal(cn.OrigH) || (cn.UID != "" && countedUID[cn.UID]) {
			continue
		}
		name := c.uidName[cn.UID]
		if name == "" {
			name = c.resolvedName(cn.OrigH, cn.RespH, cn.TS)
		}
		if e.Allow.Why(cn.OrigH, cn.RespH, cn.RespP, cn.Proto, name, c.uidJA4[cn.UID]) != "" {
			continue
		}
		var a *egressAgg
		if p, ok := e.Providers.Match(name); ok {
			a = get(cn.OrigH, p, cn.RespH, name, cn.TS)
			if c.uidName[cn.UID] == "" {
				a.signals["dns"]++
				a.evidence = appendUnique(a.evidence, fmt.Sprintf("connections to %s, which the host resolved as %s (no SNI seen)", cn.RespH, name))
			}
		} else if p, ok := e.Providers.MatchIP(cn.RespH); ok {
			a = get(cn.OrigH, p, cn.RespH, name, cn.TS)
			a.signals["ip-range"]++
			a.evidence = appendUnique(a.evidence, fmt.Sprintf("connections to %s, inside %s's configured IP ranges", cn.RespH, p.Name))
		} else if svc, ok := inferencePorts[cn.RespP]; ok && cn.Proto == "tcp" && cn.RespBytes > 0 {
			a = get(cn.OrigH, Provider{Name: providerSelfHosted, Category: CatInference}, cn.RespH, name, cn.TS)
			a.signals["port"]++
			a.evidence = appendUnique(a.evidence, fmt.Sprintf("TCP %d (default %s port) on %s", cn.RespP, svc, cn.RespH))
		} else if e.Cfg.Egress.StreamShape && len(cn.Pkts) > 0 && cn.Proto == "tcp" && streamPorts[cn.RespP] && c.tags[i] == TagNone {
			ss := ScoreStreamShape(cn.Pkts)
			if ss.Score > 0 {
				rep.Candidates = append(rep.Candidates, Candidate{Detector: DetLLMEgress, Class: ClassStreamUnknown, Host: cn.OrigH, Peer: cn.RespH, Score: ss.Score, Fired: ss.Score >= 0.5})
			}
			if ss.Score >= 0.5 {
				a = get(cn.OrigH, Provider{Name: providerUnknownShape, Category: "unknown"}, cn.RespH, name, cn.TS)
				a.signals["stream-shape"]++
				if ss.Score > a.shapeScore {
					a.shapeScore = ss.Score
				}
				a.evidence = appendUnique(a.evidence, fmt.Sprintf("%d of %d response turns stream small packets every ~%.0f ms (mean %.0f bytes), like LLM token streaming",
					ss.StreamingTurns, ss.Turns, ss.MedianIATms, ss.MeanServerLen))
				if l, ok := e.JA4[c.uidJA4[cn.UID]]; ok {
					a.ja4Labels[l] = true
				}
			}
		}
		if a != nil {
			a.conns++
			a.bytes += cn.OrigBytes + cn.RespBytes
		}
	}
	// Connection counts and bytes for SNI/HTTP-matched flows.
	for i := range c.set.Conns {
		cn := &c.set.Conns[i]
		if cn.UID == "" || !countedUID[cn.UID] {
			continue
		}
		name := c.uidName[cn.UID]
		p, ok := e.Providers.Match(name)
		if !ok {
			continue
		}
		key := cn.OrigH + "|" + p.Name + "|" + dayOf(cn.TS)
		if a := aggs[key]; a != nil {
			a.conns++
			a.bytes += cn.OrigBytes + cn.RespBytes
		}
	}
	// DNS lookups of provider names with no matching connection.
	for _, d := range c.set.DNS {
		if !internal(d.OrigH) || len(d.Answers) == 0 {
			continue
		}
		p, ok := e.Providers.Match(d.Query)
		if !ok || e.Allow.Domain(d.Query) || e.Allow.Host(d.OrigH) {
			continue
		}
		key := d.OrigH + "|" + p.Name + "|" + dayOf(d.TS)
		if a := aggs[key]; a != nil {
			continue
		}
		a := get(d.OrigH, p, "", d.Query, d.TS)
		a.signals["dns-only"]++
	}
	// Host mode: tie connections to processes.
	for _, pc := range c.set.Proc {
		name := pc.SNI
		if name == "" {
			name = c.resolvedName(pc.LocalH, pc.DstIP, pc.TS)
		}
		p, ok := e.Providers.Match(name)
		if !ok {
			if p2, ok2 := e.Providers.MatchIP(pc.DstIP); ok2 {
				p, ok = p2, true
			}
		}
		if !ok || !internal(pc.LocalH) {
			continue
		}
		a := get(pc.LocalH, p, pc.DstIP, name, pc.TS)
		a.signals["host-sensor"]++
		proc := pc.Comm
		if pc.Exe != "" {
			proc = pc.Exe
		}
		a.processes[fmt.Sprintf("%s (pid %d)", proc, pc.PID)] = true
	}

	keys := make([]string, 0, len(aggs))
	for k := range aggs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Finding
	for _, k := range keys {
		a := aggs[k]
		if ok, note := e.Inventory.Approved(a.host, a.provider); ok {
			rep.Suppressed["inventory"]++
			_ = note
			continue
		}
		f := e.egressFinding(a)
		rep.Candidates = append(rep.Candidates, Candidate{Detector: DetLLMEgress, Class: f.Class, Host: f.Host, Peer: f.Peer, PeerName: f.PeerName, Score: f.Score, Fired: true})
		out = append(out, f)
	}
	return out
}

func (e *Engine) egressFinding(a *egressAgg) Finding {
	score := 0.0
	var sigNames []string
	for s, n := range a.signals {
		v := egressStrength[s]
		if s == "stream-shape" {
			v = a.shapeScore * 0.85
		}
		if v > score {
			score = v
		}
		sigNames = append(sigNames, fmt.Sprintf("%s×%d", s, n))
	}
	sort.Strings(sigNames)
	if len(a.signals) > 1 {
		score += 0.03 * float64(len(a.signals)-1)
	}
	if len(a.ja4Labels) > 0 {
		score += 0.05
	}
	if score > 0.99 {
		score = 0.99
	}
	f := Finding{Detector: DetLLMEgress, Host: a.host, Peer: a.peer, PeerName: a.peerName, FirstSeen: a.first, LastSeen: a.last, Score: score,
		Metrics: map[string]float64{"connections": float64(a.conns), "bytes": float64(a.bytes), "signals": float64(len(a.signals))},
		Tags:    []string{"llm", "egress", "provider:" + a.provider, "category:" + a.category}, MITRE: []string{"T1071.001"}}
	sev := e.singleSeverity()
	onlyDNS := len(a.signals) == 1 && a.signals["dns-only"] > 0
	switch {
	case onlyDNS:
		f.Class, f.RuleID, sev = ClassDNSOnly, "AEGIS-E05", "info"
		f.Title = fmt.Sprintf("Host looked up LLM provider %s but no connection was seen", a.provider)
	case a.category == CatChat:
		f.Class, f.RuleID = ClassChatUI, "AEGIS-E02"
		if !e.Cfg.Egress.AlertOnChatUI {
			sev = "info"
		}
		f.Title = fmt.Sprintf("Consumer LLM chat site used from unapproved host (%s)", a.provider)
	case a.provider == providerSelfHosted:
		f.Class, f.RuleID = ClassSelfHosted, "AEGIS-E04"
		f.Title = "Host uses a self-hosted LLM inference server"
	case a.provider == providerUnknownShape:
		f.Class, f.RuleID = ClassStreamUnknown, "AEGIS-E03"
		f.Title = "LLM-like response stream to an unrecognized endpoint"
	default:
		f.Class, f.RuleID = ClassUnapprovedAPI, "AEGIS-E01"
		f.Title = fmt.Sprintf("Unapproved host talks to LLM service %s (%s)", a.provider, a.category)
	}
	f.Severity = sev
	dst := a.peerName
	if dst == "" {
		dst = a.peer
	}
	f.Summary = fmt.Sprintf("%s reached %s (%s) %d times; signals: %s.", a.host, dst, a.provider, maxInt(a.conns, 1), strings.Join(sigNames, ", "))
	f.Evidence = append(f.Evidence, fmt.Sprintf("signals: %s", strings.Join(sigNames, ", ")))
	f.Evidence = append(f.Evidence, a.evidence...)
	if len(a.ja4Labels) > 0 {
		f.Evidence = append(f.Evidence, "TLS client fingerprint matches "+strings.Join(sortedSet(a.ja4Labels), ", "))
	}
	if len(a.processes) > 0 {
		f.Process = strings.Join(sortedSet(a.processes), ", ")
		f.Evidence = append(f.Evidence, "opened by "+f.Process)
	}
	f.Evidence = append(f.Evidence, fmt.Sprintf("host %s is not in the approved LLM inventory", a.host))
	return f
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func appendUnique(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	if len(list) >= 8 {
		return list
	}
	return append(list, s)
}

func trimQuery(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
