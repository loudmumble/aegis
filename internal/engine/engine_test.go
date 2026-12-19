package engine

import (
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/events"
)

const t0 = 1714557600.0 // 2024-05-01 10:00 UTC

func testEngine(t *testing.T, mod func(*config.DetectConfig)) *Engine {
	t.Helper()
	cfg := config.DefaultDetectConfig()
	if mod != nil {
		mod(&cfg)
	}
	e, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func run(t *testing.T, e *Engine, set *events.Set) *Report {
	t.Helper()
	rep, err := e.Run(set)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func find(rep *Report, detector, class string) *Finding {
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.Detector == detector && (class == "" || f.Class == class) {
			return f
		}
	}
	return nil
}

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

var uidN int

// tlsConn appends a TLS connection (conn + ssl records).
func tlsConn(s *events.Set, src, dst, sni string, ts float64, origBytes, respBytes int64) string {
	uidN++
	uid := fmt.Sprintf("C%d", uidN)
	s.Conns = append(s.Conns, events.Conn{TS: ts, UID: uid, OrigH: src, OrigP: 40000 + uidN%20000, RespH: dst, RespP: 443, Proto: "tcp", Service: "ssl",
		Duration: 2, OrigBytes: origBytes, RespBytes: respBytes, OrigPkts: 10, RespPkts: 10})
	if sni != "" {
		s.TLS = append(s.TLS, events.TLS{TS: ts, UID: uid, OrigH: src, OrigP: 40000 + uidN%20000, RespH: dst, RespP: 443, SNI: sni, Established: true})
	}
	return uid
}

// ---------- tagging ----------

func TestTagger(t *testing.T) {
	tg := NewTagger(config.DefaultDetectConfig().Tagging)
	cases := []struct {
		name string
		c    events.Conn
		want string
	}{
		{"bulk download", events.Conn{Proto: "tcp", Duration: 30, OrigBytes: 1000, RespBytes: 50 << 20, OrigPkts: 100, RespPkts: 40000}, TagBulk},
		{"voip rtp", events.Conn{Proto: "udp", Duration: 60, OrigBytes: 3000 * 172, RespBytes: 3000 * 172, OrigPkts: 3000, RespPkts: 3000}, TagMedia},
		{"short udp", events.Conn{Proto: "udp", Duration: 1, OrigBytes: 100, RespBytes: 100, OrigPkts: 30, RespPkts: 30}, TagNone},
		{"dns", events.Conn{Proto: "udp", Duration: 0.01, OrigBytes: 40, RespBytes: 120, OrigPkts: 1, RespPkts: 1}, TagNone},
		{"normal https", events.Conn{Proto: "tcp", Duration: 5, OrigBytes: 2000, RespBytes: 60000, OrigPkts: 20, RespPkts: 50}, TagNone},
		{"long quiet tcp summary", events.Conn{Proto: "tcp", Duration: 3600, OrigBytes: 60 * 40, RespBytes: 60 * 40, OrigPkts: 120, RespPkts: 120}, TagKeepalive},
	}
	for _, c := range cases {
		if got := tg.Tag(&c.c); got != c.want {
			t.Errorf("%s: tag %q, want %q", c.name, got, c.want)
		}
	}
	// Keepalive from packets: constant tiny exchanges every 30 s.
	var pkts []events.Pkt
	for i := 0; i < 20; i++ {
		ts := float64(i) * 30
		pkts = append(pkts, events.Pkt{T: ts, Dir: 1, Len: 40}, events.Pkt{T: ts + 0.02, Dir: -1, Len: 40})
	}
	ka := events.Conn{Proto: "tcp", Duration: 600, Pkts: pkts, OrigBytes: 800, RespBytes: 800, OrigPkts: 20, RespPkts: 20}
	if got := tg.Tag(&ka); got != TagKeepalive {
		t.Errorf("heartbeat connection: tag %q", got)
	}
	// Variable-size periodic exchanges are not keepalive.
	for i := range pkts {
		if pkts[i].Dir < 0 {
			pkts[i].Len = 500 + (i*137)%1500
		}
	}
	if got := tg.Tag(&ka); got != TagNone {
		t.Errorf("variable periodic exchanges should not be keepalive: %q", got)
	}
}

func TestExchanges(t *testing.T) {
	pkts := []events.Pkt{{T: 0, Dir: 1, Len: 100}, {T: 0.1, Dir: -1, Len: 500}, {T: 5, Dir: 1, Len: 50}, {T: 5.5, Dir: -1, Len: 70}, {T: 7, Dir: -1, Len: 10}}
	ex := Exchanges(pkts, 1.0)
	if len(ex) != 3 || ex[0].OrigBytes != 100 || ex[0].RespBytes != 500 || ex[1].RespBytes != 70 || ex[2].Start != 7 {
		t.Errorf("exchanges = %+v", ex)
	}
	if len(Exchanges(nil, 1)) != 0 {
		t.Error("no packets, no exchanges")
	}
}

// ---------- beacon scoring ----------

func periodic(n int, period, jitter float64, rng *rand.Rand) []float64 {
	ts := make([]float64, n)
	for i := range ts {
		ts[i] = t0 + float64(i)*period + (rng.Float64()*2-1)*jitter
	}
	return ts
}

func TestScoreBeacon(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	sizes := func(n int, base, spread float64) []float64 {
		s := make([]float64, n)
		for i := range s {
			s[i] = base + rng.Float64()*spread
		}
		return s
	}
	strict := ScoreBeacon(periodic(48, 300, 0, rng), sizes(48, 400, 0))
	jittered := ScoreBeacon(periodic(48, 300, 30, rng), sizes(48, 400, 20))
	if strict.Score < 0.9 || jittered.Score < 0.8 {
		t.Errorf("periodic callbacks should score high: strict %.2f jittered %.2f", strict.Score, jittered.Score)
	}
	// Poisson arrivals (human browsing) and bursty activity score low.
	var poisson []float64
	ts := t0
	for i := 0; i < 48; i++ {
		ts += rng.ExpFloat64() * 300
		poisson = append(poisson, ts)
	}
	if s := ScoreBeacon(poisson, sizes(48, 400, 30000)).Score; s >= 0.8 {
		t.Errorf("random arrivals scored %.2f", s)
	}
	var bursty []float64
	for b := 0; b < 4; b++ {
		for i := 0; i < 12; i++ {
			bursty = append(bursty, t0+float64(b)*7200+float64(i)*2)
		}
	}
	if s := ScoreBeacon(bursty, sizes(48, 400, 30000)).Score; s >= 0.8 {
		t.Errorf("bursty activity scored %.2f", s)
	}
	if s := ScoreBeacon([]float64{t0}, []float64{1}).Score; s != 0 {
		t.Errorf("one connection scored %.2f", s)
	}
}

func beaconSet(src, sni, dst string, ts []float64) *events.Set {
	s := &events.Set{}
	for _, x := range ts {
		tlsConn(s, src, dst, sni, x, 400, 1200)
	}
	return s
}

func TestBeaconDetection(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	e := testEngine(t, nil)
	rep := run(t, e, beaconSet("10.30.0.5", "update.cdn-telemetry.net", "198.51.100.7", periodic(40, 300, 5, rng)))
	f := find(rep, DetBeacon, ClassBeacon)
	if f == nil {
		t.Fatalf("expected a beacon finding: %+v", rep.Findings)
	}
	if f.RuleID != "AEGIS-B01" || f.Severity != "low" || f.PeerName != "update.cdn-telemetry.net" || f.Peer != "198.51.100.7" {
		t.Errorf("finding = %+v", f)
	}
	if f.Triage.Why == "" || len(f.Triage.NextSteps) == 0 || f.Triage.Suppress == "" {
		t.Errorf("finding lacks triage text: %+v", f.Triage)
	}
	// Too few connections: nothing.
	rep = run(t, testEngine(t, nil), beaconSet("10.30.0.5", "x.example", "198.51.100.7", periodic(6, 300, 0, rng)))
	if find(rep, DetBeacon, "") != nil {
		t.Error("6 connections should not be scored")
	}
	// External source hosts are not monitored.
	rep = run(t, testEngine(t, nil), beaconSet("203.0.113.5", "x.example", "198.51.100.7", periodic(40, 300, 0, rng)))
	if find(rep, DetBeacon, "") != nil {
		t.Error("external source should be ignored")
	}
	// Allowlisted domain: suppressed and counted.
	e = testEngine(t, func(c *config.DetectConfig) { c.Allowlist.Domains = []string{"*.cdn-telemetry.net"} })
	rep = run(t, e, beaconSet("10.30.0.5", "update.cdn-telemetry.net", "198.51.100.7", periodic(40, 300, 5, rng)))
	if find(rep, DetBeacon, "") != nil || rep.Suppressed["allowlist"] != 40 {
		t.Errorf("allowlisted beacon: findings %d, suppressed %v", len(rep.Findings), rep.Suppressed)
	}
}

// TestBeaconPairsAcrossRuns checks RITA-style pairing over time: each run
// alone is below the minimum, but the store accumulates the pair's history.
func TestBeaconPairsAcrossRuns(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	e := testEngine(t, nil)
	all := periodic(30, 600, 10, rng)
	var got *Finding
	for i := 0; i < 3; i++ {
		rep := run(t, e, beaconSet("10.30.0.9", "cb.example.org", "198.51.100.9", all[i*10:(i+1)*10]))
		if i == 0 && find(rep, DetBeacon, "") != nil {
			t.Fatal("first run has only 10 connections and must not fire")
		}
		got = find(rep, DetBeacon, ClassBeacon)
	}
	if got == nil {
		t.Fatal("beacon should be found once history accumulates")
	}
	if got.Metrics["connections"] < 30 && got.Metrics["n"] < 30 {
		t.Logf("metrics: %v", got.Metrics)
	}
	// Re-feeding the same connections must not inflate the history.
	h, _ := e.Store.PairHistory("10.30.0.9", "cb.example.org", 0)
	run(t, e, beaconSet("10.30.0.9", "cb.example.org", "198.51.100.9", all[20:]))
	h2, _ := e.Store.PairHistory("10.30.0.9", "cb.example.org", 0)
	if len(h2) != len(h) {
		t.Errorf("history grew from %d to %d on re-fed connections", len(h), len(h2))
	}
}

func longConn(src, dst string, period float64, n int, respLen func(i int) int) events.Conn {
	var pkts []events.Pkt
	var ob, rb int64
	for i := 0; i < n; i++ {
		ts := float64(i) * period
		pkts = append(pkts, events.Pkt{T: t0 + ts, Dir: 1, Len: 300}, events.Pkt{T: t0 + ts + 0.05, Dir: -1, Len: respLen(i)})
		ob += 300
		rb += int64(respLen(i))
	}
	return events.Conn{TS: t0, UID: "L1", OrigH: src, OrigP: 50000, RespH: dst, RespP: 443, Proto: "tcp", Service: "ssl",
		Duration: period * float64(n-1), OrigBytes: ob, RespBytes: rb, OrigPkts: int64(n), RespPkts: int64(n), Pkts: pkts}
}

func TestSessionBeaconAndKeepalive(t *testing.T) {
	// Periodic, variable-size tasking inside one connection.
	s := &events.Set{Conns: []events.Conn{longConn("10.30.0.7", "198.51.100.20", 60, 40, func(i int) int { return 600 + (i*389)%900 })}}
	rep := run(t, testEngine(t, nil), s)
	if f := find(rep, DetBeacon, ClassSessionBeacon); f == nil || f.RuleID != "AEGIS-B02" || !IsAlert(f.Severity) {
		t.Fatalf("expected a session beacon alert: %+v", rep.Findings)
	}
	// Constant tiny heartbeats (websocket ping) are tagged keepalive and only informational.
	s = &events.Set{Conns: []events.Conn{longConn("10.30.0.7", "198.51.100.20", 30, 40, func(int) int { return 40 })}}
	s.Conns[0].Pkts = nil
	var pkts []events.Pkt
	for i := 0; i < 40; i++ {
		pkts = append(pkts, events.Pkt{T: t0 + float64(i)*30, Dir: 1, Len: 40}, events.Pkt{T: t0 + float64(i)*30 + 0.02, Dir: -1, Len: 40})
	}
	s.Conns[0].Pkts = pkts
	rep = run(t, testEngine(t, nil), s)
	for _, f := range rep.Findings {
		if IsAlert(f.Severity) {
			t.Errorf("heartbeats must not alert: %+v", f)
		}
	}
	if rep.Tags[TagKeepalive] != 1 {
		t.Errorf("tags = %v", rep.Tags)
	}
}

func TestMediaAndBulkExcludedFromBeacons(t *testing.T) {
	s := &events.Set{}
	for i := 0; i < 40; i++ {
		ts := t0 + float64(i)*300
		// periodic large downloads
		s.Conns = append(s.Conns, events.Conn{TS: ts, UID: fmt.Sprintf("B%d", i), OrigH: "10.0.0.8", RespH: "198.51.100.30", RespP: 443, Proto: "tcp", Duration: 20, OrigBytes: 2000, RespBytes: 30 << 20, OrigPkts: 100, RespPkts: 20000})
	}
	rep := run(t, testEngine(t, nil), s)
	if find(rep, DetBeacon, "") != nil || rep.Suppressed["tag:bulk"] != 40 {
		t.Errorf("bulk transfers should be excluded: findings %+v suppressed %v", rep.Findings, rep.Suppressed)
	}
}

// ---------- stream shape ----------

func streamPkts(turns int, iat float64, size int) []events.Pkt {
	var p []events.Pkt
	t := t0
	for k := 0; k < turns; k++ {
		p = append(p, events.Pkt{T: t, Dir: 1, Len: 900})
		t += 0.4
		for i := 0; i < 80; i++ {
			p = append(p, events.Pkt{T: t, Dir: -1, Len: size + (i*13)%60})
			t += iat * (0.6 + 0.8*float64((i*7)%10)/10)
		}
		t += 20
	}
	return p
}

func TestScoreStreamShape(t *testing.T) {
	if ss := ScoreStreamShape(streamPkts(3, 0.04, 90)); ss.Score < 0.5 || ss.StreamingTurns != 3 {
		t.Errorf("token stream scored %+v", ss)
	}
	// A bulk response (full-size packets back to back) is not a token stream.
	var bulk []events.Pkt
	bulk = append(bulk, events.Pkt{T: t0, Dir: 1, Len: 600})
	for i := 0; i < 500; i++ {
		bulk = append(bulk, events.Pkt{T: t0 + 0.1 + float64(i)*0.0005, Dir: -1, Len: 1448})
	}
	if ss := ScoreStreamShape(bulk); ss.Score != 0 {
		t.Errorf("bulk transfer scored %+v", ss)
	}
	// Small request, few server packets: nothing.
	if ss := ScoreStreamShape([]events.Pkt{{T: 0, Dir: 1, Len: 50}, {T: 0.1, Dir: -1, Len: 100}}); ss.Score != 0 {
		t.Errorf("tiny exchange scored %+v", ss)
	}
	// Slow server pushes (one message per second, like SSE notifications) are not token streams.
	if ss := ScoreStreamShape(streamPkts(3, 1.0, 90)); ss.Score != 0 {
		t.Errorf("slow push scored %+v", ss)
	}
}

func TestStreamShapeFinding(t *testing.T) {
	p := streamPkts(3, 0.04, 90)
	c := events.Conn{TS: p[0].T, UID: "S1", OrigH: "10.50.0.4", OrigP: 50123, RespH: "203.0.113.80", RespP: 443, Proto: "tcp", Duration: p[len(p)-1].T - p[0].T, OrigBytes: 2700, RespBytes: 30000, OrigPkts: 3, RespPkts: 240, Pkts: p}
	rep := run(t, testEngine(t, nil), &events.Set{Conns: []events.Conn{c}})
	f := find(rep, DetLLMEgress, ClassStreamUnknown)
	if f == nil || f.RuleID != "AEGIS-E03" {
		t.Fatalf("expected E03: %+v", rep.Findings)
	}
	rep = run(t, testEngine(t, func(c *config.DetectConfig) { c.Egress.StreamShape = false }), &events.Set{Conns: []events.Conn{c}})
	if find(rep, DetLLMEgress, "") != nil {
		t.Error("stream shape disabled should not fire")
	}
}

// ---------- LLM egress ----------

func TestEgressProviderSNI(t *testing.T) {
	s := &events.Set{}
	tlsConn(s, "10.0.0.5", "192.0.2.10", "api.openai.com", t0, 2000, 30000)
	tlsConn(s, "10.0.0.5", "192.0.2.10", "api.openai.com", t0+60, 2000, 30000)
	rep := run(t, testEngine(t, nil), s)
	f := find(rep, DetLLMEgress, ClassUnapprovedAPI)
	if f == nil {
		t.Fatalf("expected E01: %+v", rep.Findings)
	}
	if f.RuleID != "AEGIS-E01" || f.Severity != "low" || f.Metrics["connections"] != 2 || f.PeerName != "api.openai.com" {
		t.Errorf("finding = %+v", f)
	}
	if !strings.Contains(strings.Join(f.Tags, ","), "provider:openai") {
		t.Errorf("tags = %v", f.Tags)
	}
}

func TestEgressInventoryAndAllowlist(t *testing.T) {
	s := func() *events.Set {
		s := &events.Set{}
		tlsConn(s, "10.0.0.5", "192.0.2.10", "api.anthropic.com", t0, 2000, 30000)
		tlsConn(s, "10.0.0.6", "192.0.2.10", "api.anthropic.com", t0, 2000, 30000)
		return s
	}
	inv := writeFile(t, "inv.yaml", "approved:\n  - host: 10.0.0.5\n    providers: [anthropic]\n    note: build server\n  - host: 10.0.0.6\n    providers: [openai]\n")
	rep := run(t, testEngine(t, func(c *config.DetectConfig) { c.Egress.InventoryFile = inv }), s())
	if len(rep.Findings) != 1 || rep.Findings[0].Host != "10.0.0.6" || rep.Suppressed["inventory"] != 1 {
		t.Errorf("inventory: only the host approved for another provider should alert: %+v %v", rep.Findings, rep.Suppressed)
	}
	rep = run(t, testEngine(t, func(c *config.DetectConfig) { c.Allowlist.Hosts = []string{"10.0.0.0/24"} }), s())
	if len(rep.Findings) != 0 || rep.Suppressed["allowlist"] < 2 {
		t.Errorf("allowlisted subnet: %+v %v", rep.Findings, rep.Suppressed)
	}
	bad := writeFile(t, "bad.yaml", "approved:\n  - host: not-an-ip\n")
	if _, err := New(func() config.DetectConfig { c := config.DefaultDetectConfig(); c.Egress.InventoryFile = bad; return c }(), nil); err == nil {
		t.Error("bad inventory host should fail")
	}
	unknown := writeFile(t, "unk.yaml", "approved:\n  - hostname: 10.0.0.1\n")
	if _, err := LoadInventory(unknown); err == nil {
		t.Error("unknown inventory key should fail")
	}
	if _, err := LoadInventory("/nonexistent/inv.yaml"); err == nil {
		t.Error("missing inventory file should fail")
	}
}

func TestEgressChatUIIsInformational(t *testing.T) {
	s := &events.Set{}
	tlsConn(s, "10.0.0.7", "192.0.2.20", "chatgpt.com", t0, 3000, 90000)
	rep := run(t, testEngine(t, nil), s)
	f := find(rep, DetLLMEgress, ClassChatUI)
	if f == nil || f.Severity != "info" || f.RuleID != "AEGIS-E02" {
		t.Fatalf("chat UI should be informational: %+v", rep.Findings)
	}
	if len(rep.Alerts()) != 0 {
		t.Error("chat UI must not alert by default")
	}
	rep = run(t, testEngine(t, func(c *config.DetectConfig) { c.Egress.AlertOnChatUI = true }), s)
	if f := find(rep, DetLLMEgress, ClassChatUI); f == nil || f.Severity != "low" {
		t.Errorf("alert_on_chat_ui should raise it: %+v", f)
	}
}

func TestEgressDNSIPRangeSelfHostedAndHostSensor(t *testing.T) {
	// DNS answer + connection without SNI (ECH or Zeek conn only).
	s := &events.Set{}
	s.DNS = append(s.DNS, events.DNS{TS: t0, OrigH: "10.0.0.9", RespH: "10.0.0.53", Query: "api.mistral.ai", Answers: []string{"192.0.2.30"}})
	s.Conns = append(s.Conns, events.Conn{TS: t0 + 1, UID: "D1", OrigH: "10.0.0.9", RespH: "192.0.2.30", RespP: 443, Proto: "tcp", Duration: 3, OrigBytes: 1000, RespBytes: 9000})
	rep := run(t, testEngine(t, nil), s)
	if f := find(rep, DetLLMEgress, ClassUnapprovedAPI); f == nil || !strings.Contains(f.Summary, "dns") {
		t.Errorf("DNS-resolved connection should be attributed: %+v", rep.Findings)
	}
	// DNS lookup only.
	s = &events.Set{DNS: []events.DNS{{TS: t0, OrigH: "10.0.0.9", Query: "api.groq.com", Answers: []string{"192.0.2.31"}}}}
	rep = run(t, testEngine(t, nil), s)
	if f := find(rep, DetLLMEgress, ClassDNSOnly); f == nil || f.Severity != "info" {
		t.Errorf("DNS-only should be informational: %+v", rep.Findings)
	}
	// Provider IP ranges.
	cidrs := writeFile(t, "cidrs.yaml", "openai: [192.0.2.0/28]\n")
	s = &events.Set{Conns: []events.Conn{{TS: t0, UID: "I1", OrigH: "10.0.0.9", RespH: "192.0.2.5", RespP: 443, Proto: "tcp", Duration: 2, OrigBytes: 900, RespBytes: 5000}}}
	rep = run(t, testEngine(t, func(c *config.DetectConfig) { c.Egress.ProviderCIDRsFile = cidrs }), s)
	if f := find(rep, DetLLMEgress, ClassUnapprovedAPI); f == nil || !strings.Contains(f.Summary, "ip-range") {
		t.Errorf("IP range match expected: %+v", rep.Findings)
	}
	rep = run(t, testEngine(t, nil), s)
	if len(rep.Findings) != 0 {
		t.Errorf("without the CIDR file there is no evidence: %+v", rep.Findings)
	}
	// Self-hosted inference: Ollama's port, and an inference API path in cleartext HTTP.
	s = &events.Set{Conns: []events.Conn{{TS: t0, UID: "O1", OrigH: "10.0.0.9", RespH: "10.70.0.3", RespP: 11434, Proto: "tcp", Duration: 5, OrigBytes: 900, RespBytes: 5000}}}
	rep = run(t, testEngine(t, nil), s)
	if f := find(rep, DetLLMEgress, ClassSelfHosted); f == nil || f.RuleID != "AEGIS-E04" {
		t.Errorf("Ollama port expected: %+v", rep.Findings)
	}
	s = &events.Set{HTTP: []events.HTTP{{TS: t0, UID: "H1", OrigH: "10.0.0.9", RespH: "10.70.0.4", RespP: 8000, Method: "POST", Host: "10.70.0.4:8000", URI: "/v1/chat/completions", Status: 200}}}
	rep = run(t, testEngine(t, nil), s)
	if f := find(rep, DetLLMEgress, ClassSelfHosted); f == nil {
		t.Errorf("inference API path expected: %+v", rep.Findings)
	}
	// A port with no response bytes (closed/refused) is not evidence.
	s = &events.Set{Conns: []events.Conn{{TS: t0, UID: "O2", OrigH: "10.0.0.9", RespH: "10.70.0.3", RespP: 11434, Proto: "tcp", ConnState: "REJ"}}}
	if rep = run(t, testEngine(t, nil), s); len(rep.Findings) != 0 {
		t.Errorf("refused connection should not count: %+v", rep.Findings)
	}
	// Host mode ties the connection to a process.
	s = &events.Set{Proc: []events.ProcConn{{TS: t0, LocalH: "10.0.0.9", PID: 4242, Comm: "python3", Exe: "/usr/bin/python3", DstIP: "192.0.2.40", DstP: 443, Proto: "tcp", SNI: "api.openai.com"}}}
	rep = run(t, testEngine(t, nil), s)
	if f := find(rep, DetLLMEgress, ClassUnapprovedAPI); f == nil || !strings.Contains(f.Process, "python3 (pid 4242)") {
		t.Errorf("host-sensor attribution expected: %+v", rep.Findings)
	}
}

func TestEgressIgnoresNonProviderAndExternal(t *testing.T) {
	s := &events.Set{}
	tlsConn(s, "10.0.0.5", "192.0.2.50", "www.example.com", t0, 1000, 50000)
	tlsConn(s, "10.0.0.5", "192.0.2.51", "openai.com.evil.example", t0, 1000, 50000)
	tlsConn(s, "198.51.100.3", "192.0.2.10", "api.openai.com", t0, 1000, 50000)
	rep := run(t, testEngine(t, nil), s)
	if find(rep, DetLLMEgress, "") != nil {
		t.Errorf("no egress finding expected: %+v", rep.Findings)
	}
}

func TestProviderCatalog(t *testing.T) {
	pc, err := NewProviderCatalog("", "")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"api.openai.com":                          "openai",
		"API.OPENAI.COM":                          "openai",
		"myres.openai.azure.com":                  "azure-openai",
		"bedrock-runtime.us-east-1.amazonaws.com": "aws-bedrock",
		"us-central1-aiplatform.googleapis.com":   "google-vertex",
		"chat.openai.com":                         "chatgpt",
		"openrouter.ai":                           "openrouter",
	}
	for name, want := range cases {
		p, ok := pc.Match(name)
		if !ok || p.Name != want {
			t.Errorf("Match(%s) = %v %v, want %s", name, p.Name, ok, want)
		}
	}
	for _, name := range []string{"openai.azure.com", "openai.com", "notapi.openai.com.example", "", "bedrock.amazonaws.com"} {
		if p, ok := pc.Match(name); ok {
			t.Errorf("Match(%s) should not match, got %s", name, p.Name)
		}
	}
	custom := writeFile(t, "p.yaml", "providers:\n  - name: corp-llm\n    category: proxy\n    domains: [llm.corp.example]\n  - name: openai\n    category: api\n    domains: [api.openai.com, oai.corp.example]\n")
	pc, err = NewProviderCatalog(custom, "")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := pc.Match("llm.corp.example"); !ok || p.Name != "corp-llm" {
		t.Error("custom provider not matched")
	}
	if p, ok := pc.Match("oai.corp.example"); !ok || p.Name != "openai" {
		t.Error("overridden provider not matched")
	}
	for name, body := range map[string]string{
		"cat.yaml":   "providers:\n  - name: x\n    category: nonsense\n    domains: [x.example]\n",
		"empty.yaml": "providers:\n  - name: x\n    category: api\n",
		"yaml.yaml":  "providers: [unterminated",
	} {
		if _, err := NewProviderCatalog(writeFile(t, name, body), ""); err == nil {
			t.Errorf("%s should fail", name)
		}
	}
	if _, err := NewProviderCatalog("", writeFile(t, "c.yaml", "openai: [not-a-cidr]\n")); err == nil {
		t.Error("bad CIDR should fail")
	}
}

func TestJA4ListAndAllowlist(t *testing.T) {
	good := writeFile(t, "ja4.yaml", "fingerprints:\n  t13d1516h2_8daaf6152771_e5627efa2ab1: python-httpx\n")
	l, err := LoadJA4List(good)
	if err != nil || l["t13d1516h2_8daaf6152771_e5627efa2ab1"] != "python-httpx" {
		t.Errorf("ja4 list: %v %v", l, err)
	}
	if _, err := LoadJA4List(writeFile(t, "bad.yaml", "fingerprints:\n  nope: x\n")); err == nil {
		t.Error("invalid fingerprint should fail")
	}
	a, err := NewAllowlist(config.AllowlistConfig{Hosts: []string{"10.1.0.0/16"}, Domains: []string{"*.corp.example", "update.vendor.example"}, Ports: []string{"123/udp", "8443"}, JA4: []string{"t13d1516h2_8daaf6152771_e5627efa2ab1"}})
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		src, dst string
		port     int
		proto    string
		name     string
		ja4      string
		want     bool
	}{
		{"10.1.2.3", "1.1.1.1", 443, "tcp", "", "", true},
		{"10.2.0.1", "10.1.9.9", 443, "tcp", "", "", true},
		{"10.2.0.1", "1.1.1.1", 443, "tcp", "a.corp.example", "", true},
		{"10.2.0.1", "1.1.1.1", 443, "tcp", "corp.example", "", false},
		{"10.2.0.1", "1.1.1.1", 443, "tcp", "update.vendor.example", "", true},
		{"10.2.0.1", "1.1.1.1", 443, "tcp", "x.update.vendor.example", "", true},
		{"10.2.0.1", "1.1.1.1", 123, "udp", "", "", true},
		{"10.2.0.1", "1.1.1.1", 123, "tcp", "", "", false},
		{"10.2.0.1", "1.1.1.1", 8443, "tcp", "", "", true},
		{"10.2.0.1", "1.1.1.1", 443, "tcp", "", "t13d1516h2_8daaf6152771_e5627efa2ab1", true},
		{"10.2.0.1", "1.1.1.1", 443, "tcp", "www.example.com", "", false},
	}
	for _, c := range checks {
		if got := a.Why(c.src, c.dst, c.port, c.proto, c.name, c.ja4) != ""; got != c.want {
			t.Errorf("Why(%s→%s:%d/%s %s %s) = %v, want %v", c.src, c.dst, c.port, c.proto, c.name, c.ja4, got, c.want)
		}
	}
	for _, bad := range []config.AllowlistConfig{{Hosts: []string{"nope"}}, {Ports: []string{"99999/tcp"}}, {Ports: []string{"53/icmp"}}} {
		if _, err := NewAllowlist(bad); err == nil {
			t.Errorf("allowlist %+v should fail", bad)
		}
	}
	f := writeFile(t, "allow.yaml", "hosts: [10.9.0.1]\ndomains: [x.example]\n")
	a, err = NewAllowlist(config.AllowlistConfig{File: f})
	if err != nil || !a.Host("10.9.0.1") || !a.Domain("x.example") {
		t.Errorf("allowlist file not merged: %v", err)
	}
	if _, err := NewAllowlist(config.AllowlistConfig{File: writeFile(t, "a2.yaml", "hostz: [1.2.3.4]\n")}); err == nil {
		t.Error("unknown allowlist key should fail")
	}
}

// ---------- operator behavior ----------

// agentSession: an agent working through a web app — actions every few
// seconds without rests, enumerating IDs, retrying failed requests with
// variants, across many endpoints.
func agentSession(src, dst string, start float64, rng *rand.Rand) []events.HTTP {
	var out []events.HTTP
	ts := start
	add := func(method, uri string, status int, reqLen int64) {
		out = append(out, events.HTTP{TS: ts, OrigH: src, RespH: dst, RespP: 80, Method: method, Host: "app.internal", URI: uri, Status: status, UserAgent: "python-httpx/0.27", ReqLen: reqLen})
		ts += 0.05 + rng.Float64()*0.1
	}
	next := func() { ts += 4 + rng.Float64()*6 }
	endpoints := []string{"/", "/robots.txt", "/api/v1/health", "/api/v1/me", "/api/v1/config", "/admin", "/admin/users", "/graphql", "/api/v1/debug", "/backup", "/api/v1/export", "/api/v1/settings", "/.env", "/api/v2/users", "/api/v1/tokens", "/api/v1/files", "/api/v1/audit"}
	for _, ep := range endpoints {
		st := 200
		if rng.Intn(3) == 0 {
			st = 403
		}
		add("GET", ep, st, 0)
		next()
	}
	for id := 1; id <= 20; id++ {
		add("GET", fmt.Sprintf("/api/v1/users/%d", id), 200, 0)
		next()
	}
	payloads := []string{"'", "' OR 1=1--", "1 UNION SELECT null", "admin'--", "%27%20OR%20%271", "1;sleep(5)"}
	for _, p := range payloads {
		add("GET", "/api/v1/search?q="+p, 500, 0)
		add("GET", "/api/v1/search?q="+p+"x", 400, 0)
		next()
	}
	for i := 0; i < 8; i++ {
		add("POST", "/api/v1/login", 401, int64(40+i*7))
		next()
	}
	return out
}

// humanSession: a person browsing: page loads with assets, think time, rests.
func humanSession(src, dst string, start float64, rng *rand.Rand) []events.HTTP {
	var out []events.HTTP
	ts := start
	pages := []string{"/", "/products", "/products/42", "/cart", "/account", "/help", "/products?page=2", "/blog/post-1", "/contact", "/about", "/products/17", "/search?q=shoes"}
	for i := 0; i < 14; i++ {
		page := pages[rng.Intn(len(pages))]
		out = append(out, events.HTTP{TS: ts, OrigH: src, RespH: dst, RespP: 80, Method: "GET", Host: "shop.internal", URI: page, Status: 200, UserAgent: "Mozilla/5.0"})
		for _, a := range []string{"/static/app.css", "/static/app.js", "/img/logo.png", "/img/hero.jpg"} {
			ts += 0.02 + rng.Float64()*0.05
			out = append(out, events.HTTP{TS: ts, OrigH: src, RespH: dst, RespP: 80, Method: "GET", Host: "shop.internal", URI: a, Status: 200, UserAgent: "Mozilla/5.0"})
		}
		think := 15 + rng.ExpFloat64()*40
		if i%4 == 3 {
			think = 180 + rng.Float64()*300
		}
		ts += think
	}
	return out
}

func scannerSession(src, dst string, start float64, ua string) []events.HTTP {
	var out []events.HTTP
	for i := 0; i < 400; i++ {
		st := 404
		if i%10 == 0 {
			st = 200
		}
		out = append(out, events.HTTP{TS: start + float64(i)*0.04, OrigH: src, RespH: dst, RespP: 80, Method: "GET", Host: "app.internal", URI: fmt.Sprintf("/probe/%x.php", i*2654435761%100000), Status: st, UserAgent: ua})
	}
	// Scanners keep going for a while.
	for i := 0; i < 50; i++ {
		out = append(out, events.HTTP{TS: start + 16 + float64(i)*6, OrigH: src, RespH: dst, RespP: 80, Method: "GET", Host: "app.internal", URI: fmt.Sprintf("/x%d", i), Status: 404, UserAgent: ua})
	}
	return out
}

func TestOperatorHTTP(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	agent := agentSession("10.40.0.5", "10.20.0.10", t0, rng)
	feat := AnalyzeHTTPSession(agent, 120)
	if feat.Tempo == 0 || feat.EnumFrac == 0 || feat.RetryFrac == 0 || feat.AgentScore < 0.5 {
		t.Errorf("agent features: %+v", feat)
	}
	rep := run(t, testEngine(t, nil), &events.Set{HTTP: agent})
	f := find(rep, DetOperator, ClassAgent)
	if f == nil || f.RuleID != "AEGIS-O01" || !IsAlert(f.Severity) {
		t.Fatalf("expected an agent finding: %+v", rep.Findings)
	}
	human := humanSession("10.40.0.6", "10.20.0.11", t0, rng)
	if feat := AnalyzeHTTPSession(human, 120); feat.Classification != ClassHuman {
		t.Errorf("human session classified %s: %+v", feat.Classification, feat)
	}
	if rep := run(t, testEngine(t, nil), &events.Set{HTTP: human}); len(rep.Findings) != 0 {
		t.Errorf("human session must not raise findings: %+v", rep.Findings)
	}
	for _, ua := range []string{"Mozilla/5.00 (Nikto/2.5.0)", "Mozilla/5.0"} {
		sc := scannerSession("10.40.0.7", "10.20.0.12", t0, ua)
		rep := run(t, testEngine(t, nil), &events.Set{HTTP: sc})
		if find(rep, DetOperator, ClassAgent) != nil {
			t.Errorf("scanner (UA %q) labeled as an agent", ua)
		}
		if f := find(rep, DetOperator, ClassScanner); f == nil || f.Severity != "info" {
			t.Errorf("scanner (UA %q) should be an informational scanner finding: %+v", ua, rep.Findings)
		}
	}
	// Short sessions are not judged.
	if rep := run(t, testEngine(t, nil), &events.Set{HTTP: agent[:20]}); len(rep.Findings) != 0 {
		t.Errorf("20 requests should be below the minimum: %+v", rep.Findings)
	}
	// Allowlisted source.
	if rep := run(t, testEngine(t, func(c *config.DetectConfig) { c.Allowlist.Hosts = []string{"10.40.0.5"} }), &events.Set{HTTP: agent}); len(rep.Findings) != 0 {
		t.Error("allowlisted source must be skipped")
	}
}

func TestTemplateAndEnumeration(t *testing.T) {
	tm, ids := template("GET", "/api/users/42/orders/7?b=2&a=1")
	if tm != "GET /api/users/{n}/orders/{n}?a&b" || len(ids) < 2 || ids[0] != 42 || ids[1] != 7 {
		t.Errorf("template = %q ids %v", tm, ids)
	}
	if n := sequentialRunMembers([]int64{1, 2, 3, 4, 9, 20, 21}); n != 4 {
		t.Errorf("sequential members = %d", n)
	}
	if n := sequentialRunMembers([]int64{5, 9, 2, 7}); n != 0 {
		t.Errorf("random ids counted as a run: %d", n)
	}
}

func sshPkts(rng *rand.Rand, typing bool, cmdGap float64, commands int) []events.Pkt {
	var p []events.Pkt
	ts := t0
	for i := 0; i < 10; i++ { // key exchange
		p = append(p, events.Pkt{T: ts, Dir: 1, Len: 500}, events.Pkt{T: ts + 0.01, Dir: -1, Len: 800})
		ts += 0.05
	}
	for c := 0; c < commands; c++ {
		if typing {
			for k := 0; k < 8+rng.Intn(10); k++ {
				p = append(p, events.Pkt{T: ts, Dir: 1, Len: 36}, events.Pkt{T: ts + 0.005, Dir: -1, Len: 36})
				ts += 0.08 + rng.Float64()*0.25
			}
		} else {
			p = append(p, events.Pkt{T: ts, Dir: 1, Len: 120 + rng.Intn(200)})
		}
		p = append(p, events.Pkt{T: ts + 0.2, Dir: -1, Len: 900})
		ts += cmdGap * (0.6 + 0.8*rng.Float64())
	}
	return p
}

func sshConn(src string, pkts []events.Pkt) events.Conn {
	return events.Conn{TS: pkts[0].T, UID: "SSH1", OrigH: src, OrigP: 51000, RespH: "10.20.0.30", RespP: 22, Proto: "tcp", Service: "ssh",
		Duration: pkts[len(pkts)-1].T - pkts[0].T, OrigBytes: 5000, RespBytes: 50000, OrigPkts: int64(len(pkts) / 2), RespPkts: int64(len(pkts) / 2), Pkts: pkts}
}

func TestOperatorSSH(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	agent := sshPkts(rng, false, 5, 40)
	if f := AnalyzeSSHTiming(agent, 120); f.TypingFrac > 0.1 || f.Commands < 30 {
		t.Errorf("agent ssh features: %+v", f)
	}
	rep := run(t, testEngine(t, nil), &events.Set{Conns: []events.Conn{sshConn("10.40.0.8", agent)}})
	if f := find(rep, DetOperator, ClassAgent); f == nil || f.RuleID != "AEGIS-O02" {
		t.Fatalf("expected an SSH agent finding: %+v", rep.Findings)
	}
	human := sshPkts(rng, true, 8, 30)
	if f := AnalyzeSSHTiming(human, 120); f.Classification != ClassHuman {
		t.Errorf("typing classified as %s: %+v", f.Classification, f)
	}
	if rep := run(t, testEngine(t, nil), &events.Set{Conns: []events.Conn{sshConn("10.40.0.8", human)}}); len(rep.Findings) != 0 {
		t.Errorf("typing session must not alert: %+v", rep.Findings)
	}
	// Scripted automation (commands well under a second apart) is not an agent.
	script := sshPkts(rng, false, 0.4, 300)
	if rep := run(t, testEngine(t, nil), &events.Set{Conns: []events.Conn{sshConn("10.40.0.8", script)}}); len(rep.Alerts()) != 0 {
		t.Errorf("machine-speed script must not be labeled an agent: %+v", rep.Findings)
	}
	if f := AnalyzeSSHTiming(agent[:10], 120); f.Commands != 0 {
		t.Error("handshake-only connection should yield no commands")
	}
}

func TestSSHBruteForce(t *testing.T) {
	s := &events.Set{}
	for i := 0; i < 30; i++ {
		s.Auth = append(s.Auth, events.Auth{TS: t0 + float64(i), Host: "web01", SrcIP: "203.0.113.9", User: "root", Service: "sshd"})
	}
	rep := run(t, testEngine(t, nil), s)
	f := find(rep, DetOperator, ClassBruteForce)
	if f == nil || f.Severity != "info" || f.RuleID != "AEGIS-O03" {
		t.Fatalf("expected informational brute force: %+v", rep.Findings)
	}
	s.Auth = append(s.Auth, events.Auth{TS: t0 + 31, Host: "web01", SrcIP: "203.0.113.9", User: "root", Service: "sshd", Success: true})
	rep = run(t, testEngine(t, nil), s)
	if f := find(rep, DetOperator, ClassBruteForce); f == nil || f.Severity != "low" {
		t.Errorf("guessing followed by success should be low: %+v", f)
	}
	// A few failures, or slow failures, are not brute force.
	slow := &events.Set{}
	for i := 0; i < 30; i++ {
		slow.Auth = append(slow.Auth, events.Auth{TS: t0 + float64(i)*600, Host: "web01", SrcIP: "10.0.0.5", User: "alice"})
	}
	if rep := run(t, testEngine(t, nil), slow); len(rep.Findings) != 0 {
		t.Errorf("slow failures flagged: %+v", rep.Findings)
	}
}

// ---------- correlation and store ----------

func TestCorrelation(t *testing.T) {
	rng := rand.New(rand.NewSource(6))
	s := &events.Set{HTTP: agentSession("10.40.0.20", "10.20.0.10", t0, rng)}
	tlsConn(s, "10.40.0.20", "192.0.2.10", "api.anthropic.com", t0+5, 3000, 40000)
	rep := run(t, testEngine(t, nil), s)
	c := find(rep, DetCorrelation, "")
	if c == nil || c.Severity != "high" || c.RuleID != "AEGIS-C01" || len(c.Related) != 2 {
		t.Fatalf("egress + operator should correlate high: %+v", rep.Findings)
	}
	if rep.Findings[0].Detector != DetCorrelation {
		t.Error("the correlated lead should sort first")
	}
	// All three signals → critical.
	for _, x := range periodic(30, 300, 3, rng) {
		tlsConn(s, "10.40.0.20", "198.51.100.40", "cdn.badcallback.example", x, 400, 900)
	}
	rep = run(t, testEngine(t, nil), s)
	if c := find(rep, DetCorrelation, ""); c == nil || c.Severity != "critical" {
		t.Errorf("three signals should be critical: %+v", c)
	}
	// One signal alone: no correlation.
	s = &events.Set{}
	tlsConn(s, "10.40.0.21", "192.0.2.10", "api.anthropic.com", t0, 3000, 40000)
	if rep := run(t, testEngine(t, nil), s); find(rep, DetCorrelation, "") != nil {
		t.Error("a single signal must not correlate")
	}
	// Disabled.
	s = &events.Set{HTTP: agentSession("10.40.0.20", "10.20.0.10", t0, rng)}
	tlsConn(s, "10.40.0.20", "192.0.2.10", "api.anthropic.com", t0+5, 3000, 40000)
	if rep := run(t, testEngine(t, func(c *config.DetectConfig) { c.Correlation.Enabled = false }), s); find(rep, DetCorrelation, "") != nil {
		t.Error("correlation disabled")
	}
}

func TestCorrelationAcrossDays(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	e := testEngine(t, nil)
	day1 := &events.Set{}
	tlsConn(day1, "10.40.0.30", "192.0.2.10", "api.openai.com", t0, 3000, 40000)
	rep := run(t, e, day1)
	if find(rep, DetCorrelation, "") != nil {
		t.Fatal("day 1 alone must not correlate")
	}
	day2 := beaconSet("10.40.0.30", "cb.example.net", "198.51.100.50", periodic(30, 300, 3, rng))
	for i := range day2.Conns {
		day2.Conns[i].TS += 86400
		day2.TLS[i].TS += 86400
	}
	rep = run(t, e, day2)
	if c := find(rep, DetCorrelation, ""); c == nil || c.Severity != "high" {
		t.Fatalf("egress on day 1 + beacon on day 2 should correlate through the store: %+v", rep.Findings)
	}
	// Outside the window: no correlation.
	e = testEngine(t, func(c *config.DetectConfig) { c.Correlation.WindowDays = 1 })
	run(t, e, day1)
	day9 := beaconSet("10.40.0.30", "cb.example.net", "198.51.100.50", periodic(30, 300, 3, rng))
	for i := range day9.Conns {
		day9.Conns[i].TS += 9 * 86400
		day9.TLS[i].TS += 9 * 86400
	}
	if rep := run(t, e, day9); find(rep, DetCorrelation, "") != nil {
		t.Error("signals 9 days apart with a 1-day window must not correlate")
	}
}

func TestFindingIDsStableAndNewKeys(t *testing.T) {
	mk := func() *events.Set {
		s := &events.Set{}
		tlsConn(s, "10.0.0.5", "192.0.2.10", "api.openai.com", t0, 2000, 30000)
		return s
	}
	e := testEngine(t, nil)
	r1 := run(t, e, mk())
	r2 := run(t, e, mk())
	if r1.Findings[0].ID != r2.Findings[0].ID || !strings.HasPrefix(r1.Findings[0].ID, "AEG-") {
		t.Errorf("IDs differ across runs: %s %s", r1.Findings[0].ID, r2.Findings[0].ID)
	}
	if len(r1.NewKeys) != 1 || len(r2.NewKeys) != 0 {
		t.Errorf("new keys: first %d, second %d", len(r1.NewKeys), len(r2.NewKeys))
	}
	// Escalation is new again.
	e.Cfg.Correlation.SingleSignalSeverity = "medium"
	if r3 := run(t, e, mk()); len(r3.NewKeys) != 1 {
		t.Error("a more severe repeat should count as new")
	}
}

func TestMemStore(t *testing.T) {
	m := NewMemStore()
	m.AddPairConns([]PairConn{{Src: "a", Dst: "b", TS: 10}, {Src: "a", Dst: "b", TS: 20}, {Src: "a", Dst: "c", TS: 30}})
	m.AddPairConns([]PairConn{{Src: "a", Dst: "b", TS: 20}})
	h, _ := m.PairHistory("a", "b", 15)
	if len(h) != 1 || h[0].TS != 20 {
		t.Errorf("history = %+v", h)
	}
	f := Finding{Detector: DetBeacon, Class: ClassBeacon, Host: "a", Peer: "b", Severity: "low", FirstSeen: t0, LastSeen: t0}
	f.finalize()
	fresh, _ := m.SaveFindings([]Finding{f})
	again, _ := m.SaveFindings([]Finding{f})
	if len(fresh) != 1 || len(again) != 0 {
		t.Errorf("fresh %v again %v", fresh, again)
	}
	got, _ := m.HostFindings("a", t0-1)
	if len(got) != 1 {
		t.Errorf("host findings = %d", len(got))
	}
	if got, _ := m.HostFindings("a", t0+10); len(got) != 0 {
		t.Error("findings before since should be excluded")
	}
}

// ---------- calibration ----------

func TestFitLogistic(t *testing.T) {
	var x []float64
	var y []bool
	rng := rand.New(rand.NewSource(8))
	for i := 0; i < 400; i++ {
		s := rng.Float64()
		x = append(x, s)
		y = append(y, rng.Float64() < s) // true probability = score
	}
	p, err := FitLogistic(x, y)
	if err != nil {
		t.Fatal(err)
	}
	if p.A <= 0 {
		t.Errorf("slope should be positive: %+v", p)
	}
	mid := sigmoid(p.A*0.5 + p.B)
	if math.Abs(mid-0.5) > 0.1 {
		t.Errorf("P(0.5) = %.2f, want ≈0.5", mid)
	}
	// All positives: a flat curve below 1.
	p, err = FitLogistic([]float64{0.6, 0.7, 0.8, 0.9}, []bool{true, true, true, true})
	if err != nil || p.A != 0 || sigmoid(p.B) >= 1 || sigmoid(p.B) < 0.7 {
		t.Errorf("all-positive fit = %+v %v", p, err)
	}
	// Inverted data never produces a negative slope.
	p, _ = FitLogistic([]float64{0.9, 0.8, 0.2, 0.1, 0.85, 0.15}, []bool{false, false, true, true, false, true})
	if p.A < 0 {
		t.Errorf("negative slope: %+v", p)
	}
	if _, err := FitLogistic([]float64{1, 2}, []bool{true, false}); err == nil {
		t.Error("too few samples should fail")
	}
	if _, err := FitLogistic([]float64{1, 2, 3, 4}, []bool{true}); err == nil {
		t.Error("length mismatch should fail")
	}
}

func TestCalibrationLoadAndApply(t *testing.T) {
	c, err := LoadCalibration("")
	if err != nil {
		t.Fatalf("built-in calibration: %v", err)
	}
	if c.Version == "" {
		t.Error("built-in calibration has no version")
	}
	f := writeFile(t, "cal.json", `{"version":"1","params":{"beacon":{"a":10,"b":-5},"llm_egress/unapproved_api":{"a":0,"b":2}}}`)
	c, err = LoadCalibration(f)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Confidence(DetBeacon, ClassBeacon, 0.5); math.Abs(got-0.5) > 1e-9 {
		t.Errorf("beacon 0.5 → %v", got)
	}
	if got := c.Confidence(DetLLMEgress, ClassUnapprovedAPI, 0.1); math.Abs(got-sigmoid(2)) > 1e-9 {
		t.Errorf("class-level params not used: %v", got)
	}
	if got := c.Confidence(DetOperator, ClassAgent, 0.42); got != 0.42 {
		t.Errorf("uncalibrated detector should pass the raw score: %v", got)
	}
	if _, err := LoadCalibration(writeFile(t, "bad.json", "{not json")); err == nil {
		t.Error("bad calibration file should fail")
	}
	if _, err := LoadCalibration("/nonexistent.json"); err == nil {
		t.Error("missing calibration file should fail")
	}
	brier, ece := CalibrationQuality([]float64{1, 0, 1, 0}, []bool{true, false, true, false})
	if brier != 0 || ece != 0 {
		t.Errorf("perfect predictions: brier %v ece %v", brier, ece)
	}
	brier, _ = CalibrationQuality([]float64{1, 1}, []bool{false, false})
	if brier != 1 {
		t.Errorf("worst predictions: brier %v", brier)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	cfg := config.DefaultDetectConfig()
	cfg.InternalNets = []string{"not-a-net"}
	if _, err := New(cfg, nil); err == nil {
		t.Error("bad internal net should fail")
	}
	cfg = config.DefaultDetectConfig()
	cfg.Correlation.SingleSignalSeverity = "apocalyptic"
	if _, err := New(cfg, nil); err == nil {
		t.Error("bad severity should fail")
	}
	cfg = config.DefaultDetectConfig()
	cfg.Egress.ProvidersFile = "/nonexistent/providers.yaml"
	if _, err := New(cfg, nil); err == nil {
		t.Error("missing providers file should fail")
	}
}

func TestEmptyInput(t *testing.T) {
	rep := run(t, testEngine(t, nil), &events.Set{})
	if len(rep.Findings) != 0 || len(rep.Alerts()) != 0 {
		t.Errorf("empty input produced findings: %+v", rep.Findings)
	}
}

func TestStripPortAndDomainMatch(t *testing.T) {
	for in, want := range map[string]string{"a.example:8080": "a.example", "a.example": "a.example", "[::1]:443": "[::1]:443", "10.0.0.1:80": "10.0.0.1"} {
		if got := stripPort(in); got != want {
			t.Errorf("stripPort(%s) = %s, want %s", in, got, want)
		}
	}
}
