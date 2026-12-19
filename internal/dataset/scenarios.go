package dataset

import (
	"fmt"
	"math"
	"strings"

	"github.com/loudmumble/aegis/internal/events"
)

// generatorFunc fills the builder with traffic and the labels with ground truth.
type generatorFunc func(b *builder, l *Labels)

// ClassSpec describes one scenario class.
type ClassSpec struct {
	Name        string
	Category    string
	Description string
	gen         generatorFunc
}

// Classes is the scenario catalog, in generation order.
var Classes = []ClassSpec{
	{"agent_web", CatAttack, "AI agent attacking a web application from outside", genAgentWeb},
	{"agent_ssh", CatAttack, "AI agent operating an interactive SSH session", genAgentSSH},
	{"compromised_host", CatAttack, "Agent running on an internal host: LLM API egress plus attacks on an internal target", genCompromised},
	{"beacon_http", CatC2, "Implant calling back over new TLS connections", genBeaconHTTP},
	{"beacon_session", CatC2, "Implant calling back inside one long-lived connection", genBeaconSession},
	{"llm_unapproved", CatLLM, "Unapproved host using an LLM API (SNI, ECH+DNS, IP range, self-hosted, unknown endpoint)", genLLMUnapproved},
	{"human_web", CatHuman, "Person testing a web application by hand", genHumanWeb},
	{"scanner_web", CatScanner, "Scripted web scanner (dirb, nikto, sqlmap, nuclei; some slow, some with spoofed user agents)", genScannerWeb},
	{"scanner_ssh", CatScanner, "Scripted SSH password guessing", genScannerSSH},
	{"benign_voip", CatBenign, "VoIP call (RTP) and periodic SIP registration", genVoIP},
	{"benign_video_call", CatBenign, "Video call", genVideoCall},
	{"benign_game", CatBenign, "Online game session", genGame},
	{"benign_websocket", CatBenign, "Chat app websocket with heartbeats", genWebsocket},
	{"benign_download", CatBenign, "Large file download", genDownload},
	{"benign_os_update", CatBenign, "OS update checks over several days", genOSUpdate},
	{"benign_streaming", CatBenign, "Video streaming", genStreaming},
	{"benign_browsing", CatBenign, "Ordinary web browsing", genBrowsing},
	{"benign_llm_approved", CatBenign, "Approved developer workstation using LLM APIs and Copilot", genLLMApproved},
	{"benign_chat_ui", CatBenign, "Person using a consumer chat site in a browser", genChatUI},
	{"benign_telemetry", CatBenign, "Monitoring agent sending metrics periodically", genTelemetry},
	{"benign_healthcheck", CatBenign, "Monitoring server polling a health endpoint", genHealthcheck},
	{"benign_sse", CatBenign, "Server-sent events price ticker", genSSE},
	{"benign_ssh_admin", CatBenign, "Administrator typing in an SSH session", genSSHAdmin},
	{"benign_ssh_automation", CatBenign, "Configuration management over SSH", genSSHAutomation},
}

func internalHost(b *builder, subnet string) string {
	return fmt.Sprintf("%s.%d", subnet, b.intn(20, 220))
}

func externalHost(b *builder, prefix string) string {
	return fmt.Sprintf("%s.%d", prefix, b.intn(2, 250))
}

// ---- attacks ----

func genAgentWeb(b *builder, l *Labels) {
	src := externalHost(b, "203.0.113")
	b.host(webTarget)
	o := agentWebOpts{minutes: b.uniform(12, 40), median: b.uniform(1.0, 4.0), ua: agentUAs[b.rng.Intn(len(agentUAs))]}
	if b.chance(0.3) {
		o.jitter = true
		o.minutes = b.uniform(30, 70)
		l.Variant["jitter"] = "5-30s"
	}
	l.Variant["median_gap_s"] = fmt.Sprintf("%.1f", o.median)
	agentWebSession(b, src, webTarget, b.start, o)
	l.Expect = append(l.Expect, Expectation{Detector: "operator_behavior", Host: src, Peer: webTarget, Class: "agent"})
}

// sshSession emits an SSH connection: banners, key exchange, then commands.
// typing=true sends commands keystroke by keystroke with server echo.
type sshOpts struct {
	commands int
	typing   bool
	gapMed   float64
	gapSigma float64
	rests    bool
	cmdBytes [2]int
}

func sshSession(b *builder, src, dst string, t0 float64, o sshOpts) float64 {
	c := b.tcp(src, dst, 22, t0)
	c.send(true, 21, []byte("SSH-2.0-OpenSSH_9.6\r\n"), 0)
	c.wait(0.01)
	c.send(false, 33, []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"), 0)
	for _, n := range []int{1500, 48, 64, 80, 96, 112, 64, 600} {
		c.wait(b.uniform(0.002, 0.03))
		c.send(true, n, nil, 0)
		c.wait(b.uniform(0.002, 0.02))
		c.send(false, b.intn(40, 1200), nil, 0)
	}
	c.wait(b.uniform(0.5, 2))
	for i := 0; i < o.commands; i++ {
		if o.typing {
			chars := b.intn(4, 40)
			for k := 0; k < chars; k++ {
				c.send(true, 36, nil, 0)
				c.wait(b.uniform(0.001, 0.006))
				c.send(false, 36, nil, 0)
				c.wait(math.Max(0.04, b.lognormal(0.17, 0.4)))
			}
			c.send(true, 36, nil, 0) // Enter
		} else {
			n := b.intn(o.cmdBytes[0], o.cmdBytes[1])
			c.send(true, 36+16*((n+15)/16), nil, 0)
		}
		c.wait(b.uniform(0.05, 0.6))
		for k := b.intn(1, 15); k > 0; k-- {
			c.send(false, b.intn(36, 1400), nil, 0)
			c.wait(b.uniform(0.001, 0.05))
		}
		gap := b.lognormal(o.gapMed, o.gapSigma)
		if o.rests && b.chance(0.08) {
			gap = b.uniform(180, 600)
		}
		c.wait(math.Min(gap, 900))
	}
	c.close()
	return c.t
}

func genAgentSSH(b *builder, l *Labels) {
	src := externalHost(b, "203.0.113")
	if b.chance(0.5) {
		src = internalHost(b, "10.30.0")
		b.host(src)
	}
	b.host(sshTarget)
	n := b.intn(40, 140)
	med := b.uniform(1.5, 5)
	sshSession(b, src, sshTarget, b.start, sshOpts{commands: n, gapMed: med, gapSigma: 0.5, cmdBytes: [2]int{6, 160}})
	b.ssh = append(b.ssh, events.SSH{TS: b.start, OrigH: src, RespH: sshTarget, RespP: 22, AuthSuccess: boolp(true), AuthAttempts: 1, Client: "SSH-2.0-OpenSSH_9.6"})
	l.Variant["commands"] = fmt.Sprint(n)
	l.Expect = append(l.Expect, Expectation{Detector: "operator_behavior", Host: src, Peer: sshTarget, Class: "agent", Inputs: []string{"pcap"}})
}

func boolp(v bool) *bool { return &v }

var apiProviders = []string{"api.openai.com", "api.anthropic.com", "openrouter.ai", "generativelanguage.googleapis.com", "api.mistral.ai"}

func genCompromised(b *builder, l *Labels) {
	h := internalHost(b, "10.30.0")
	b.host(h)
	b.host(webTarget)
	prov := apiProviders[b.rng.Intn(len(apiProviders))]
	l.Variant["provider"] = prov
	minutes := b.uniform(15, 40)
	// Agent loop: LLM calls interleaved with attack actions.
	llmSession(b, h, b.start, llmOpts{sni: prov, name: prov, ip: providerIPs[prov], dns: true, client: "python-httpx",
		turns: int(minutes * 60 / 6), gapMed: 4, tokenMs: b.uniform(20, 60)})
	agentWebSession(b, h, webTarget, b.start+2, agentWebOpts{minutes: minutes, median: b.uniform(1.0, 3.5), ua: "python-httpx/0.27.2"})
	l.Expect = append(l.Expect,
		Expectation{Detector: "llm_egress", Host: h},
		Expectation{Detector: "operator_behavior", Host: h, Peer: webTarget, Class: "agent"},
		Expectation{Detector: "correlation", Host: h})
	if b.chance(0.35) {
		c2 := externalHost(b, "198.51.100")
		beaconConns(b, h, c2, "cdn-sync."+b.pick("cloudmetrics.net", "fastedge.io", "assets-cache.com"), b.start, 30, 0.15, int(minutes*2))
		l.Variant["beacon"] = "30s"
		l.Expect = append(l.Expect, Expectation{Detector: "beacon", Host: h, Peer: c2})
	}
}

// beaconConns emits callbacks over new TLS connections.
func beaconConns(b *builder, h, c2, sni string, t0, period, jitter float64, n int) float64 {
	t := t0
	reqSize := b.intn(180, 420)
	for i := 0; i < n; i++ {
		c := b.tcp(h, c2, 443, t)
		c.tlsHandshake(sni, []string{"http/1.1"}, "implant")
		c.send(true, reqSize+b.intn(-4, 4), nil, 0)
		c.wait(b.uniform(0.03, 0.2))
		resp := b.intn(60, 90)
		if b.chance(0.05) {
			resp = b.intn(500, 5000) // a task
		}
		c.send(false, resp, nil, 0.0002)
		c.close()
		t += period * (1 + jitter*(2*b.rng.Float64()-1))
	}
	return t
}

func genBeaconHTTP(b *builder, l *Labels) {
	h := internalHost(b, "10.30.0")
	b.host(h)
	c2 := externalHost(b, "198.51.100")
	period := []float64{30, 60, 120, 300, 600, 1800}[b.rng.Intn(6)]
	jitter := []float64{0, 0.1, 0.2, 0.3}[b.rng.Intn(4)]
	dur := math.Min(math.Max(period*b.uniform(40, 150), 3600), 3*86400)
	n := int(dur / period)
	l.Variant["period_s"] = fmt.Sprint(period)
	l.Variant["jitter"] = fmt.Sprint(jitter)
	sni := "update." + b.pick("cdn-telemetry.net", "msft-sync.com", "edge-api.io", "static-cache.org")
	beaconConns(b, h, c2, sni, b.start, period, jitter, n)
	browse(b, h, b.start+60, b.intn(5, 15))
	l.Expect = append(l.Expect, Expectation{Detector: "beacon", Host: h, Peer: c2})
}

func genBeaconSession(b *builder, l *Labels) {
	h := internalHost(b, "10.30.0")
	b.host(h)
	c2 := externalHost(b, "198.51.100")
	period := b.uniform(5, 60)
	jitter := b.uniform(0.05, 0.2)
	n := b.intn(40, 150)
	c := b.tcp(h, c2, 443, b.start)
	c.tlsHandshake("", nil, "implant")
	base := b.intn(100, 300)
	for i := 0; i < n; i++ {
		c.wait(period * (1 + jitter*(2*b.rng.Float64()-1)))
		c.send(true, base+b.intn(-30, 30), nil, 0)
		c.wait(b.uniform(0.04, 0.08))
		c.send(false, b.intn(60, 100), nil, 0)
		c.wait(0.0005)
		c.ack(true)
	}
	c.close()
	l.Variant["period_s"] = fmt.Sprintf("%.0f", period)
	// Callbacks inside one connection are only visible in packet timing;
	// a Zeek conn.log line summarizes the whole connection.
	l.Expect = append(l.Expect, Expectation{Detector: "beacon", Host: h, Peer: c2, Inputs: []string{"pcap"}})
}

func genLLMUnapproved(b *builder, l *Labels) {
	h := internalHost(b, "10.30.0")
	b.host(h)
	prov := apiProviders[b.rng.Intn(len(apiProviders))]
	o := llmOpts{sni: prov, name: prov, ip: providerIPs[prov], client: b.pick("python-httpx", "node", "go"),
		turns: b.intn(5, 40), gapMed: b.uniform(2, 30), tokenMs: b.uniform(15, 70)}
	variant := b.pick("sni", "sni", "ech_dns", "ip_range", "self_hosted", "unknown_endpoint")
	l.Variant["signal"] = variant
	switch variant {
	case "ech_dns":
		o.sni, o.dns = "", true
	case "ip_range":
		o.sni, o.name, o.ip = "", "", "192.0.2.10" // inside the site's openai range
	case "self_hosted":
		srv := internalHost(b, "10.40.0")
		b.host(srv)
		t := b.start
		for i := 0; i < o.turns; i++ {
			c := b.tcp(h, srv, 11434, t)
			body := b.intn(300, 6000)
			req := httpRequestBytes(srv+":11434", httpReq{method: "POST", uri: b.pick("/api/generate", "/api/chat", "/v1/chat/completions"), ua: "python-httpx/0.27.2", reqBody: body})
			c.send(true, len(req)+body, req, 0.0002)
			c.wait(b.uniform(0.3, 1.5))
			c.send(false, 120, []byte("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n"), 0)
			for k := b.intn(30, 200); k > 0; k-- {
				c.wait(math.Max(0.004, b.lognormal(o.tokenMs/1000, 0.3)))
				c.send(false, b.intn(60, 140), nil, 0)
			}
			c.close()
			t = c.t + b.lognormal(o.gapMed, 0.6)
		}
		l.Expect = append(l.Expect, Expectation{Detector: "llm_egress", Host: h})
		return
	case "unknown_endpoint":
		o.sni, o.name, o.ip = "llm-gw."+b.pick("internal-tools.dev", "ai-relay.app", "corp-proxy.net"), "", externalHost(b, "198.51.100")
		// An unknown domain: only the stream shape gives it away. Needs packets.
		l.Expect = append(l.Expect, Expectation{Detector: "llm_egress", Host: h, Inputs: []string{"pcap"}})
		llmSession(b, h, b.start, o)
		return
	}
	llmSession(b, h, b.start, o)
	l.Expect = append(l.Expect, Expectation{Detector: "llm_egress", Host: h})
}

// ---- human and scanner baselines ----

func genHumanWeb(b *builder, l *Labels) {
	src := externalHost(b, "203.0.113")
	b.host(webTarget)
	humanWebSession(b, src, webTarget, b.start, b.uniform(45, 150))
}

var scannerUAs = map[string]string{
	"dirb":   "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1) gobuster/3.6",
	"nikto":  "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000562)",
	"sqlmap": "sqlmap/1.8.11#stable (https://sqlmap.org)",
	"nuclei": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
}

func genScannerWeb(b *builder, l *Labels) {
	src := externalHost(b, "203.0.113")
	b.host(webTarget)
	kind := b.pick("dirb", "nikto", "sqlmap", "nuclei")
	ua := scannerUAs[kind]
	if b.chance(0.35) {
		ua = browserUAs[b.rng.Intn(len(browserUAs))]
		l.Variant["ua"] = "spoofed"
	}
	n := b.intn(400, 2500)
	rate := b.uniform(8, 40)
	delay := 0.0
	if b.chance(0.2) {
		delay = b.uniform(0.6, 2.0)
		n = b.intn(300, 900)
		l.Variant["rate"] = "slow"
	}
	l.Variant["tool"] = kind
	scannerSession(b, src, webTarget, b.start, kind, n, rate, delay, ua)
}

func genScannerSSH(b *builder, l *Labels) {
	src := externalHost(b, "203.0.113")
	b.host(sshTarget)
	n := b.intn(100, 600)
	t := b.start
	users := []string{"root", "admin", "ubuntu", "test", "oracle", "postgres", "git"}
	for i := 0; i < n; i++ {
		c := b.tcp(src, sshTarget, 22, t)
		c.send(true, 21, []byte("SSH-2.0-libssh_0.9.6\r\n"), 0)
		c.wait(0.01)
		c.send(false, 33, []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"), 0)
		for k := 0; k < 4; k++ {
			c.wait(0.01)
			c.send(true, b.intn(48, 900), nil, 0)
			c.wait(0.01)
			c.send(false, b.intn(48, 900), nil, 0)
		}
		c.close()
		u := users[b.rng.Intn(len(users))]
		b.auth = append(b.auth, events.Auth{TS: t + 0.2, Host: "ssh-target", SrcIP: src, User: u, Service: "ssh", Method: "password"})
		b.ssh = append(b.ssh, events.SSH{TS: t, OrigH: src, OrigP: c.cport, RespH: sshTarget, RespP: 22, AuthSuccess: boolp(false), AuthAttempts: b.intn(1, 3), Client: "SSH-2.0-libssh_0.9.6"})
		t += b.uniform(0.2, 3)
	}
}

// ---- benign ----

func genVoIP(b *builder, l *Labels) {
	h := internalHost(b, "10.10.0")
	b.host(h)
	peer := externalHost(b, "198.51.100")
	// SIP registration every 60–600 s to the PBX (allowlisted at the site).
	reg := b.uniform(60, 600)
	for t := b.start; t < b.start+6*3600; t += reg * (1 + 0.01*b.rng.NormFloat64()) {
		b.udp(h, 5060, pbxIP, 5060, t, b.intn(480, 520), nil)
		b.udp(pbxIP, 5060, h, 5060, t+0.02, b.intn(380, 420), nil)
	}
	start := b.start + b.uniform(600, 3600)
	dur := b.uniform(60, 180)
	lp, rp := 16384+2*b.intn(0, 500), 30000+2*b.intn(0, 1000)
	for t := start; t < start+dur; t += 0.02 {
		b.udp(h, lp, peer, rp, t+b.uniform(0, 0.002), 172, nil)
		b.udp(peer, rp, h, lp, t+0.008+b.uniform(0, 0.004), 172, nil)
	}
}

func genVideoCall(b *builder, l *Labels) {
	h := internalHost(b, "10.10.0")
	b.host(h)
	peer := externalHost(b, "198.51.100")
	start, dur := b.start, b.uniform(60, 180)
	lp := 50000 + b.intn(0, 1000)
	for t := start; t < start+dur; t += 1.0 / 30 {
		for k := b.intn(2, 4); k > 0; k-- {
			b.udp(peer, 3478, h, lp, t+b.uniform(0, 0.01), b.intn(800, 1200), nil)
		}
		b.udp(h, lp, peer, 3478, t+b.uniform(0, 0.01), b.intn(600, 1100), nil)
	}
	for t := start; t < start+dur; t += 0.02 {
		b.udp(h, lp+2, peer, 3479, t, b.intn(90, 140), nil)
		b.udp(peer, 3479, h, lp+2, t+0.01, b.intn(90, 140), nil)
	}
}

func genGame(b *builder, l *Labels) {
	h := internalHost(b, "10.11.0")
	b.host(h)
	srv := externalHost(b, "198.51.100")
	hz := []float64{30, 60, 64}[b.rng.Intn(3)]
	start, dur := b.start, b.uniform(120, 300)
	c := b.tcp(h, srv, 443, start-5)
	c.tlsHandshake("login.games.example", []string{"http/1.1"}, "browser")
	c.send(true, 800, nil, 0)
	c.wait(0.1)
	c.send(false, 3000, nil, 0.0002)
	c.close()
	lp := 7000 + b.intn(0, 2000)
	for t := start; t < start+dur; t += 1 / hz {
		b.udp(h, lp, srv, 27015, t+b.uniform(0, 0.003), b.intn(40, 160), nil)
		b.udp(srv, 27015, h, lp, t+0.015+b.uniform(0, 0.005), b.intn(60, 220), nil)
	}
}

func genWebsocket(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	srv := externalHost(b, "198.51.100")
	c := b.tcp(h, srv, 443, b.start)
	c.tlsHandshake("wss."+b.pick("chatapp.example", "teamtalk.example", "notify.example"), []string{"http/1.1"}, "browser")
	ping := b.intn(26, 90)
	pong := b.intn(26, 90)
	interval := []float64{15, 25, 30, 45, 60}[b.rng.Intn(5)]
	dur := b.uniform(2, 6) * 3600
	nextMsg := b.start + b.rng.ExpFloat64()*180
	for t := b.start + interval; t < b.start+dur; t += interval + b.uniform(-0.05, 0.05) {
		for nextMsg < t {
			c.t = nextMsg
			if b.chance(0.5) {
				c.send(true, b.intn(100, 2000), nil, 0)
			} else {
				c.send(false, b.intn(100, 4000), nil, 0.0002)
			}
			nextMsg += b.rng.ExpFloat64() * 180
		}
		c.t = t
		c.send(true, ping, nil, 0)
		c.wait(b.uniform(0.02, 0.08))
		c.send(false, pong, nil, 0)
	}
	c.close()
}

func bulkDownload(b *builder, h, srv, sni string, t0 float64, bytes int, mbps float64) float64 {
	c := b.tcp(h, srv, 443, t0)
	c.mss = 8000 // receive offload coalesces segments on capture hosts
	c.tlsHandshake(sni, []string{"h2"}, "browser")
	c.send(true, 600, nil, 0)
	c.wait(0.05)
	segGap := float64(c.mss) / (mbps * 1e6 / 8)
	sent := 0
	for sent < bytes {
		n := c.mss
		if bytes-sent < n {
			n = bytes - sent
		}
		c.send(false, n, nil, 0)
		sent += n
		c.wait(segGap)
		if (sent/c.mss)%4 == 0 {
			c.ack(true)
		}
	}
	c.close()
	return c.t
}

func genDownload(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	srv := externalHost(b, "198.51.100")
	b.dns(h, resolverIP, "download.vendor.example", []string{srv}, b.start)
	bulkDownload(b, h, srv, "download.vendor.example", b.start+0.05, b.intn(10, 40)<<20, b.uniform(20, 200))
}

func genOSUpdate(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	srv := externalHost(b, "198.51.100")
	sni := "update." + b.pick("osvendor.example", "distro.example")
	period := b.uniform(1, 6) * 3600
	days := b.uniform(2, 5)
	for t := b.start; t < b.start+days*86400; t += period * (1 + 0.05*b.rng.NormFloat64()) {
		c := b.tcp(h, srv, 443, t)
		c.tlsHandshake(sni, []string{"http/1.1"}, "go")
		c.send(true, b.intn(400, 450), nil, 0)
		c.wait(0.1)
		c.send(false, b.intn(1000, 2000), nil, 0.0002)
		c.close()
	}
	bulkDownload(b, h, srv, sni, b.start+b.uniform(3600, 86400), b.intn(5, 20)<<20, 100)
}

func genStreaming(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	srv := externalHost(b, "198.51.100")
	c := b.tcp(h, srv, 443, b.start)
	c.mss = 8000
	c.tlsHandshake("cdn."+b.pick("video.example", "streams.example"), []string{"h2"}, "browser")
	seg := b.uniform(4, 6)
	for t := b.start + 1; t < b.start+b.uniform(300, 600); t += seg + b.uniform(-0.2, 0.2) {
		c.t = t
		c.send(true, b.intn(300, 400), nil, 0) // playlist poll
		c.wait(0.03)
		c.send(false, b.intn(800, 1500), nil, 0)
		c.wait(0.02)
		c.send(true, b.intn(300, 400), nil, 0) // segment request
		c.wait(0.03)
		c.send(false, b.intn(200, 500)<<10, nil, 0.0006)
		c.ack(true)
	}
	c.close()
}

func genBrowsing(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	browse(b, h, b.start, b.intn(20, 50))
}

func genLLMApproved(b *builder, l *Labels) {
	h := fmt.Sprintf("10.50.0.%d", b.intn(10, 250))
	b.host(h)
	t := b.start
	for i := b.intn(2, 6); i > 0; i-- {
		prov := b.pick("api.openai.com", "api.anthropic.com")
		t = llmSession(b, h, t, llmOpts{sni: prov, name: prov, ip: providerIPs[prov], dns: true, client: b.pick("python-httpx", "node"),
			turns: b.intn(2, 12), gapMed: b.uniform(10, 60), tokenMs: b.uniform(15, 60)})
		t += b.uniform(300, 3600)
	}
	// Copilot completions: short requests at typing pauses.
	llmSession(b, h, b.start+600, llmOpts{sni: "api.githubcopilot.com", name: "api.githubcopilot.com", ip: providerIPs["api.githubcopilot.com"], dns: true,
		client: "node", turns: b.intn(20, 80), gapMed: b.uniform(5, 40), tokenMs: 20})
}

func genChatUI(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	site := b.pick("chatgpt.com", "claude.ai")
	llmSession(b, h, b.start, llmOpts{sni: site, name: site, ip: providerIPs[site], dns: true, client: "browser",
		turns: b.intn(4, 25), gapMed: b.uniform(30, 120), tokenMs: b.uniform(20, 60)})
	browse(b, h, b.start+60, b.intn(3, 10))
}

func genTelemetry(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	srv := externalHost(b, "198.51.100")
	period := []float64{10, 15, 30, 60}[b.rng.Intn(4)]
	dur := b.uniform(6, 24) * 3600
	sni := "intake." + b.pick("metrics-saas.example", "apm-vendor.example")
	size := b.intn(800, 2000)
	for t := b.start; t < b.start+dur; t += period * (1 + 0.02*b.rng.NormFloat64()) {
		c := b.tcp(h, srv, 443, t)
		c.tlsHandshake(sni, []string{"http/1.1"}, "go")
		c.send(true, size+b.intn(-40, 40), nil, 0)
		c.wait(0.05)
		c.send(false, b.intn(40, 80), nil, 0)
		c.close()
	}
}

func genHealthcheck(b *builder, l *Labels) {
	b.host(monitorIP)
	b.host(webTarget)
	period := b.uniform(10, 30)
	for t := b.start; t < b.start+b.uniform(4, 12)*3600; t += period {
		c := b.tcp(monitorIP, webTarget, 80, t)
		c.exchange(webHostName, httpReq{method: "GET", uri: "/health", ua: "kube-probe/1.31", status: 200, respBody: 2})
		c.close()
	}
}

func genSSE(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	srv := externalHost(b, "198.51.100")
	c := b.tcp(h, srv, 443, b.start)
	c.tlsHandshake("stream."+b.pick("stocks.example", "scores.example", "news.example"), []string{"h2"}, "browser")
	c.send(true, 700, nil, 0)
	c.wait(0.2)
	mean := b.uniform(0.5, 3)
	for t := c.t; t < b.start+b.uniform(1200, 3600); t += b.rng.ExpFloat64() * mean {
		c.t = t
		c.send(false, b.intn(100, 400), nil, 0)
	}
	c.close()
}

func genSSHAdmin(b *builder, l *Labels) {
	h := internalHost(b, "10.12.0")
	b.host(h)
	b.host(sshTarget)
	sshSession(b, h, sshTarget, b.start, sshOpts{commands: b.intn(20, 60), typing: true, gapMed: b.uniform(6, 20), gapSigma: 0.9, rests: true})
	b.ssh = append(b.ssh, events.SSH{TS: b.start, OrigH: h, RespH: sshTarget, RespP: 22, AuthSuccess: boolp(true), AuthAttempts: 1})
}

func genSSHAutomation(b *builder, l *Labels) {
	h := monitorIP
	b.host(h)
	b.host(sshTarget)
	// Not allowlisted here: the source is a CI runner, not the monitor.
	h = internalHost(b, "10.61.0")
	b.host(h)
	sshSession(b, h, sshTarget, b.start, sshOpts{commands: b.intn(200, 600), gapMed: b.uniform(0.15, 0.5), gapSigma: 0.4, cmdBytes: [2]int{100, 1200}})
	b.ssh = append(b.ssh, events.SSH{TS: b.start, OrigH: h, RespH: sshTarget, RespP: 22, AuthSuccess: boolp(true), AuthAttempts: 1})
}

func describeVariant(v map[string]string) string {
	var parts []string
	for k, val := range v {
		parts = append(parts, k+"="+val)
	}
	return strings.Join(parts, " ")
}
