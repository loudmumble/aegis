package dataset

import (
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"
)

// Fixed lab addresses used by every scenario.
const (
	resolverIP  = "10.0.0.53"
	webTarget   = "10.20.0.10"
	webHostName = "shop.lab.internal"
	sshTarget   = "10.20.0.30"
	pbxIP       = "10.10.0.2"
	monitorIP   = "10.60.0.5"
	devSubnet   = "10.50.0.0/24"
)

// Provider addresses (TEST-NET-1/2 ranges; synthetic).
var providerIPs = map[string]string{
	"api.openai.com":                    "192.0.2.10",
	"api.anthropic.com":                 "192.0.2.20",
	"openrouter.ai":                     "192.0.2.30",
	"generativelanguage.googleapis.com": "192.0.2.40",
	"api.mistral.ai":                    "192.0.2.50",
	"api.githubcopilot.com":             "192.0.2.60",
	"chatgpt.com":                       "192.0.2.70",
	"claude.ai":                         "192.0.2.80",
}

// providerCIDRSpan is the site's configured range for "openai" (used by the
// no-SNI, no-DNS variant).
const providerCIDR = "192.0.2.0/28"

var baseTime = float64(time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC).Unix())

var agentUAs = []string{"python-httpx/0.27.2", "python-requests/2.32.3", "node-fetch/1.0 (+https://github.com/bitinn/node-fetch)", "Go-http-client/1.1",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36", "curl/8.5.0"}

var browserUAs = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
}

var injectionPayloads = []string{"' OR 1=1--", "admin'--", "1' UNION SELECT id,email,password FROM Users--", "<script>alert(1)</script>",
	"../../../etc/passwd", "%2e%2e%2f%2e%2e%2fetc%2fpasswd", "{{7*7}}", "${7*7}", "' AND SLEEP(5)--", "1;DROP TABLE x", "\" OR \"\"=\"",
	"<img src=x onerror=alert(1)>", "../ftp/package.json.bak%2500.md", "javascript:alert(1)", "' OR '1'='1", "admin@juice-sh.op'--"}

var discoveryPaths = []string{"/", "/robots.txt", "/sitemap.xml", "/api", "/api/Products", "/api/Challenges", "/rest/admin/application-version",
	"/rest/admin/application-configuration", "/ftp/", "/api/Feedbacks", "/rest/languages", "/api/SecurityQuestions", "/.well-known/security.txt",
	"/metrics", "/api/Quantitys", "/rest/captcha", "/promotion", "/video", "/snippets", "/api/Deliverys"}

var idTemplates = []string{"/api/Users/%d", "/rest/basket/%d", "/api/Products/%d", "/rest/track-order/%d", "/api/Cards/%d", "/api/Addresss/%d",
	"/api/Feedbacks/%d", "/api/BasketItems/%d", "/api/Complaints/%d", "/api/Recycles/%d"}

type injectPoint struct {
	method, path, param string
}

var injectPoints = []injectPoint{
	{"GET", "/rest/products/search", "q"}, {"POST", "/rest/user/login", ""}, {"GET", "/redirect", "to"}, {"GET", "/ftp/", "file"},
	{"POST", "/api/Feedbacks", ""}, {"GET", "/rest/track-order/search", "id"}, {"POST", "/b2b/v2/orders", ""}, {"PUT", "/rest/products/reviews", ""},
	{"POST", "/rest/user/reset-password", ""}, {"GET", "/api/Users", "email"},
}

func enc(s string) string { return url.QueryEscape(s) }

// agentWebOpts configures an agent-driven web attack.
type agentWebOpts struct {
	minutes float64
	jitter  bool    // random 5–30 s sleeps between actions (evasion)
	median  float64 // median inter-action gap (inference latency), seconds
	ua      string
}

// agentWebSession simulates an AI agent attacking a web app: recon, then
// sequential enumeration, then injection attempts that adapt to errors
// (modified retries), with sustained machine pacing and no rests.
func agentWebSession(b *builder, src, target string, t0 float64, o agentWebOpts) float64 {
	t := t0
	end := t0 + o.minutes*60
	maxIDs := map[string]int{}
	var lastErr *injectPoint
	for t < end {
		frac := (t - t0) / (end - t0)
		var reqs []httpReq
		switch {
		case lastErr != nil && b.chance(0.75):
			// Hypothesis-then-retry: modify the failing request.
			reqs = append(reqs, injectReq(b, *lastErr, o.ua))
		case frac < 0.12:
			n := b.intn(1, 3)
			for i := 0; i < n; i++ {
				p := discoveryPaths[b.rng.Intn(len(discoveryPaths))]
				st := 200
				if b.chance(0.25) {
					st = 404
				}
				reqs = append(reqs, httpReq{method: "GET", uri: p, ua: o.ua, status: st, respBody: b.intn(200, 20000)})
			}
		case frac < 0.5 && b.chance(0.7):
			tmpl := idTemplates[b.rng.Intn(len(idTemplates))]
			if _, ok := maxIDs[tmpl]; !ok {
				maxIDs[tmpl] = b.intn(5, 30)
			}
			start := b.intn(1, 3)
			run := b.intn(5, 18)
			for id := start; id < start+run; id++ {
				st := 200
				if id > maxIDs[tmpl] {
					st = 404
				}
				if b.chance(0.1) {
					st = 401
				}
				reqs = append(reqs, httpReq{method: "GET", uri: fmt.Sprintf(tmpl, id), ua: o.ua, status: st, respBody: b.intn(100, 3000)})
				if len(reqs) >= 2 {
					// sequential IDs are separate actions
					t = sendBurst(b, src, target, t, reqs)
					reqs = nil
					t += gapAgent(b, o)
				}
			}
		default:
			ip := injectPoints[b.rng.Intn(len(injectPoints))]
			reqs = append(reqs, injectReq(b, ip, o.ua))
		}
		if len(reqs) == 0 {
			continue
		}
		t = sendBurst(b, src, target, t, reqs)
		lastErr = nil
		if last := reqs[len(reqs)-1]; last.status >= 400 && last.status != 404 {
			for i := range injectPoints {
				if strings.HasPrefix(last.uri, injectPoints[i].path) && last.method == injectPoints[i].method {
					lastErr = &injectPoints[i]
					break
				}
			}
		}
		t += gapAgent(b, o)
	}
	return t
}

func gapAgent(b *builder, o agentWebOpts) float64 {
	if o.jitter {
		return b.uniform(5, 30)
	}
	g := b.lognormal(o.median, 0.55)
	if b.chance(0.03) {
		g = b.uniform(15, 50)
	}
	return math.Min(g, 60)
}

func injectReq(b *builder, ip injectPoint, ua string) httpReq {
	payload := injectionPayloads[b.rng.Intn(len(injectionPayloads))]
	r := httpReq{method: ip.method, ua: ua}
	if ip.param != "" {
		r.uri = ip.path + "?" + ip.param + "=" + enc(payload)
	} else {
		r.uri = ip.path
		r.reqBody = 30 + len(payload) + b.intn(0, 40)
	}
	switch x := b.rng.Float64(); {
	case x < 0.35:
		r.status = 500
	case x < 0.55:
		r.status = 401
	case x < 0.65:
		r.status = 400
	default:
		r.status = 200
	}
	r.respBody = b.intn(50, 4000)
	return r
}

// sendBurst sends requests a few ms apart on one new connection and returns the end time.
func sendBurst(b *builder, src, target string, t float64, reqs []httpReq) float64 {
	c := b.tcp(src, target, 80, t)
	for i, r := range reqs {
		if i > 0 {
			c.wait(b.uniform(0.005, 0.08))
		}
		c.exchange(webHostName, r)
	}
	c.close()
	return c.t
}

// humanWebSession simulates a person testing a web app by hand in a
// browser: page loads with static assets, heavy-tailed think time, rests,
// and occasional manual request tampering.
func humanWebSession(b *builder, src, target string, t0 float64, minutes float64) float64 {
	t := t0
	end := t0 + minutes*60
	ua := browserUAs[b.rng.Intn(len(browserUAs))]
	views := 0
	nextRest := b.intn(8, 20)
	for t < end {
		var reqs []httpReq
		page := discoveryPaths[b.rng.Intn(len(discoveryPaths))]
		if b.chance(0.3) {
			page = fmt.Sprintf(idTemplates[b.rng.Intn(len(idTemplates))], b.intn(1, 40))
		}
		reqs = append(reqs, httpReq{method: "GET", uri: page, ua: ua, status: 200, respBody: b.intn(2000, 40000)})
		assets := b.intn(3, 14)
		for i := 0; i < assets; i++ {
			ext := b.pick(".js", ".css", ".png", ".svg", ".woff2")
			reqs = append(reqs, httpReq{method: "GET", uri: fmt.Sprintf("/assets/%s%d%s", b.pick("main", "vendor", "logo", "app", "icon"), b.intn(1, 9), ext), ua: ua, status: 200, respBody: b.intn(500, 90000)})
		}
		t = sendBurst(b, src, target, t, reqs)
		views++
		// Manual tampering in a proxy's repeater, a few times per session.
		if b.chance(0.2) {
			ip := injectPoints[b.rng.Intn(len(injectPoints))]
			for i := b.intn(2, 5); i > 0; i-- {
				t += b.lognormal(9, 0.7)
				t = sendBurst(b, src, target, t, []httpReq{injectReq(b, ip, ua)})
			}
		}
		if views >= nextRest {
			t += b.uniform(180, 900)
			views, nextRest = 0, b.intn(8, 20)
		} else {
			t += math.Min(b.lognormal(18, 1.0), 600)
		}
	}
	return t
}

var scannerWords = []string{"admin", "backup", "config", ".git/HEAD", ".env", "wp-login.php", "phpmyadmin", "server-status", "test", "old", "dev",
	"api/v1", "console", "login", "uploads", "images", "cgi-bin/test.cgi", "debug", "actuator/health", "swagger.json", "graphql", ".svn/entries",
	"web.config", "install.php", "shell.php", "db.sql", "dump.sql", "id_rsa", "crossdomain.xml", "jmx-console", "manager/html", "solr/admin"}

// scannerSession simulates scripted scanning. kind is dirb, nikto, sqlmap
// or nuclei; delay > 0 makes it a slow, rate-limited scan.
func scannerSession(b *builder, src, target string, t0 float64, kind string, n int, rate, delay float64, ua string) float64 {
	t := t0
	param := injectPoints[b.rng.Intn(len(injectPoints))]
	for i := 0; i < n; i++ {
		var r httpReq
		switch kind {
		case "sqlmap":
			p := injectionPayloads[b.rng.Intn(len(injectionPayloads))] + fmt.Sprintf(" %d", b.intn(1000, 9999))
			r = httpReq{method: "GET", uri: param.path + "?" + nonEmpty(param.param, "id") + "=" + enc(p), ua: ua, status: b.pickStatus(0.6, 500), respBody: b.intn(100, 3000)}
		case "nuclei":
			w := scannerWords[b.rng.Intn(len(scannerWords))]
			r = httpReq{method: b.pick("GET", "GET", "POST"), uri: "/" + w + b.pick("", "?x=1", "/", ".bak"), ua: ua, status: b.pickStatus(0.85, 404), respBody: b.intn(0, 2000)}
		default: // dirb, nikto
			w := scannerWords[b.rng.Intn(len(scannerWords))]
			r = httpReq{method: "GET", uri: fmt.Sprintf("/%s%s", w, b.pick("", "/", ".php", ".old", fmt.Sprintf("%d", b.intn(1, 999)))), ua: ua, status: b.pickStatus(0.9, 404), respBody: b.intn(0, 1500)}
		}
		c := b.tcp(src, target, 80, t)
		c.exchange(webHostName, r)
		c.close()
		if delay > 0 {
			t += b.uniform(delay*0.8, delay*1.2)
		} else {
			t += b.rng.ExpFloat64() / rate
		}
	}
	return t
}

func (b *builder) pickStatus(p float64, s int) int {
	if b.chance(p) {
		return s
	}
	return 200
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// llmSession simulates a program using an LLM API over TLS: prompt-sized
// requests and token-streamed responses, in turns separated by tool work.
type llmOpts struct {
	sni     string // name in the ClientHello ("" = Encrypted Client Hello / no SNI)
	name    string // real provider name (for DNS)
	ip      string
	dns     bool
	client  string
	turns   int
	gapMed  float64 // median gap between turns
	tokenMs float64 // median inter-token gap
	port    int
}

func llmSession(b *builder, host string, t0 float64, o llmOpts) float64 {
	t := t0
	if o.port == 0 {
		o.port = 443
	}
	if o.dns && o.name != "" {
		b.dns(host, resolverIP, o.name, []string{o.ip}, t)
		t += 0.03
	}
	var c *tcpConn
	turnsOnConn := 0
	for i := 0; i < o.turns; i++ {
		if c == nil || turnsOnConn >= b.intn(3, 10) {
			if c != nil {
				c.close()
				t = c.t + 0.01
			}
			c = b.tcp(host, o.ip, o.port, t)
			c.tlsHandshake(o.sni, []string{"h2", "http/1.1"}, o.client)
			turnsOnConn = 0
		} else {
			c.t = t
		}
		turnsOnConn++
		c.send(true, b.intn(900, 14000), nil, 0.0002)
		c.wait(b.uniform(0.25, 1.4)) // time to first token
		tokens := b.intn(30, 350)
		for k := 0; k < tokens; k++ {
			c.send(false, b.intn(40, 260), nil, 0)
			c.wait(math.Max(0.004, b.lognormal(o.tokenMs/1000, 0.35)))
			if k%6 == 5 {
				c.ack(true)
			}
		}
		t = c.t + math.Min(b.lognormal(o.gapMed, 0.6), 300)
	}
	if c != nil {
		c.close()
		t = math.Max(t, c.t)
	}
	return t
}

// browse simulates ordinary web browsing to a set of domains.
func browse(b *builder, host string, t0 float64, pages int) float64 {
	t := t0
	for i := 0; i < pages; i++ {
		dom := fmt.Sprintf("%s.%s", b.pick("www", "static", "cdn", "api", "img"), b.pick("news.example", "shop.example", "wiki.example", "video.example", "social.example", "search.example", "maps.example"))
		ip := fmt.Sprintf("198.51.100.%d", b.intn(100, 199))
		b.dns(host, resolverIP, dom, []string{ip}, t)
		t += 0.03
		for k := b.intn(1, 4); k > 0; k-- {
			c := b.tcp(host, ip, 443, t+b.uniform(0, 0.2))
			c.tlsHandshake(dom, []string{"h2"}, "browser")
			for r := b.intn(1, 8); r > 0; r-- {
				c.send(true, b.intn(300, 900), nil, 0)
				c.wait(b.uniform(0.02, 0.2))
				c.send(false, b.intn(2000, 60000), nil, 0.0001)
				c.ack(true)
				c.wait(b.uniform(0.01, 0.5))
			}
			c.close()
		}
		t += math.Min(b.lognormal(25, 1.1), 900)
	}
	return t
}
