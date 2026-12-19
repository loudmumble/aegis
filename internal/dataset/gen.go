package dataset

import (
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/events"
	"github.com/loudmumble/aegis/internal/ingest"
)

// builder accumulates the packets and host-log events of one scenario.
type builder struct {
	rng      *rand.Rand
	pkts     []capture.DecodedPacket
	ssh      []events.SSH
	auth     []events.Auth
	nextPort map[string]int
	hosts    map[string]bool
	start    float64
	end      float64
}

func newBuilder(seed int64, start float64) *builder {
	return &builder{rng: rand.New(rand.NewSource(seed)), nextPort: map[string]int{}, hosts: map[string]bool{}, start: start, end: start}
}

func (b *builder) host(ip string) { b.hosts[ip] = true }

func (b *builder) ephemeral(client string) int {
	p := b.nextPort[client]
	if p == 0 {
		p = 40000 + b.rng.Intn(10000)
	}
	p++
	if p > 65000 {
		p = 40001
	}
	b.nextPort[client] = p
	return p
}

func (b *builder) emit(p capture.DecodedPacket) {
	if p.Size == 0 {
		hdr := 40
		if p.Protocol == "udp" {
			hdr = 28
		}
		p.Size = hdr + p.PayloadLen
	}
	b.pkts = append(b.pkts, p)
	if p.Timestamp > b.end {
		b.end = p.Timestamp
	}
}

// ---- random helpers ----

func (b *builder) uniform(lo, hi float64) float64 { return lo + b.rng.Float64()*(hi-lo) }

func (b *builder) lognormal(median, sigma float64) float64 {
	return median * math.Exp(sigma*b.rng.NormFloat64())
}

func (b *builder) pick(options ...string) string { return options[b.rng.Intn(len(options))] }

func (b *builder) chance(p float64) bool { return b.rng.Float64() < p }

func (b *builder) intn(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + b.rng.Intn(hi-lo+1)
}

// ---- TCP ----

type tcpConn struct {
	b              *builder
	client, server string
	cport, sport   int
	t              float64
	closed         bool
	mss            int
}

// tcp opens a connection with a three-way handshake at time t.
func (b *builder) tcp(client, server string, sport int, t float64) *tcpConn {
	c := &tcpConn{b: b, client: client, server: server, cport: b.ephemeral(client), sport: sport, t: t, mss: 1448}
	rtt := 0.002 + b.rng.Float64()*0.03
	c.pkt(true, "SYN", 0, nil)
	c.t += rtt / 2
	c.pkt(false, "SYN|ACK", 0, nil)
	c.t += rtt / 2
	c.pkt(true, "ACK", 0, nil)
	return c
}

func (c *tcpConn) pkt(fromClient bool, flags string, n int, payload []byte) {
	p := capture.DecodedPacket{Timestamp: c.t, Protocol: "tcp", Flags: flags, PayloadLen: n, Payload: payload}
	if fromClient {
		p.SrcIP, p.SrcPort, p.DstIP, p.DstPort = c.client, c.cport, c.server, c.sport
	} else {
		p.SrcIP, p.SrcPort, p.DstIP, p.DstPort = c.server, c.sport, c.client, c.cport
	}
	c.b.emit(p)
}

// send writes n payload bytes from one side, segmenting at the MSS with
// segments `gap` seconds apart, and returns the time after the last segment.
// payload (optional) is the captured prefix of the first segment.
func (c *tcpConn) send(fromClient bool, n int, payload []byte, gap float64) {
	first := true
	for n > 0 {
		seg := n
		if seg > c.mss {
			seg = c.mss
		}
		var pl []byte
		if first && len(payload) > 0 && len(payload) <= n {
			// The captured prefix (protocol headers) goes out as its own
			// segment, so that a truncated capture still holds whole
			// headers: Zeek ignores the payload of snaplen-truncated packets.
			pl = payload
			if len(pl) > c.mss {
				pl = pl[:c.mss]
			}
			seg = len(pl)
		}
		c.pkt(fromClient, "PSH|ACK", seg, pl)
		n -= seg
		first = false
		if n > 0 {
			c.t += gap
		}
	}
}

// ack emits a pure ACK from the given side.
func (c *tcpConn) ack(fromClient bool) { c.pkt(fromClient, "ACK", 0, nil) }

func (c *tcpConn) wait(d float64) { c.t += d }

func (c *tcpConn) close() {
	if c.closed {
		return
	}
	c.closed = true
	c.t += 0.001
	c.pkt(true, "FIN|ACK", 0, nil)
	c.t += 0.01
	c.pkt(false, "FIN|ACK", 0, nil)
	c.t += 0.001
	c.pkt(true, "ACK", 0, nil)
}

// tlsHandshake sends a ClientHello (captured) and a ServerHello flight.
func (c *tcpConn) tlsHandshake(sni string, alpn []string, client string) {
	hello := clientHello(sni, alpn, client)
	c.send(true, len(hello), hello, 0)
	c.t += 0.01 + c.b.rng.Float64()*0.04
	c.send(false, 3000+c.b.rng.Intn(2500), []byte{0x16, 0x03, 0x03, 0x00, 0x7a, 0x02}, 0.0002)
	c.t += 0.005
	c.send(true, 80, nil, 0)
	c.t += 0.005
}

// client TLS profiles (cipher lists differ, so JA4 differs).
var tlsClients = map[string][]uint16{
	"browser":      {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
	"python-httpx": {0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0x009f, 0x009e},
	"node":         {0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030},
	"go":           {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013},
	"implant":      {0xc02f, 0xc030, 0x009c, 0x009d},
}

func clientHello(sni string, alpn []string, client string) []byte {
	ciphers, ok := tlsClients[client]
	if !ok {
		ciphers = tlsClients["browser"]
	}
	extra := []uint16{0x000a, 0x000b, 0x0017, 0x0023, 0x0033}
	if client == "browser" {
		extra = append(extra, 0x0005, 0x0012, 0x001b, 0xff01)
	}
	return ingest.BuildClientHello(sni, alpn, ciphers, extra)
}

// ClientJA4 returns the JA4 of a generator TLS client profile (used for the
// site's JA4 list).
func ClientJA4(sni string, alpn []string, client string) string {
	ch, err := ingest.ParseClientHello(clientHello(sni, alpn, client))
	if err != nil {
		return ""
	}
	return ch.JA4()
}

// ---- UDP ----

func (b *builder) udp(src string, sport int, dst string, dport int, t float64, n int, payload []byte) {
	b.emit(capture.DecodedPacket{Timestamp: t, Protocol: "udp", SrcIP: src, SrcPort: sport, DstIP: dst, DstPort: dport, PayloadLen: n, Payload: payload})
}

// dns emits a DNS query and its response.
func (b *builder) dns(client, resolver, name string, addrs []string, t float64) {
	id := uint16(b.rng.Intn(65535))
	sport := b.ephemeral(client)
	q := ingest.BuildDNSResponse(id, name, "", nil)
	q[2], q[3] = 0x01, 0x00 // a query, not a response
	q[6], q[7] = 0, 0
	b.udp(client, sport, resolver, 53, t, len(q), q)
	resp := ingest.BuildDNSResponse(id, name, "", addrs)
	b.udp(resolver, 53, client, sport, t+0.005+b.rng.Float64()*0.02, len(resp), resp)
}

// ---- HTTP (cleartext) ----

type httpReq struct {
	method, uri, ua string
	status          int
	reqBody         int
	respBody        int
}

func httpRequestBytes(host string, r httpReq) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n", r.method, r.uri, host, r.ua)
	if r.reqBody > 0 {
		fmt.Fprintf(&sb, "Content-Type: application/json\r\nContent-Length: %d\r\n", r.reqBody)
	}
	sb.WriteString("\r\n")
	return []byte(sb.String())
}

func httpResponseBytes(r httpReq) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n", r.status, statusText(r.status), r.respBody))
}

func statusText(s int) string {
	switch s {
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 301:
		return "Moved Permanently"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 500:
		return "Internal Server Error"
	}
	return "Status"
}

// exchange sends one HTTP request/response on a connection.
func (c *tcpConn) exchange(host string, r httpReq) {
	req := httpRequestBytes(host, r)
	c.send(true, len(req)+r.reqBody, req, 0.0003)
	c.t += 0.002 + c.b.rng.Float64()*0.05
	resp := httpResponseBytes(r)
	c.send(false, len(resp)+r.respBody, resp, 0.0002)
	c.t += 0.0005
	c.ack(true)
}

// ---- output ----

// sortPackets orders packets by time (stable).
func (b *builder) sortPackets() {
	sort.SliceStable(b.pkts, func(i, j int) bool { return b.pkts[i].Timestamp < b.pkts[j].Timestamp })
}

func (b *builder) internalHosts() []string {
	var out []string
	for h := range b.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}
