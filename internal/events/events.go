// Package events defines the normalized network evidence that Aegis's
// detectors work on. Every input (pcap, Zeek logs, Suricata EVE JSON, web
// server access logs, auth logs, host-mode process events) is converted into
// a Set of these records first, so detectors never depend on where the
// evidence came from.
//
// The record shapes follow Zeek's conn, http, dns, ssl and ssh logs because
// those are what most security teams already collect.
package events

import (
	"sort"
)

// Pkt is one payload-carrying packet of a connection (pcap input only).
// Dir is +1 for originator→responder and -1 for responder→originator.
type Pkt struct {
	T   float64 `json:"t"`
	Dir int8    `json:"d"`
	Len int     `json:"l"`
}

// MaxPktsPerConn caps the packet series kept per connection.
const MaxPktsPerConn = 20000

// Conn is a connection summary, like one line of Zeek's conn.log.
type Conn struct {
	TS        float64 `json:"ts"`
	UID       string  `json:"uid"`
	OrigH     string  `json:"orig_h"`
	OrigP     int     `json:"orig_p"`
	RespH     string  `json:"resp_h"`
	RespP     int     `json:"resp_p"`
	Proto     string  `json:"proto"`   // tcp, udp, icmp
	Service   string  `json:"service"` // ssl, http, dns, ssh, ... when known
	Duration  float64 `json:"duration"`
	OrigBytes int64   `json:"orig_bytes"` // payload bytes originator→responder
	RespBytes int64   `json:"resp_bytes"`
	OrigPkts  int64   `json:"orig_pkts"`
	RespPkts  int64   `json:"resp_pkts"`
	ConnState string  `json:"conn_state,omitempty"`
	// Pkts is the payload-carrying packet series; only pcap input has it.
	Pkts []Pkt `json:"-"`
}

// End returns the connection's last timestamp.
func (c *Conn) End() float64 { return c.TS + c.Duration }

// HTTP is one HTTP request/response, like Zeek's http.log.
type HTTP struct {
	TS        float64 `json:"ts"`
	UID       string  `json:"uid"`
	OrigH     string  `json:"orig_h"`
	OrigP     int     `json:"orig_p"`
	RespH     string  `json:"resp_h"`
	RespP     int     `json:"resp_p"`
	Method    string  `json:"method"`
	Host      string  `json:"host"`
	URI       string  `json:"uri"`
	Status    int     `json:"status"`
	UserAgent string  `json:"user_agent"`
	ReqLen    int64   `json:"request_body_len"`
	RespLen   int64   `json:"response_body_len"`
}

// DNS is one DNS transaction, like Zeek's dns.log.
type DNS struct {
	TS      float64  `json:"ts"`
	UID     string   `json:"uid"`
	OrigH   string   `json:"orig_h"`
	RespH   string   `json:"resp_h"`
	Query   string   `json:"query"`
	QType   string   `json:"qtype"`
	Answers []string `json:"answers"` // addresses and CNAME targets
}

// TLS is one TLS handshake, like Zeek's ssl.log (with the JA4 package).
type TLS struct {
	TS          float64 `json:"ts"`
	UID         string  `json:"uid"`
	OrigH       string  `json:"orig_h"`
	OrigP       int     `json:"orig_p"`
	RespH       string  `json:"resp_h"`
	RespP       int     `json:"resp_p"`
	Version     string  `json:"version,omitempty"`
	SNI         string  `json:"server_name"`
	JA4         string  `json:"ja4,omitempty"`
	JA3         string  `json:"ja3,omitempty"`
	Established bool    `json:"established"`
}

// SSH is one SSH connection, like Zeek's ssh.log.
type SSH struct {
	TS           float64 `json:"ts"`
	UID          string  `json:"uid"`
	OrigH        string  `json:"orig_h"`
	OrigP        int     `json:"orig_p"`
	RespH        string  `json:"resp_h"`
	RespP        int     `json:"resp_p"`
	AuthSuccess  *bool   `json:"auth_success,omitempty"`
	AuthAttempts int     `json:"auth_attempts"`
	Client       string  `json:"client,omitempty"`
}

// Auth is one authentication event from a host's auth log (sshd and similar).
type Auth struct {
	TS      float64 `json:"ts"`
	Host    string  `json:"host"` // the host that logged it (the target)
	SrcIP   string  `json:"src_ip"`
	User    string  `json:"user"`
	Service string  `json:"service"`
	Success bool    `json:"success"`
	Method  string  `json:"method,omitempty"`
}

// ProcConn is a connection attributed to a local process by a host sensor
// (host mode). LocalH is the host's own address.
type ProcConn struct {
	TS     float64 `json:"ts"`
	LocalH string  `json:"local_h"`
	PID    int     `json:"pid"`
	Comm   string  `json:"comm"`
	Exe    string  `json:"exe,omitempty"`
	User   string  `json:"user,omitempty"`
	DstIP  string  `json:"dst_ip"`
	DstP   int     `json:"dst_port"`
	Proto  string  `json:"proto"`
	SNI    string  `json:"sni,omitempty"`
}

// PktSeries is the payload packet series of one connection from a log
// rather than a capture (the Aegis Zeek package's aegis_pkts.log). The
// engine attaches it to the connection with the same UID.
type PktSeries struct {
	TS   float64 `json:"ts"`
	UID  string  `json:"uid"`
	Pkts []Pkt   `json:"pkts"`
}

// Set is all evidence from one or more inputs.
type Set struct {
	Conns   []Conn      `json:"conn,omitempty"`
	HTTP    []HTTP      `json:"http,omitempty"`
	DNS     []DNS       `json:"dns,omitempty"`
	TLS     []TLS       `json:"tls,omitempty"`
	SSH     []SSH       `json:"ssh,omitempty"`
	Auth    []Auth      `json:"auth,omitempty"`
	Proc    []ProcConn  `json:"proc,omitempty"`
	Series  []PktSeries `json:"series,omitempty"`
	Sources []string    `json:"sources,omitempty"`
}

// Merge appends all records of o to s.
func (s *Set) Merge(o *Set) {
	if o == nil {
		return
	}
	s.Conns = append(s.Conns, o.Conns...)
	s.HTTP = append(s.HTTP, o.HTTP...)
	s.DNS = append(s.DNS, o.DNS...)
	s.TLS = append(s.TLS, o.TLS...)
	s.SSH = append(s.SSH, o.SSH...)
	s.Auth = append(s.Auth, o.Auth...)
	s.Proc = append(s.Proc, o.Proc...)
	s.Series = append(s.Series, o.Series...)
	s.Sources = append(s.Sources, o.Sources...)
}

// Sort orders every record list by timestamp (stable).
func (s *Set) Sort() {
	sort.SliceStable(s.Conns, func(i, j int) bool { return s.Conns[i].TS < s.Conns[j].TS })
	sort.SliceStable(s.HTTP, func(i, j int) bool { return s.HTTP[i].TS < s.HTTP[j].TS })
	sort.SliceStable(s.DNS, func(i, j int) bool { return s.DNS[i].TS < s.DNS[j].TS })
	sort.SliceStable(s.TLS, func(i, j int) bool { return s.TLS[i].TS < s.TLS[j].TS })
	sort.SliceStable(s.SSH, func(i, j int) bool { return s.SSH[i].TS < s.SSH[j].TS })
	sort.SliceStable(s.Auth, func(i, j int) bool { return s.Auth[i].TS < s.Auth[j].TS })
	sort.SliceStable(s.Proc, func(i, j int) bool { return s.Proc[i].TS < s.Proc[j].TS })
}

// Empty reports whether the set has no records.
func (s *Set) Empty() bool {
	return len(s.Conns)+len(s.HTTP)+len(s.DNS)+len(s.TLS)+len(s.SSH)+len(s.Auth)+len(s.Proc)+len(s.Series) == 0
}

// Counts returns the number of records of each kind.
func (s *Set) Counts() map[string]int {
	return map[string]int{
		"conn": len(s.Conns), "http": len(s.HTTP), "dns": len(s.DNS), "tls": len(s.TLS),
		"ssh": len(s.SSH), "auth": len(s.Auth), "proc": len(s.Proc), "pkts": len(s.Series),
	}
}

// TimeRange returns the earliest and latest timestamps in the set (0, 0 when empty).
func (s *Set) TimeRange() (float64, float64) {
	lo, hi := 0.0, 0.0
	first := true
	see := func(t float64) {
		if t <= 0 {
			return
		}
		if first || t < lo {
			lo = t
		}
		if first || t > hi {
			hi = t
		}
		first = false
	}
	for i := range s.Conns {
		see(s.Conns[i].TS)
		see(s.Conns[i].End())
	}
	for i := range s.HTTP {
		see(s.HTTP[i].TS)
	}
	for i := range s.DNS {
		see(s.DNS[i].TS)
	}
	for i := range s.TLS {
		see(s.TLS[i].TS)
	}
	for i := range s.SSH {
		see(s.SSH[i].TS)
	}
	for i := range s.Auth {
		see(s.Auth[i].TS)
	}
	for i := range s.Proc {
		see(s.Proc[i].TS)
	}
	return lo, hi
}

// Prune drops records older than before (connections by their end time).
func (s *Set) Prune(before float64) {
	s.Conns = pruneBy(s.Conns, func(c Conn) float64 { return c.End() }, before)
	s.HTTP = pruneBy(s.HTTP, func(h HTTP) float64 { return h.TS }, before)
	s.DNS = pruneBy(s.DNS, func(d DNS) float64 { return d.TS }, before)
	s.TLS = pruneBy(s.TLS, func(t TLS) float64 { return t.TS }, before)
	s.SSH = pruneBy(s.SSH, func(x SSH) float64 { return x.TS }, before)
	s.Auth = pruneBy(s.Auth, func(a Auth) float64 { return a.TS }, before)
	s.Proc = pruneBy(s.Proc, func(p ProcConn) float64 { return p.TS }, before)
	s.Series = pruneBy(s.Series, func(p PktSeries) float64 {
		if n := len(p.Pkts); n > 0 {
			return p.Pkts[n-1].T
		}
		return p.TS
	}, before)
}

// AttachSeries copies packet series onto the connections with the same UID
// that have none (log input). It returns how many connections got one.
func (s *Set) AttachSeries() int {
	if len(s.Series) == 0 {
		return 0
	}
	// A long series is split over several rows with the same uid; merge
	// them in time order.
	byUID := make(map[string][]Pkt, len(s.Series))
	for _, p := range s.Series {
		byUID[p.UID] = append(byUID[p.UID], p.Pkts...)
	}
	n := 0
	for i := range s.Conns {
		c := &s.Conns[i]
		if len(c.Pkts) > 0 || c.UID == "" {
			continue
		}
		if pk, ok := byUID[c.UID]; ok {
			sort.SliceStable(pk, func(a, b int) bool { return pk[a].T < pk[b].T })
			if len(pk) > MaxPktsPerConn {
				pk = pk[:MaxPktsPerConn]
			}
			c.Pkts = pk
			n++
		}
	}
	return n
}

func pruneBy[T any](in []T, ts func(T) float64, before float64) []T {
	out := in[:0]
	for _, x := range in {
		if ts(x) >= before {
			out = append(out, x)
		}
	}
	return out
}
