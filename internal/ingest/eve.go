package ingest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/loudmumble/aegis/internal/events"
)

// eveRecord holds the Suricata EVE JSON fields Aegis uses.
type eveRecord struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	FlowID    uint64 `json:"flow_id"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  int    `json:"dest_port"`
	Proto     string `json:"proto"`
	AppProto  string `json:"app_proto"`
	Flow      *struct {
		PktsToServer  int64  `json:"pkts_toserver"`
		PktsToClient  int64  `json:"pkts_toclient"`
		BytesToServer int64  `json:"bytes_toserver"`
		BytesToClient int64  `json:"bytes_toclient"`
		Start         string `json:"start"`
		End           string `json:"end"`
		State         string `json:"state"`
	} `json:"flow"`
	HTTP *struct {
		Hostname  string `json:"hostname"`
		URL       string `json:"url"`
		UserAgent string `json:"http_user_agent"`
		Method    string `json:"http_method"`
		Status    int    `json:"status"`
		Length    int64  `json:"length"`
	} `json:"http"`
	DNS *struct {
		Type    string `json:"type"`
		RRName  string `json:"rrname"`
		RRType  string `json:"rrtype"`
		RData   string `json:"rdata"`
		Answers []struct {
			RRName string `json:"rrname"`
			RRType string `json:"rrtype"`
			RData  string `json:"rdata"`
		} `json:"answers"`
		Queries []struct {
			RRName string `json:"rrname"`
			RRType string `json:"rrtype"`
		} `json:"queries"`
	} `json:"dns"`
	TLS *struct {
		SNI     string `json:"sni"`
		Version string `json:"version"`
		JA3     *struct {
			Hash string `json:"hash"`
		} `json:"ja3"`
		JA4 string `json:"ja4"`
	} `json:"tls"`
	SSH *struct {
		Client *struct {
			SoftwareVersion string `json:"software_version"`
		} `json:"client"`
	} `json:"ssh"`
}

// EVETime parses Suricata timestamps such as 2026-12-19T10:00:00.123456+0000.
func EVETime(s string) (float64, bool) {
	for _, layout := range []string{"2006-01-02T15:04:05.999999-0700", time.RFC3339Nano, "2006-01-02T15:04:05.999999Z0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return float64(t.UnixNano()) / 1e9, true
		}
	}
	return 0, false
}

// ReadEVE parses Suricata EVE JSON lines (flow, http, dns, tls and ssh events).
// Other event types (alert, stats, fileinfo, ...) are ignored; malformed
// lines are counted in skipped.
func ReadEVE(r io.Reader) (*events.Set, int, error) {
	set := &events.Set{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	skipped := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e eveRecord
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			skipped++
			continue
		}
		ts, ok := EVETime(e.Timestamp)
		if !ok || e.SrcIP == "" {
			skipped++
			continue
		}
		uid := ""
		if e.FlowID != 0 {
			uid = fmt.Sprintf("S%d", e.FlowID)
		}
		switch e.EventType {
		case "flow":
			if e.Flow == nil {
				skipped++
				continue
			}
			start, ok1 := EVETime(e.Flow.Start)
			end, ok2 := EVETime(e.Flow.End)
			if !ok1 {
				start = ts
			}
			dur := 0.0
			if ok2 && end > start {
				dur = end - start
			}
			// EVE byte counters include headers; approximate payload by
			// subtracting 40 bytes per packet (IPv4+TCP minimum).
			payload := func(bytes, pkts int64, proto string) int64 {
				hdr := int64(40)
				if proto == "udp" {
					hdr = 28
				}
				v := bytes - pkts*hdr
				if v < 0 {
					return 0
				}
				return v
			}
			proto := strings.ToLower(e.Proto)
			set.Conns = append(set.Conns, events.Conn{
				TS: start, UID: uid, OrigH: e.SrcIP, OrigP: e.SrcPort, RespH: e.DestIP, RespP: e.DestPort,
				Proto: proto, Service: e.AppProto, Duration: dur,
				OrigBytes: payload(e.Flow.BytesToServer, e.Flow.PktsToServer, proto),
				RespBytes: payload(e.Flow.BytesToClient, e.Flow.PktsToClient, proto),
				OrigPkts:  e.Flow.PktsToServer, RespPkts: e.Flow.PktsToClient, ConnState: e.Flow.State,
			})
		case "http":
			if e.HTTP == nil {
				skipped++
				continue
			}
			set.HTTP = append(set.HTTP, events.HTTP{
				TS: ts, UID: uid, OrigH: e.SrcIP, OrigP: e.SrcPort, RespH: e.DestIP, RespP: e.DestPort,
				Method: e.HTTP.Method, Host: e.HTTP.Hostname, URI: e.HTTP.URL, Status: e.HTTP.Status,
				UserAgent: e.HTTP.UserAgent, RespLen: e.HTTP.Length,
			})
		case "dns":
			if e.DNS == nil {
				skipped++
				continue
			}
			d := events.DNS{TS: ts, UID: uid, OrigH: e.SrcIP, RespH: e.DestIP}
			// Suricata 7 logs answers in the flow's direction (src is the
			// client); older versions logged them from the server. The side
			// on a DNS port is the resolver either way.
			if isDNSPort(e.SrcPort) && !isDNSPort(e.DestPort) {
				d.OrigH, d.RespH = e.DestIP, e.SrcIP
			}
			d.Query = strings.ToLower(strings.TrimSuffix(e.DNS.RRName, "."))
			d.QType = e.DNS.RRType
			if d.Query == "" && len(e.DNS.Queries) > 0 {
				d.Query = strings.ToLower(strings.TrimSuffix(e.DNS.Queries[0].RRName, "."))
				d.QType = e.DNS.Queries[0].RRType
			}
			for _, a := range e.DNS.Answers {
				if a.RData != "" {
					d.Answers = append(d.Answers, a.RData)
				}
				if d.Query == "" {
					d.Query = strings.ToLower(strings.TrimSuffix(a.RRName, "."))
				}
			}
			if e.DNS.RData != "" {
				d.Answers = append(d.Answers, e.DNS.RData)
			}
			if d.Query == "" {
				skipped++
				continue
			}
			set.DNS = append(set.DNS, d)
		case "tls":
			if e.TLS == nil {
				skipped++
				continue
			}
			t := events.TLS{TS: ts, UID: uid, OrigH: e.SrcIP, OrigP: e.SrcPort, RespH: e.DestIP, RespP: e.DestPort,
				SNI: strings.ToLower(e.TLS.SNI), Version: e.TLS.Version, JA4: e.TLS.JA4, Established: true}
			if e.TLS.JA3 != nil {
				t.JA3 = e.TLS.JA3.Hash
			}
			set.TLS = append(set.TLS, t)
		case "ssh":
			s := events.SSH{TS: ts, UID: uid, OrigH: e.SrcIP, OrigP: e.SrcPort, RespH: e.DestIP, RespP: e.DestPort}
			if e.SSH != nil && e.SSH.Client != nil {
				s.Client = e.SSH.Client.SoftwareVersion
			}
			set.SSH = append(set.SSH, s)
		}
	}
	return set, skipped, sc.Err()
}

func isDNSPort(p int) bool { return p == 53 || p == 5353 || p == 853 }
