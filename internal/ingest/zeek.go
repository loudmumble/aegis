package ingest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/loudmumble/aegis/internal/events"
)

// Zeek log kinds Aegis reads.
const (
	ZeekConn = "conn"
	ZeekHTTP = "http"
	ZeekDNS  = "dns"
	ZeekSSL  = "ssl"
	ZeekSSH  = "ssh"
	// ZeekPkts is aegis_pkts.log from the Aegis Zeek package: payload packet
	// timing for SSH and web connections (keystroke timing, token streams,
	// callbacks inside long connections).
	ZeekPkts = "aegis_pkts"
)

// MaxSeriesPkts caps the packets per connection in aegis_pkts.log.
const MaxSeriesPkts = 2000

// SeriesChunk is the most packets written on one aegis_pkts.log row. Long
// series are split over several rows with the same ts and uid (Zeek truncates
// string fields over 4096 bytes by default); readers merge them.
const SeriesChunk = 200

// zeekFields are the columns Aegis writes for each log kind. Readers accept
// any column order and ignore columns they don't use.
var zeekFields = map[string][]string{
	ZeekConn: {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "orig_pkts", "resp_pkts"},
	ZeekHTTP: {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "method", "host", "uri", "user_agent", "request_body_len", "response_body_len", "status_code"},
	ZeekDNS:  {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "answers"},
	ZeekSSL:  {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "version", "server_name", "established", "ja3", "ja4"},
	ZeekSSH:  {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "auth_success", "auth_attempts", "client"},
	ZeekPkts: {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "pkts"},
}

var zeekTypes = map[string]string{
	"ts": "time", "uid": "string", "id.orig_h": "addr", "id.orig_p": "port", "id.resp_h": "addr", "id.resp_p": "port",
	"proto": "enum", "service": "string", "duration": "interval", "orig_bytes": "count", "resp_bytes": "count",
	"conn_state": "string", "orig_pkts": "count", "resp_pkts": "count", "method": "string", "host": "string",
	"uri": "string", "user_agent": "string", "request_body_len": "count", "response_body_len": "count",
	"status_code": "count", "query": "string", "qtype_name": "string", "answers": "vector[string]",
	"version": "string", "server_name": "string", "established": "bool", "ja3": "string", "ja4": "string",
	"auth_success": "bool", "auth_attempts": "count", "client": "string", "pkts": "string",
}

// ZeekKinds lists the kinds in a fixed order.
var ZeekKinds = []string{ZeekConn, ZeekHTTP, ZeekDNS, ZeekSSL, ZeekSSH, ZeekPkts}

// zeekRow is one parsed log line: field name → raw value ("" for unset).
type zeekRow map[string]string

func (r zeekRow) str(k string) string { return r[k] }

func (r zeekRow) num(k string) float64 {
	v, err := strconv.ParseFloat(r[k], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func (r zeekRow) int(k string) int64 {
	if v, err := strconv.ParseInt(r[k], 10, 64); err == nil {
		return v
	}
	return int64(r.num(k))
}

func (r zeekRow) boolp(k string) *bool {
	switch strings.ToLower(r[k]) {
	case "t", "true":
		b := true
		return &b
	case "f", "false":
		b := false
		return &b
	}
	return nil
}

func (r zeekRow) list(k string) []string {
	v := r[k]
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ZeekKindFromName guesses the log kind from a file name such as
// "conn.log", "conn.00:00:00-01:00:00.log.gz" or "ssl.json".
func ZeekKindFromName(name string) string {
	base := strings.ToLower(filepath.Base(name))
	for _, k := range ZeekKinds {
		if base == k || strings.HasPrefix(base, k+".") || strings.HasPrefix(base, k+"_") {
			return k
		}
	}
	return ""
}

// ReadZeek parses a Zeek log in TSV (with #fields header) or JSON-lines
// format. kindHint (from the file name) is used when the log has no #path
// header or _path field. Lines that cannot be parsed are counted in skipped.
func ReadZeek(r io.Reader, kindHint string) (*events.Set, int, error) {
	set := &events.Set{}
	br := bufio.NewReaderSize(r, 1<<16)
	kind := kindHint
	var fields []string
	sep := "\t"
	setSep := ","
	unset, empty := "-", "(empty)"
	skipped := 0
	lineNo := 0
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			lineNo++
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "":
			case strings.HasPrefix(line, "#"):
				key, val := splitHeader(line)
				switch key {
				case "#separator":
					sep = unescapeZeek(val)
				case "#set_separator":
					setSep = val
				case "#unset_field":
					unset = val
				case "#empty_field":
					empty = val
				case "#path":
					kind = val
				case "#fields":
					fields = strings.Split(val, sep)
				}
			case strings.HasPrefix(line, "{"):
				row, k, perr := parseZeekJSON(line)
				if perr != nil {
					skipped++
					break
				}
				if k == "" {
					k = kind
				}
				if k == "" {
					k = guessKind(row)
				}
				if !addZeekRow(set, k, row) {
					skipped++
				}
			default:
				if fields == nil {
					skipped++
					break
				}
				vals := strings.Split(line, sep)
				if len(vals) != len(fields) {
					skipped++
					break
				}
				row := zeekRow{}
				for i, f := range fields {
					v := vals[i]
					if v == unset || v == empty {
						v = ""
					} else {
						v = unescapeZeek(v)
						if setSep != "," {
							v = strings.ReplaceAll(v, setSep, ",")
						}
					}
					row[f] = v
				}
				if !addZeekRow(set, kind, row) {
					skipped++
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return set, skipped, fmt.Errorf("line %d: %w", lineNo, err)
		}
	}
	return set, skipped, nil
}

func splitHeader(line string) (string, string) {
	// Headers use the separator (a tab) or, for #separator itself, a space.
	if i := strings.IndexAny(line, "\t "); i > 0 {
		return line[:i], line[i+1:]
	}
	return line, ""
}

// unescapeZeek decodes \xNN escapes used in Zeek TSV logs.
func unescapeZeek(s string) string {
	if !strings.Contains(s, `\x`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) && s[i+1] == 'x' {
			if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseZeekJSON(line string) (zeekRow, string, error) {
	var m map[string]interface{}
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, "", err
	}
	row := zeekRow{}
	kind := ""
	var flatten func(prefix string, v map[string]interface{})
	flatten = func(prefix string, v map[string]interface{}) {
		for k, val := range v {
			name := k
			if prefix != "" {
				name = prefix + "." + k
			}
			switch x := val.(type) {
			case map[string]interface{}:
				flatten(name, x)
			case []interface{}:
				parts := make([]string, 0, len(x))
				for _, e := range x {
					parts = append(parts, fmt.Sprint(e))
				}
				row[name] = strings.Join(parts, ",")
			case nil:
			case bool:
				if x {
					row[name] = "T"
				} else {
					row[name] = "F"
				}
			case string:
				row[name] = x
			default:
				row[name] = fmt.Sprint(x)
			}
		}
	}
	flatten("", m)
	if p, ok := row["_path"]; ok {
		kind = p
	}
	// JSON logs written with ISO8601 timestamps.
	if ts := row["ts"]; ts != "" {
		if _, err := strconv.ParseFloat(ts, 64); err != nil {
			if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				row["ts"] = strconv.FormatFloat(float64(t.UnixNano())/1e9, 'f', 6, 64)
			}
		}
	}
	return row, kind, nil
}

func guessKind(r zeekRow) string {
	switch {
	case r["conn_state"] != "" || r["orig_bytes"] != "":
		return ZeekConn
	case r["query"] != "":
		return ZeekDNS
	case r["server_name"] != "" || r["ja4"] != "" || r["established"] != "":
		return ZeekSSL
	case r["method"] != "" || r["status_code"] != "":
		return ZeekHTTP
	case r["auth_attempts"] != "" || r["auth_success"] != "":
		return ZeekSSH
	}
	return ""
}

func addZeekRow(set *events.Set, kind string, r zeekRow) bool {
	ts := r.num("ts")
	if ts <= 0 || r.str("id.orig_h") == "" {
		return false
	}
	oh, op, rh, rp := r.str("id.orig_h"), int(r.int("id.orig_p")), r.str("id.resp_h"), int(r.int("id.resp_p"))
	switch kind {
	case ZeekConn:
		set.Conns = append(set.Conns, events.Conn{
			TS: ts, UID: r.str("uid"), OrigH: oh, OrigP: op, RespH: rh, RespP: rp,
			Proto: strings.ToLower(r.str("proto")), Service: r.str("service"), Duration: r.num("duration"),
			OrigBytes: r.int("orig_bytes"), RespBytes: r.int("resp_bytes"), ConnState: r.str("conn_state"),
			OrigPkts: r.int("orig_pkts"), RespPkts: r.int("resp_pkts"),
		})
	case ZeekHTTP:
		set.HTTP = append(set.HTTP, events.HTTP{
			TS: ts, UID: r.str("uid"), OrigH: oh, OrigP: op, RespH: rh, RespP: rp,
			Method: r.str("method"), Host: r.str("host"), URI: r.str("uri"), UserAgent: r.str("user_agent"),
			ReqLen: r.int("request_body_len"), RespLen: r.int("response_body_len"), Status: int(r.int("status_code")),
		})
	case ZeekDNS:
		set.DNS = append(set.DNS, events.DNS{
			TS: ts, UID: r.str("uid"), OrigH: oh, RespH: rh, Query: strings.ToLower(strings.TrimSuffix(r.str("query"), ".")),
			QType: r.str("qtype_name"), Answers: r.list("answers"),
		})
	case ZeekSSL:
		est := r.boolp("established")
		set.TLS = append(set.TLS, events.TLS{
			TS: ts, UID: r.str("uid"), OrigH: oh, OrigP: op, RespH: rh, RespP: rp,
			Version: r.str("version"), SNI: strings.ToLower(r.str("server_name")), JA3: r.str("ja3"), JA4: r.str("ja4"),
			Established: est != nil && *est,
		})
	case ZeekSSH:
		set.SSH = append(set.SSH, events.SSH{
			TS: ts, UID: r.str("uid"), OrigH: oh, OrigP: op, RespH: rh, RespP: rp,
			AuthSuccess: r.boolp("auth_success"), AuthAttempts: int(r.int("auth_attempts")), Client: r.str("client"),
		})
	case ZeekPkts:
		pk, ok := parsePktSeries(ts, r.str("pkts"))
		if !ok {
			return false
		}
		set.Series = append(set.Series, events.PktSeries{TS: ts, UID: r.str("uid"), Pkts: pk})
	default:
		return false
	}
	return true
}

// parsePktSeries decodes the pkts column: space-separated tokens
// "<ms since ts><+|-><payload bytes>", "+" for originator packets.
func parsePktSeries(ts float64, v string) ([]events.Pkt, bool) {
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return nil, false
	}
	out := make([]events.Pkt, 0, len(fields))
	for k, tok := range fields {
		i := strings.IndexAny(tok, "+-")
		var ms float64
		var n int
		var err1, err2 error
		if i > 0 {
			ms, err1 = strconv.ParseFloat(tok[:i], 64)
			n, err2 = strconv.Atoi(tok[i+1:])
		}
		if i <= 0 || err1 != nil || err2 != nil || ms < 0 || n < 0 {
			if k == len(fields)-1 && k > 0 {
				break // a field cut off by a log writer's size limit
			}
			return nil, false
		}
		dir := int8(1)
		if tok[i] == '-' {
			dir = -1
		}
		out = append(out, events.Pkt{T: ts + ms/1000, Dir: dir, Len: n})
	}
	return out, true
}

// formatPktSeries encodes packets for the pkts column.
func formatPktSeries(ts float64, pkts []events.Pkt) string {
	var b strings.Builder
	for i, p := range pkts {
		if i >= MaxSeriesPkts {
			break
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(strconv.FormatFloat((p.T-ts)*1000, 'f', 1, 64))
		if p.Dir > 0 {
			b.WriteByte('+')
		} else {
			b.WriteByte('-')
		}
		b.WriteString(strconv.Itoa(p.Len))
	}
	return b.String()
}

// seriesChunks splits up to MaxSeriesPkts packets into rows of SeriesChunk.
func seriesChunks(pkts []events.Pkt) [][]events.Pkt {
	if len(pkts) > MaxSeriesPkts {
		pkts = pkts[:MaxSeriesPkts]
	}
	var out [][]events.Pkt
	for len(pkts) > 0 {
		n := min(SeriesChunk, len(pkts))
		out = append(out, pkts[:n])
		pkts = pkts[n:]
	}
	return out
}

// SeriesPorts are the responder ports whose packet timing the Aegis Zeek
// package logs by default.
var SeriesPorts = map[int]bool{22: true, 80: true, 443: true, 8000: true, 8080: true, 8443: true}

// ---- writing ----

// WriteZeek writes the records of one kind from set as a Zeek TSV log.
func WriteZeek(w io.Writer, kind string, set *events.Set) error {
	fields, ok := zeekFields[kind]
	if !ok {
		return fmt.Errorf("unknown zeek log kind %q", kind)
	}
	bw := bufio.NewWriter(w)
	types := make([]string, len(fields))
	for i, f := range fields {
		types[i] = zeekTypes[f]
	}
	fmt.Fprintf(bw, "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\t%s\n", kind)
	fmt.Fprintf(bw, "#fields\t%s\n#types\t%s\n", strings.Join(fields, "\t"), strings.Join(types, "\t"))
	row := func(vals ...string) {
		for i, v := range vals {
			if i > 0 {
				_ = bw.WriteByte('\t')
			}
			if v == "" {
				v = "-"
			}
			_, _ = bw.WriteString(escapeZeek(v)) // errors resurface at Flush
		}
		_ = bw.WriteByte('\n')
	}
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 6, 64) }
	i := func(v int64) string { return strconv.FormatInt(v, 10) }
	b := func(v bool) string {
		if v {
			return "T"
		}
		return "F"
	}
	switch kind {
	case ZeekConn:
		for _, c := range set.Conns {
			row(f(c.TS), c.UID, c.OrigH, i(int64(c.OrigP)), c.RespH, i(int64(c.RespP)), c.Proto, c.Service, f(c.Duration),
				i(c.OrigBytes), i(c.RespBytes), c.ConnState, i(c.OrigPkts), i(c.RespPkts))
		}
	case ZeekHTTP:
		for _, h := range set.HTTP {
			st := ""
			if h.Status > 0 {
				st = i(int64(h.Status))
			}
			row(f(h.TS), h.UID, h.OrigH, i(int64(h.OrigP)), h.RespH, i(int64(h.RespP)), h.Method, h.Host, h.URI, h.UserAgent,
				i(h.ReqLen), i(h.RespLen), st)
		}
	case ZeekDNS:
		for _, d := range set.DNS {
			ans := strings.Join(d.Answers, ",")
			row(f(d.TS), d.UID, d.OrigH, "53", d.RespH, "53", "udp", d.Query, d.QType, ans)
		}
	case ZeekSSL:
		for _, t := range set.TLS {
			row(f(t.TS), t.UID, t.OrigH, i(int64(t.OrigP)), t.RespH, i(int64(t.RespP)), t.Version, t.SNI, b(t.Established), t.JA3, t.JA4)
		}
	case ZeekSSH:
		for _, s := range set.SSH {
			as := ""
			if s.AuthSuccess != nil {
				as = b(*s.AuthSuccess)
			}
			row(f(s.TS), s.UID, s.OrigH, i(int64(s.OrigP)), s.RespH, i(int64(s.RespP)), as, i(int64(s.AuthAttempts)), s.Client)
		}
	case ZeekPkts:
		// Like the Zeek package: TCP connections to the monitored ports.
		for _, c := range set.Conns {
			if c.Proto != "tcp" || !SeriesPorts[c.RespP] || len(c.Pkts) == 0 {
				continue
			}
			start := c.Pkts[0].T
			for _, ch := range seriesChunks(c.Pkts) {
				row(f(start), c.UID, c.OrigH, i(int64(c.OrigP)), c.RespH, i(int64(c.RespP)), formatPktSeries(start, ch))
			}
		}
		for _, p := range set.Series {
			for _, ch := range seriesChunks(p.Pkts) {
				row(f(p.TS), p.UID, "", "", "", "", formatPktSeries(p.TS, ch))
			}
		}
	}
	fmt.Fprintf(bw, "#close\t%s\n", time.Unix(0, 0).UTC().Format("2006-01-02-15-04-05"))
	return bw.Flush()
}

func escapeZeek(s string) string {
	if !strings.ContainsAny(s, "\t\n\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\t', '\n', '\\':
			fmt.Fprintf(&b, `\x%02x`, s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// KindCount returns how many records of a Zeek kind the set holds.
func KindCount(set *events.Set, kind string) int {
	switch kind {
	case ZeekConn:
		return len(set.Conns)
	case ZeekHTTP:
		return len(set.HTTP)
	case ZeekDNS:
		return len(set.DNS)
	case ZeekSSL:
		return len(set.TLS)
	case ZeekSSH:
		return len(set.SSH)
	case ZeekPkts:
		n := len(set.Series)
		for _, c := range set.Conns {
			if c.Proto == "tcp" && SeriesPorts[c.RespP] && len(c.Pkts) > 0 {
				n++
			}
		}
		return n
	}
	return 0
}
