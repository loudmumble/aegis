package ingest

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/events"
)

// helloFromParts builds a ClientHello whose cipher, extension and signature
// algorithm lists are given in wire order. Extensions other than SNI, ALPN,
// supported_versions and signature_algorithms carry empty bodies, which
// does not affect JA4.
func helloFromParts(sni string, alpn []string, ciphers, exts, sigs []uint16) []byte {
	var body []byte
	for _, e := range exts {
		var d []byte
		switch e {
		case 0x0000:
			d = binary.BigEndian.AppendUint16(d, uint16(len(sni)+3))
			d = append(d, 0)
			d = binary.BigEndian.AppendUint16(d, uint16(len(sni)))
			d = append(d, sni...)
		case 0x0010:
			var list []byte
			for _, a := range alpn {
				list = append(list, byte(len(a)))
				list = append(list, a...)
			}
			d = append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...)
		case 0x000d:
			d = binary.BigEndian.AppendUint16(d, uint16(2*len(sigs)))
			for _, s := range sigs {
				d = binary.BigEndian.AppendUint16(d, s)
			}
		case 0x002b:
			d = []byte{4, 0x03, 0x04, 0x03, 0x03}
		}
		body = binary.BigEndian.AppendUint16(body, e)
		body = binary.BigEndian.AppendUint16(body, uint16(len(d)))
		body = append(body, d...)
	}
	var hello []byte
	hello = append(hello, 0x03, 0x03)
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0)
	hello = binary.BigEndian.AppendUint16(hello, uint16(2*len(ciphers)))
	for _, c := range ciphers {
		hello = binary.BigEndian.AppendUint16(hello, c)
	}
	hello = append(hello, 1, 0)
	hello = binary.BigEndian.AppendUint16(hello, uint16(len(body)))
	hello = append(hello, body...)
	hs := []byte{0x01, byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello))}
	hs = append(hs, hello...)
	rec := []byte{0x16, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	return append(rec, hs...)
}

// TestJA4SpecExample checks the worked example in FoxIO's JA4 specification
// (technical_details/JA4.md): the JA4_ro lists, in original order, must
// fingerprint as t13d1516h2_8daaf6152771_e5627efa2ab1.
func TestJA4SpecExample(t *testing.T) {
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	exts := []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015}
	sigs := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	rec := helloFromParts("example.com", []string{"h2", "http/1.1"}, ciphers, exts, sigs)
	ch, err := ParseClientHello(rec)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ch.JA4(), "t13d1516h2_8daaf6152771_e5627efa2ab1"; got != want {
		t.Errorf("JA4 = %s, want %s (FoxIO spec example)", got, want)
	}
	// GREASE values in every list must not change the fingerprint.
	g := []uint16{0x0a0a}
	rec = helloFromParts("example.com", []string{"h2"}, append(g, ciphers...), append(append(g, exts...), 0x1a1a), append(g, sigs...))
	ch, err = ParseClientHello(rec)
	if err != nil {
		t.Fatal(err)
	}
	if got := ch.JA4(); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Errorf("GREASE changed JA4: %s", got)
	}
}

func TestJA4Variants(t *testing.T) {
	// No SNI → "i"; no ALPN → "00".
	ch, err := ParseClientHello(BuildClientHello("", nil, []uint16{0x1301}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if ja4 := ch.JA4(); !strings.HasPrefix(ja4, "t13i0102") || ja4[8:10] != "00" {
		t.Errorf("JA4 without SNI/ALPN = %s", ja4)
	}
	// Non-alphanumeric ALPN uses the hex form's first and last characters.
	ch, _ = ParseClientHello(BuildClientHello("a.example", []string{"\x01x\xff"}, []uint16{0x1301}, nil))
	if ja4 := ch.JA4(); ja4[8:10] != "0f" {
		t.Errorf("non-alphanumeric ALPN = %s", ja4)
	}
	if ch.SNI != "a.example" || ch.TLSVersionName() != "TLSv13" {
		t.Errorf("SNI/version = %q %q", ch.SNI, ch.TLSVersionName())
	}
}

func TestParseClientHelloRejects(t *testing.T) {
	good := BuildClientHello("x.example", []string{"h2"}, []uint16{0x1301}, nil)
	cases := map[string][]byte{
		"empty":           nil,
		"not handshake":   {0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5},
		"server hello":    append([]byte{0x16, 0x03, 0x03, 0x00, 0x30, 0x02}, make([]byte, 0x2f)...),
		"truncated":       good[:20],
		"short handshake": {0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00},
		"http":            []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
	}
	for name, b := range cases {
		if _, err := ParseClientHello(b); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// Every truncation of a valid hello must error or parse, never panic.
	for i := range good {
		ParseClientHello(good[:i])
	}
}

func TestDNSRoundTrip(t *testing.T) {
	msg := BuildDNSResponse(0x1234, "api.example.com", "edge.example.net", []string{"192.0.2.7", "2001:db8::1"})
	d, err := ParseDNS(msg)
	if err != nil {
		t.Fatal(err)
	}
	if d.Query != "api.example.com" || !d.Response {
		t.Errorf("query/response = %q %v", d.Query, d.Response)
	}
	want := map[string]bool{"edge.example.net": true, "192.0.2.7": true, "2001:db8::1": true}
	for _, a := range d.Answers {
		delete(want, a)
	}
	if len(want) != 0 {
		t.Errorf("missing answers %v in %v", want, d.Answers)
	}
	for _, bad := range [][]byte{nil, {1, 2, 3}, msg[:14]} {
		if _, err := ParseDNS(bad); err == nil {
			t.Errorf("ParseDNS(%x) should fail", bad)
		}
	}
	for i := range msg {
		ParseDNS(msg[:i]) // must not panic
	}
	// A compression pointer loop must terminate with an error.
	loop := append([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, 0xc0, 12)
	if _, err := ParseDNS(loop); err == nil {
		t.Error("pointer loop should fail")
	}
}

func sampleSet() *events.Set {
	ok := true
	return &events.Set{
		Conns: []events.Conn{{TS: 1700000000.5, UID: "C1", OrigH: "10.0.0.5", OrigP: 50000, RespH: "192.0.2.10", RespP: 443, Proto: "tcp", Service: "ssl", Duration: 12.25, OrigBytes: 900, RespBytes: 52000, OrigPkts: 12, RespPkts: 40, ConnState: "SF",
			Pkts: []events.Pkt{{T: 1700000000.6, Dir: 1, Len: 517}, {T: 1700000000.65, Dir: -1, Len: 1448}, {T: 1700000002.0004, Dir: -1, Len: 90}}}},
		HTTP: []events.HTTP{{TS: 1700000001, UID: "C2", OrigH: "10.0.0.5", OrigP: 50001, RespH: "10.20.0.10", RespP: 80, Method: "GET", Host: "intranet", URI: "/a b?x=1", Status: 200, UserAgent: "curl/8.0", RespLen: 120}},
		DNS:  []events.DNS{{TS: 1700000002, UID: "C3", OrigH: "10.0.0.5", RespH: "10.0.0.53", Query: "api.openai.com", QType: "A", Answers: []string{"192.0.2.10", "192.0.2.11"}}},
		TLS:  []events.TLS{{TS: 1700000003, UID: "C1", OrigH: "10.0.0.5", OrigP: 50000, RespH: "192.0.2.10", RespP: 443, Version: "TLSv13", SNI: "api.openai.com", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", Established: true}},
		SSH:  []events.SSH{{TS: 1700000004, UID: "C4", OrigH: "10.0.0.5", OrigP: 50002, RespH: "10.20.0.30", RespP: 22, AuthSuccess: &ok, AuthAttempts: 1, Client: "SSH-2.0-OpenSSH_9.6"}},
	}
}

func TestZeekRoundTrip(t *testing.T) {
	in := sampleSet()
	for _, kind := range ZeekKinds {
		var buf bytes.Buffer
		if err := WriteZeek(&buf, kind, in); err != nil {
			t.Fatalf("write %s: %v", kind, err)
		}
		out, skipped, err := ReadZeek(&buf, "")
		if err != nil || skipped != 0 {
			t.Fatalf("read %s: skipped=%d err=%v\n%s", kind, skipped, err, buf.String())
		}
		if KindCount(out, kind) != 1 {
			t.Fatalf("%s: got counts %v", kind, out.Counts())
		}
	}
	var buf bytes.Buffer
	WriteZeek(&buf, "http", in)
	out, _, _ := ReadZeek(&buf, "")
	if h := out.HTTP[0]; h.URI != "/a b?x=1" || h.UserAgent != "curl/8.0" || h.Status != 200 {
		t.Errorf("http fields lost: %+v", h)
	}
	buf.Reset()
	WriteZeek(&buf, "dns", in)
	out, _, _ = ReadZeek(&buf, "")
	if len(out.DNS[0].Answers) != 2 {
		t.Errorf("dns answers lost: %+v", out.DNS[0])
	}
	buf.Reset()
	WriteZeek(&buf, ZeekPkts, in)
	out, _, _ = ReadZeek(&buf, "")
	if len(out.Series) != 1 || len(out.Series[0].Pkts) != 3 || out.Series[0].UID != "C1" {
		t.Fatalf("packet series lost: %+v", out.Series)
	}
	if p := out.Series[0].Pkts[2]; p.Dir != -1 || p.Len != 90 || math.Abs(p.T-1700000002.0004) > 0.0002 {
		t.Errorf("packet = %+v", p)
	}
	conns := sampleSet()
	conns.Conns[0].Pkts = nil
	conns.Series = out.Series
	if conns.AttachSeries() != 1 || len(conns.Conns[0].Pkts) != 3 {
		t.Error("series not attached by uid")
	}
	for _, bad := range []string{"", "abc", "12*5", "-1+5", "1+x"} {
		if _, ok := parsePktSeries(1, bad); ok {
			t.Errorf("parsePktSeries(%q) should fail", bad)
		}
	}
	buf.Reset()
	WriteZeek(&buf, "conn", in)
	out, _, _ = ReadZeek(&buf, "")
	if c := out.Conns[0]; c.Duration != 12.25 || c.RespBytes != 52000 || c.Service != "ssl" {
		t.Errorf("conn fields lost: %+v", c)
	}
}

func TestZeekJSONAndUnsetFields(t *testing.T) {
	jsonLog := `{"_path":"conn","ts":1700000000.1,"uid":"Cx","id.orig_h":"10.0.0.9","id.orig_p":4000,"id.resp_h":"192.0.2.1","id.resp_p":443,"proto":"tcp","service":"ssl","duration":3.5,"orig_bytes":100,"resp_bytes":2000}
{"_path":"ssl","ts":"2023-11-14T22:13:20.5Z","uid":"Cx","id.orig_h":"10.0.0.9","id.orig_p":4000,"id.resp_h":"192.0.2.1","id.resp_p":443,"server_name":"Api.Anthropic.com","established":true}
not json at all
`
	set, skipped, err := ReadZeek(strings.NewReader(jsonLog), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Conns) != 1 || len(set.TLS) != 1 || skipped != 1 {
		t.Fatalf("counts %v skipped %d", set.Counts(), skipped)
	}
	if set.TLS[0].SNI != "api.anthropic.com" || set.TLS[0].TS != 1700000000.5 {
		t.Errorf("ssl record = %+v", set.TLS[0])
	}
	tsv := "#separator \\x09\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\n" +
		"1700000000.0\tC1\t10.0.0.1\t1000\t10.0.0.2\t80\ttcp\t-\t-\t-\t-\n" +
		"garbage-line\n"
	set, skipped, err = ReadZeek(strings.NewReader(tsv), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Conns) != 1 || set.Conns[0].Service != "" || set.Conns[0].Duration != 0 {
		t.Errorf("unset fields should read as zero: %+v", set.Conns)
	}
	if skipped != 1 {
		t.Errorf("skipped = %d", skipped)
	}
	// Rows of a log whose kind cannot be determined are skipped, not guessed.
	set, skipped, err = ReadZeek(strings.NewReader("#fields\tts\tfoo\n1\tbar\n"), "")
	if err != nil || !set.Empty() || skipped != 1 {
		t.Errorf("unknown kind: err=%v counts=%v skipped=%d", err, set.Counts(), skipped)
	}
}

func TestZeekKindFromName(t *testing.T) {
	cases := map[string]string{"conn.log": "conn", "conn.00:00:00-01:00:00.log.gz": "conn", "ssl.log": "ssl", "x/http.json": "http", "notes.txt": ""}
	for name, want := range cases {
		if got := ZeekKindFromName(name); got != want {
			t.Errorf("%s → %q, want %q", name, got, want)
		}
	}
}

func TestReadEVE(t *testing.T) {
	eve := `{"timestamp":"2024-05-01T10:00:00.000000+0000","flow_id":7,"event_type":"flow","src_ip":"10.0.0.5","src_port":5000,"dest_ip":"192.0.2.9","dest_port":443,"proto":"tcp","app_proto":"tls","flow":{"pkts_toserver":10,"pkts_toclient":10,"bytes_toserver":1400,"bytes_toclient":40400,"start":"2024-05-01T10:00:00.000000+0000","end":"2024-05-01T10:00:30.000000+0000","state":"closed"}}
{"timestamp":"2024-05-01T10:00:00.100000+0000","flow_id":7,"event_type":"tls","src_ip":"10.0.0.5","src_port":5000,"dest_ip":"192.0.2.9","dest_port":443,"proto":"tcp","tls":{"sni":"API.OpenAI.com","version":"TLS 1.3","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1","ja3":{"hash":"abc"}}}
{"timestamp":"2024-05-01T10:00:01+0000","event_type":"dns","src_ip":"10.0.0.53","src_port":53,"dest_ip":"10.0.0.5","dest_port":40000,"proto":"UDP","dns":{"type":"answer","rrname":"api.openai.com","rrtype":"A","answers":[{"rrname":"api.openai.com","rrtype":"A","rdata":"192.0.2.9"}]}}
{"timestamp":"2024-05-01T10:00:02+0000","event_type":"http","src_ip":"10.0.0.5","src_port":5001,"dest_ip":"10.20.0.10","dest_port":80,"http":{"hostname":"intranet","url":"/login","http_method":"POST","status":401,"http_user_agent":"python-requests/2.31","length":12}}
{"timestamp":"2024-05-01T10:00:03+0000","event_type":"alert","src_ip":"10.0.0.5","dest_ip":"10.0.0.6","alert":{"signature":"x"}}
{"timestamp":"bad","event_type":"flow","src_ip":"10.0.0.5"}
{"broken json
`
	set, skipped, err := ReadEVE(strings.NewReader(eve))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Conns) != 1 || len(set.TLS) != 1 || len(set.DNS) != 1 || len(set.HTTP) != 1 {
		t.Fatalf("counts %v", set.Counts())
	}
	if skipped != 2 {
		t.Errorf("skipped = %d, want 2 (bad timestamp, broken json)", skipped)
	}
	c := set.Conns[0]
	if c.Duration != 30 || c.OrigBytes != 1000 || c.RespBytes != 40000 || c.Proto != "tcp" {
		t.Errorf("flow = %+v", c)
	}
	if set.TLS[0].SNI != "api.openai.com" || set.TLS[0].JA4 == "" || set.TLS[0].JA3 != "abc" {
		t.Errorf("tls = %+v", set.TLS[0])
	}
	if d := set.DNS[0]; d.OrigH != "10.0.0.5" || d.Answers[0] != "192.0.2.9" {
		t.Errorf("dns answer direction = %+v", d)
	}
	if h := set.HTTP[0]; h.Method != "POST" || h.Status != 401 {
		t.Errorf("http = %+v", h)
	}
	if _, ok := EVETime("2024-05-01T10:00:00.5+0200"); !ok {
		t.Error("EVE offset timestamp should parse")
	}
}

func TestReadWebLog(t *testing.T) {
	log := `10.0.0.5 - - [01/May/2024:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"
10.0.0.5 - - [01/May/2024:10:00:01 +0000] "POST /api/login HTTP/1.1" 401 - "-" "python-requests/2.31"
10.0.0.6 - - [01/May/2024:10:00:02 +0000] "GET /x HTTP/1.0" 404 0
this is not an access log line
10.0.0.7 - - [99/Foo/2024:10:00:02 +0000] "GET /x HTTP/1.0" 404 0
`
	set, skipped, err := ReadWebLog(strings.NewReader(log), "web01")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.HTTP) != 3 || skipped != 2 {
		t.Fatalf("http=%d skipped=%d", len(set.HTTP), skipped)
	}
	h := set.HTTP[1]
	if h.Method != "POST" || h.Status != 401 || h.RespLen != 0 || h.UserAgent != "python-requests/2.31" || h.RespH != "web01" {
		t.Errorf("record = %+v", h)
	}
	if set.HTTP[2].UserAgent != "" {
		t.Error("common log format has no user agent")
	}
}

func TestReadAuthLog(t *testing.T) {
	log := `May  1 10:00:00 web01 sshd[123]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2
May  1 10:00:01 web01 sshd[123]: Failed password for root from 203.0.113.9 port 4001 ssh2
May  1 10:00:02 web01 sshd[124]: Accepted publickey for deploy from 10.0.0.5 port 4002 ssh2: ED25519 SHA256:x
2024-05-01T10:00:03.000000+00:00 web01 sshd[125]: Invalid user test from 203.0.113.10 port 4003
May  1 10:00:04 web01 cron[1]: (root) CMD (true)
garbage
`
	set, _, err := ReadAuthLog(strings.NewReader(log), 2024)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Auth) != 4 {
		t.Fatalf("auth events = %d: %+v", len(set.Auth), set.Auth)
	}
	if a := set.Auth[0]; a.Success || a.User != "admin" || a.SrcIP != "203.0.113.9" || a.Host != "web01" {
		t.Errorf("failed login = %+v", a)
	}
	if a := set.Auth[2]; !a.Success || a.Method != "publickey" || a.User != "deploy" {
		t.Errorf("accepted login = %+v", a)
	}
	if set.Auth[0].TS < 1714500000 || set.Auth[0].TS > 1714600000 {
		t.Errorf("syslog timestamp not placed in 2024: %v", set.Auth[0].TS)
	}
}

func TestReadProcEvents(t *testing.T) {
	log := `{"ts":1714557600.5,"pid":4242,"comm":"python3","exe":"/usr/bin/python3","user":"bob","saddr":"10.0.0.5","daddr":"192.0.2.9","dport":443,"proto":"tcp","sni":"API.OpenAI.com"}
{"timestamp":"2024-05-01T10:00:01Z","pid":1,"comm":"curl","src_ip":"10.0.0.5","dst_ip":"192.0.2.10","dst_port":11434}
{"ts":1714557600,"pid":2,"saddr":"10.0.0.5","daddr":"192.0.2.9"}
not json
`
	set, skipped, err := ReadProcEvents(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Proc) != 2 || skipped != 2 {
		t.Fatalf("proc=%d skipped=%d", len(set.Proc), skipped)
	}
	if p := set.Proc[0]; p.Comm != "python3" || p.SNI != "api.openai.com" || p.Proto != "tcp" || p.DstP != 443 {
		t.Errorf("proc = %+v", p)
	}
	if p := set.Proc[1]; p.DstP != 11434 || p.Proto != "tcp" || p.TS == 0 {
		t.Errorf("alternate field names = %+v", p)
	}
}

func TestDetect(t *testing.T) {
	cases := []struct {
		name, head, want string
	}{
		{"x.bin", "\xd4\xc3\xb2\xa1rest", FormatPcap},
		{"x.bin", "\x0a\x0d\x0d\x0arest", FormatPcap},
		{"cap.pcapng", "", FormatPcap},
		{"conn.log", "#separator \\x09\n", FormatZeek},
		{"eve.json", `{"timestamp":"x","event_type":"flow"}`, FormatEVE},
		{"conn.json", `{"ts":1,"id.orig_h":"1.2.3.4"}`, FormatZeek},
		{"proc.json", `{"ts":1,"comm":"x","daddr":"1.2.3.4"}`, FormatProc},
		{"access.log", `1.2.3.4 - - [01/May/2024:10:00:00 +0000] "GET / HTTP/1.1" 200 1`, FormatWebLog},
		{"auth.log", "May  1 10:00:00 h sshd[1]: Accepted password for a from 1.2.3.4 port 1 ssh2", FormatAuthLog},
		{"notes.txt", "hello world", ""},
		{"data.json", `{"some":"json"}`, ""},
	}
	for _, c := range cases {
		if got := Detect(c.name, []byte(c.head)); got != c.want {
			t.Errorf("Detect(%s, %q) = %q, want %q", c.name, c.head, got, c.want)
		}
	}
}

func TestLoadDirectoryAndErrors(t *testing.T) {
	dir := t.TempDir()
	in := sampleSet()
	for _, kind := range []string{"conn", "ssl"} {
		var buf bytes.Buffer
		WriteZeek(&buf, kind, in)
		os.WriteFile(filepath.Join(dir, kind+".log"), buf.Bytes(), 0o644)
	}
	// gzip-compressed http log
	var buf bytes.Buffer
	WriteZeek(&buf, "http", in)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(buf.Bytes())
	zw.Close()
	os.WriteFile(filepath.Join(dir, "http.log.gz"), gz.Bytes(), 0o644)
	os.WriteFile(filepath.Join(dir, "README.txt"), []byte("not evidence"), 0o644)

	res, err := Load([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Events.Counts()
	if c["conn"] != 1 || c["tls"] != 1 || c["http"] != 1 {
		t.Errorf("counts = %v", c)
	}
	// Unrecognized files inside a directory are ignored quietly...
	for _, f := range res.Files {
		if f.Error != "" || strings.HasSuffix(f.Path, "README.txt") {
			t.Errorf("directory load should ignore the README: %+v", f)
		}
	}
	// ...but naming one directly is reported.
	res, err = Load([]string{filepath.Join(dir, "README.txt")}, Options{})
	if err != nil || len(res.Files) != 1 || res.Files[0].Error == "" {
		t.Errorf("an unrecognized file named directly should be reported: %+v", res.Files)
	}
	if _, err := Load([]string{filepath.Join(dir, "missing.pcap")}, Options{}); err == nil {
		t.Error("a missing path should be an error")
	}
	if _, err := Load([]string{dir}, Options{Format: "nonsense"}); err == nil {
		t.Error("an unknown format should be an error")
	}
	// Forcing a format on a file that does not match yields no records, not a crash.
	res, err = Load([]string{filepath.Join(dir, "README.txt")}, Options{Format: FormatEVE})
	if err != nil || !res.Events.Empty() {
		t.Errorf("forced format on junk: err=%v events=%v", err, res.Events.Counts())
	}
}

func TestPcapExtractsTLSHTTPAndDNS(t *testing.T) {
	client, server, resolver := "10.0.0.5", "192.0.2.10", "10.0.0.53"
	t0 := 1700000000.0
	var pkts []capture.DecodedPacket
	add := func(ts float64, src, dst string, sp, dp int, proto string, payload []byte, flags string) {
		hdr := 40
		if proto == "udp" {
			hdr = 28
		}
		pkts = append(pkts, capture.DecodedPacket{Timestamp: ts, SrcIP: src, DstIP: dst, SrcPort: sp, DstPort: dp,
			Protocol: proto, PayloadLen: len(payload), Size: len(payload) + hdr, Flags: flags, Payload: payload})
	}
	const syn, synack, pshack = "SYN", "SYN|ACK", "PSH|ACK"
	add(t0, resolver, client, 53, 40000, "udp", BuildDNSResponse(1, "api.openai.com", "", []string{server}), "")
	add(t0+0.1, client, server, 50000, 443, "tcp", nil, syn)
	add(t0+0.11, server, client, 443, 50000, "tcp", nil, synack)
	add(t0+0.12, client, server, 50000, 443, "tcp", BuildClientHello("api.openai.com", []string{"h2"}, []uint16{0x1301, 0x1302}, nil), pshack)
	add(t0+0.2, server, client, 443, 50000, "tcp", make([]byte, 1200), pshack)
	add(t0+1, client, "10.20.0.10", 50001, 80, "tcp", nil, syn)
	add(t0+1.01, client, "10.20.0.10", 50001, 80, "tcp", []byte("GET /admin?id=1 HTTP/1.1\r\nHost: intranet\r\nUser-Agent: python-requests/2.31\r\n\r\n"), pshack)
	add(t0+1.05, "10.20.0.10", client, 80, 50001, "tcp", []byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"), pshack)

	path := filepath.Join(t.TempDir(), "x.pcap")
	if err := capture.WritePcapFile(path, pkts); err != nil {
		t.Fatal(err)
	}
	res, err := ReadPcapFile(path, 60)
	if err != nil {
		t.Fatal(err)
	}
	set := res.Events
	if len(set.TLS) != 1 || set.TLS[0].SNI != "api.openai.com" || !strings.HasPrefix(set.TLS[0].JA4, "t13d") {
		t.Errorf("tls = %+v", set.TLS)
	}
	if len(set.DNS) != 1 || set.DNS[0].Query != "api.openai.com" || set.DNS[0].OrigH != client {
		t.Errorf("dns = %+v", set.DNS)
	}
	if len(set.HTTP) != 1 || set.HTTP[0].URI != "/admin?id=1" || set.HTTP[0].Status != 403 || set.HTTP[0].UserAgent != "python-requests/2.31" {
		t.Errorf("http = %+v", set.HTTP)
	}
	var tlsConn *events.Conn
	for i := range set.Conns {
		if set.Conns[i].RespP == 443 {
			tlsConn = &set.Conns[i]
		}
	}
	if tlsConn == nil || tlsConn.Service != "ssl" || len(tlsConn.Pkts) != 2 || tlsConn.OrigH != client {
		t.Errorf("tls conn = %+v", tlsConn)
	}
}

func TestPcapRejectsGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.pcap")
	os.WriteFile(path, []byte("this is not a capture file at all"), 0o644)
	if _, err := ReadPcapFile(path, 60); err == nil {
		t.Error("garbage pcap should fail")
	}
}

// TestPktSeriesChunks: long series are written over several rows (as the
// Zeek package does, to stay under Zeek's string field limit) and merged
// back in order; a token cut off by a field limit is dropped, not fatal.
func TestPktSeriesChunks(t *testing.T) {
	var pk []events.Pkt
	for i := 0; i < 2*SeriesChunk+50; i++ {
		d := int8(1)
		if i%3 == 0 {
			d = -1
		}
		pk = append(pk, events.Pkt{T: 1000 + float64(i)*0.25, Dir: d, Len: 40 + i})
	}
	set := &events.Set{Conns: []events.Conn{{TS: 1000, UID: "Cx", OrigH: "10.0.0.1", OrigP: 5000, RespH: "10.0.0.2", RespP: 22, Proto: "tcp", Pkts: pk}}}
	var buf bytes.Buffer
	if err := WriteZeek(&buf, ZeekPkts, set); err != nil {
		t.Fatal(err)
	}
	rows := 0
	for _, l := range strings.Split(buf.String(), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			rows++
		}
	}
	if rows != 3 {
		t.Fatalf("%d rows, want 3", rows)
	}
	got, _, err := ReadZeek(&buf, ZeekPkts)
	if err != nil {
		t.Fatal(err)
	}
	// Shuffle the row order: merging must not depend on it.
	got.Series[0], got.Series[2] = got.Series[2], got.Series[0]
	got.Conns = []events.Conn{{UID: "Cx"}}
	if n := got.AttachSeries(); n != 1 {
		t.Fatalf("attached %d", n)
	}
	m := got.Conns[0].Pkts
	if len(m) != len(pk) {
		t.Fatalf("merged %d packets, want %d", len(m), len(pk))
	}
	for i := range m {
		if m[i].Len != pk[i].Len || m[i].Dir != pk[i].Dir || math.Abs(m[i].T-pk[i].T) > 0.001 {
			t.Fatalf("packet %d: %+v, want %+v", i, m[i], pk[i])
		}
	}
	if s, ok := parsePktSeries(0, "0.0+40 1.5-100 3."); !ok || len(s) != 2 {
		t.Errorf("truncated last token: %v %v", s, ok)
	}
	if _, ok := parsePktSeries(0, "0.0+40 bad 3.0+1"); ok {
		t.Error("bad token in the middle accepted")
	}
	if _, ok := parsePktSeries(0, "bad"); ok {
		t.Error("single bad token accepted")
	}
}
