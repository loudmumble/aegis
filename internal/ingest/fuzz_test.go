package ingest

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/engine"
)

// realSample returns up to n bytes of a gzipped real-tool log from testdata.
func realSample(f *testing.F, name string, n int) []byte {
	fh, err := os.Open(filepath.Join("testdata", "real", name))
	if err != nil {
		f.Fatal(err)
	}
	defer fh.Close()
	gz, err := gzip.NewReader(fh)
	if err != nil {
		f.Fatal(err)
	}
	b, _ := io.ReadAll(io.LimitReader(gz, int64(n)))
	return b
}

// FuzzParseText feeds arbitrary text to every text log parser (Zeek TSV and
// JSON, Suricata EVE, web access logs, auth logs, host-mode events) and runs
// the detectors on whatever parses. Nothing may panic.
func FuzzParseText(f *testing.F) {
	f.Add(realSample(f, "zeek9/conn.log.gz", 4096), uint8(0))
	f.Add(realSample(f, "zeek9/ssl.log.gz", 4096), uint8(0))
	f.Add(realSample(f, "suricata7-eve.json.gz", 4096), uint8(1))
	f.Add([]byte(`{"ts":1.5,"uid":"C1","id.orig_h":"10.0.0.1","id.orig_p":5,"id.resp_h":"10.0.0.2","id.resp_p":443,"proto":"tcp","duration":2}`+"\n"), uint8(0))
	f.Add([]byte("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tpkts\n1.0\tC1\t10.0.0.1\t5\t10.0.0.2\t22\t0+40 12-36 30+40\n"), uint8(0))
	f.Add([]byte(`10.0.0.9 - - [10/Oct/2026:13:55:36 +0000] "GET /a?id=1 HTTP/1.1" 404 12 "-" "curl/8"`+"\n"), uint8(2))
	f.Add([]byte("Oct 10 13:55:36 h sshd[1]: Failed password for root from 10.0.0.9 port 4 ssh2\n"), uint8(3))
	f.Add([]byte(`{"ts":1,"host":"h","pid":1,"exe":"/usr/bin/python3","dest_ip":"1.2.3.4","dest_port":443}`+"\n"), uint8(4))
	formats := []string{FormatZeek, FormatEVE, FormatWebLog, FormatAuthLog, FormatProc}
	names := []string{"conn.log", "ssl.log", "http.log", "dns.log", "ssh.log", "aegis_pkts.log", "x.log"}
	eng, err := engine.New(config.DefaultDetectConfig(), nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte, sel uint8) {
		format := formats[int(sel)%len(formats)]
		name := names[int(sel/8)%len(names)]
		set, _, err := ParseText(name, bytes.NewReader(data), format, Options{AuthYear: 2026})
		if err != nil || set == nil {
			return
		}
		set.Sort()
		set.AttachSeries()
		if _, err := eng.Run(set); err != nil {
			t.Fatalf("engine failed on parsed input: %v", err)
		}
		_ = Detect(name, data)
	})
}

// FuzzParseClientHello: arbitrary TLS records must not panic the
// ClientHello parser or JA4.
func FuzzParseClientHello(f *testing.F) {
	f.Add(BuildClientHello("api.example.com", []string{"h2", "http/1.1"}, []uint16{0x1301, 0x1302}, []uint16{0x000a}))
	f.Add(BuildClientHello("", nil, nil, nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		ch, err := ParseClientHello(b)
		if err != nil {
			return
		}
		_ = ch.JA4()
		_ = ch.TLSVersionName()
	})
}

// FuzzParseDNS: arbitrary DNS messages (compression loops, bad lengths).
func FuzzParseDNS(f *testing.F) {
	f.Add(BuildDNSResponse(7, "api.openai.com", "edge.example.net", []string{"203.0.113.5", "2001:db8::1"}))
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0, 0x0c})
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseDNS(b)
	})
}

// FuzzPktSeries: the aegis_pkts series field.
func FuzzPktSeries(f *testing.F) {
	f.Add("0+40 12-36 30+40")
	f.Add("")
	f.Add("99999999999999999999+1")
	f.Fuzz(func(t *testing.T, s string) {
		pkts, ok := parsePktSeries(1000, s)
		if !ok {
			return
		}
		if len(pkts) > MaxSeriesPkts {
			t.Fatalf("series longer than MaxSeriesPkts: %d", len(pkts))
		}
		// What parses must survive a format/parse round trip.
		again, ok := parsePktSeries(1000, formatPktSeries(1000, pkts))
		if !ok || len(again) != len(pkts) {
			t.Fatalf("round trip lost packets: %d -> %d", len(pkts), len(again))
		}
	})
}
