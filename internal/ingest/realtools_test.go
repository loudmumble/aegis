package ingest_test

import (
	"path/filepath"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/ingest"
)

// TestRealToolOutput runs the engine on logs written by real Zeek and real
// Suricata (see testdata/real/README.md) and checks every labeled detection.
func TestRealToolOutput(t *testing.T) {
	labels, err := dataset.ReadLabels(filepath.Join("testdata", "real", "labels.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"zeek 9.0.2":     filepath.Join("testdata", "real", "zeek9"),
		"suricata 7.0.3": filepath.Join("testdata", "real", "suricata7-eve.json.gz"),
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ingest.Load([]string{path}, ingest.Options{})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range res.Files {
				if f.Error != "" {
					t.Errorf("%s: %s", f.Path, f.Error)
				}
			}
			c := res.Events.Counts()
			if c["conn"] < 100 || c["http"] < 100 || c["tls"] < 10 || c["dns"] < 1 {
				t.Errorf("record counts look wrong: %v", c)
			}
			for _, d := range res.Events.DNS {
				if d.OrigH == "10.0.0.53" {
					t.Errorf("DNS client parsed as the resolver: %+v", d)
				}
			}
			e, err := engine.New(config.DefaultDetectConfig(), nil)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := e.Run(res.Events)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range labels.Expect {
				if !x.Applies("zeek") {
					continue
				}
				found := false
				for _, f := range rep.Alerts() {
					if f.Detector == x.Detector && f.Host == x.Host && (x.Peer == "" || x.Peer == f.Peer || x.Peer == f.PeerName) {
						found = true
					}
				}
				if !found {
					t.Errorf("missed %s on %s (peer %s); findings: %+v", x.Detector, x.Host, x.Peer, rep.Findings)
				}
			}
			expected := map[string]bool{}
			for _, x := range labels.Expect {
				expected[x.Host] = true
			}
			for _, f := range rep.Alerts() {
				if !expected[f.Host] {
					t.Errorf("unexpected alert on %s: %s", f.Host, f.Title)
				}
			}
		})
	}
}
