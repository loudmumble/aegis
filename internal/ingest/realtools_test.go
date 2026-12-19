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
	real := filepath.Join("testdata", "real")
	cases := []struct{ name, path, labels string }{
		{"zeek 9.0.2 compromised host", filepath.Join(real, "zeek9"), filepath.Join(real, "labels.json")},
		{"suricata 7.0.3 compromised host", filepath.Join(real, "suricata7-eve.json.gz"), filepath.Join(real, "labels.json")},
		{"zeek 9.0.2 + aegis package, agent in ssh", filepath.Join(real, "zeek9-ssh"), filepath.Join(real, "zeek9-ssh", "labels.json")},
		{"zeek 9.0.2 + aegis package, admin typing in ssh", filepath.Join(real, "zeek9-ssh-human"), filepath.Join(real, "zeek9-ssh-human", "labels.json")},
	}
	for _, tc := range cases {
		labels, err := dataset.ReadLabels(tc.labels)
		if err != nil {
			t.Fatal(err)
		}
		path := tc.path
		t.Run(tc.name, func(t *testing.T) {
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
			if c["conn"] == 0 {
				t.Errorf("no connections read: %v", c)
			}
			if labels.Class == "compromised_host" && (c["conn"] < 100 || c["http"] < 100 || c["tls"] < 10 || c["dns"] < 1) {
				t.Errorf("record counts look wrong: %v", c)
			}
			if labels.Class != "compromised_host" && c["pkts"] == 0 {
				t.Errorf("aegis_pkts.log not read: %v", c)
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
