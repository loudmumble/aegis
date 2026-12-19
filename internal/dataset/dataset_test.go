package dataset

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/ingest"
)

func hashTree(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		out[rel] = sha256.Sum256(data)
		return nil
	})
	return out
}

func TestGenerateDeterministic(t *testing.T) {
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	opts := GenOptions{Seed: 11, PerClass: 1, Classes: []string{"agent_web", "beacon_http", "benign_voip"}}
	if _, err := Generate(a, opts); err != nil {
		t.Fatal(err)
	}
	opts.Workers = 1
	if _, err := Generate(b, opts); err != nil {
		t.Fatal(err)
	}
	ha, hb := hashTree(t, a), hashTree(t, b)
	if len(ha) == 0 || len(ha) != len(hb) {
		t.Fatalf("file counts differ: %d vs %d", len(ha), len(hb))
	}
	for k, v := range ha {
		if hb[k] != v {
			t.Errorf("%s differs between runs with the same seed", k)
		}
	}
	opts.Seed = 12
	Generate(c, opts)
	same := 0
	hc := hashTree(t, c)
	for k, v := range ha {
		if strings.HasSuffix(k, ".pcap") && hc[k] == v {
			same++
		}
	}
	if same != 0 {
		t.Errorf("%d captures identical across different seeds", same)
	}
}

func TestDatasetLayoutAndLabels(t *testing.T) {
	root := t.TempDir()
	m, err := Generate(root, GenOptions{Seed: 3, PerClass: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Synthetic || len(m.Classes) != len(Classes) || len(m.Splits["train"]) != len(Classes) {
		t.Errorf("manifest = %+v", m)
	}
	ds, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, split := range []string{"train", "test"} {
		scens, err := ds.Scenarios(split)
		if err != nil {
			t.Fatal(err)
		}
		if len(scens) != len(Classes) {
			t.Errorf("%s: %d scenarios", split, len(scens))
		}
		for _, s := range scens {
			if err := s.Labels.Validate(); err != nil {
				t.Errorf("%s: %v", s.Dir, err)
			}
			for _, mode := range []string{"pcap", "zeek"} {
				files := s.Files(mode)
				if len(files) == 0 {
					t.Errorf("%s: no %s inputs", s.Labels.ID, mode)
				}
				res, err := ingest.Load(files, ingest.Options{})
				if err != nil {
					t.Fatalf("%s %s: %v", s.Labels.ID, mode, err)
				}
				for _, f := range res.Files {
					if f.Error != "" {
						t.Errorf("%s: %s: %s", s.Labels.ID, f.Path, f.Error)
					}
				}
				if res.Events.Empty() {
					t.Errorf("%s %s: no events", s.Labels.ID, mode)
				}
			}
		}
	}
	for _, f := range []string{"inventory.yaml", "allowlist.yaml", "provider_cidrs.yaml", "ja4.yaml"} {
		if _, err := os.Stat(filepath.Join(ds.SiteDir(), f)); err != nil {
			t.Errorf("site file %s: %v", f, err)
		}
	}
	if _, err := ds.Scenarios("nope"); err == nil {
		t.Error("unknown split should fail")
	}
	if _, err := Generate(t.TempDir(), GenOptions{Classes: []string{"not_a_class"}}); err == nil {
		t.Error("unknown class should fail")
	}
}

func TestLabelsValidate(t *testing.T) {
	good := Labels{ID: "x", Class: "agent_web", Category: CatAttack, HostDays: 1, Expect: []Expectation{{Detector: "operator_behavior", Host: "10.0.0.1"}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(l *Labels){
		func(l *Labels) { l.ID = "" },
		func(l *Labels) { l.Category = "weird" },
		func(l *Labels) { l.HostDays = 0 },
		func(l *Labels) { l.Expect[0].Host = "" },
		func(l *Labels) { l.Category = CatBenign },
		func(l *Labels) { l.Category = CatScanner },
	}
	for i, mod := range bad {
		l := good
		l.Expect = append([]Expectation(nil), good.Expect...)
		mod(&l)
		if err := l.Validate(); err == nil {
			t.Errorf("case %d should fail validation", i)
		}
	}
	p := filepath.Join(t.TempDir(), "labels.json")
	if err := WriteLabels(p, good); err != nil {
		t.Fatal(err)
	}
	back, err := ReadLabels(p)
	if err != nil || back.ID != "x" || back.Version != FormatVersion {
		t.Errorf("round trip: %+v %v", back, err)
	}
	os.WriteFile(p, []byte(`{"id":"x","class":"c","category":"benign","host_days":1,"expect":[{"detector":"beacon","host":"h"}]}`), 0o644)
	if _, err := ReadLabels(p); err == nil {
		t.Error("ReadLabels should validate")
	}
	os.WriteFile(p, []byte(`{not json`), 0o644)
	if _, err := ReadLabels(p); err == nil {
		t.Error("bad JSON should fail")
	}
	e := Expectation{Inputs: []string{"pcap"}}
	if !e.Applies("pcap") || e.Applies("zeek") || !(Expectation{}).Applies("zeek") {
		t.Error("Applies")
	}
}

func TestOpenMissing(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "nothing")); err == nil {
		t.Error("missing dataset should fail")
	}
}
