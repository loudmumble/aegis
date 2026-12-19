package dataset

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func smallDataset(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "ds")
	if _, err := Generate(root, GenOptions{Seed: 5, PerClass: 1, Classes: []string{"beacon_http", "benign_voip"}}); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCheck(t *testing.T) {
	root := smallDataset(t)
	if p, err := Check(root); err != nil || len(p) != 0 {
		t.Fatalf("fresh dataset: %v %v", p, err)
	}
	ds, _ := Open(root)
	id := ds.Manifest.Splits["test"][0]
	// wrong id in labels.json
	lp := filepath.Join(root, "test", id, "labels.json")
	l, _ := ReadLabels(lp)
	l.ID = "other"
	WriteLabels(lp, l)
	// duplicate id across splits and a scenario without inputs
	m := ds.Manifest
	m.Splits["train"] = append(m.Splits["train"], m.Splits["train"][0])
	WriteManifest(root, m)
	in := ds.Manifest.Splits["train"][0]
	os.Remove(filepath.Join(root, "train", in, "capture.pcap"))
	os.RemoveAll(filepath.Join(root, "train", in, "zeek"))
	p, err := Check(root)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(p, "\n")
	for _, want := range []string{`labels.json says id "other"`, "listed twice in split train", "no capture.pcap"} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems lack %q:\n%s", want, joined)
		}
	}
	if _, err := Check(t.TempDir()); err == nil {
		t.Error("directory without manifest accepted")
	}
}

func TestPackReproducibleAndVerify(t *testing.T) {
	root := smallDataset(t)
	out1 := filepath.Join(t.TempDir(), "a.tar.gz")
	out2 := filepath.Join(t.TempDir(), "b.tar.gz")
	if err := Pack(root, out1); err != nil {
		t.Fatal(err)
	}
	// Touching files must not change the archive.
	later := filepath.Join(root, "manifest.json")
	os.Chtimes(later, time2020, time2020)
	if err := Pack(root, out2); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(out1)
	b, _ := os.ReadFile(out2)
	if !bytes.Equal(a, b) {
		t.Error("pack is not reproducible")
	}
	// The archive holds SHA256SUMS first and every file under one top dir.
	gz, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(h.Name, "ds/") || h.Uid != 0 || h.ModTime.Unix() != 0 {
			t.Errorf("entry %s: uid %d mtime %v", h.Name, h.Uid, h.ModTime)
		}
		if h.Typeflag == tar.TypeReg {
			names = append(names, h.Name)
		}
	}
	if len(names) < 5 || names[0] != "ds/SHA256SUMS" {
		t.Errorf("archive entries: %v", names)
	}

	if p, err := VerifySums(root); err != nil || len(p) != 0 {
		t.Fatalf("verify fresh: %v %v", p, err)
	}
	ds, _ := Open(root)
	id := ds.Manifest.Splits["test"][0]
	os.WriteFile(filepath.Join(root, "test", id, "capture.pcap"), []byte("tampered"), 0o644)
	os.WriteFile(filepath.Join(root, "extra.txt"), []byte("x"), 0o644)
	os.Remove(filepath.Join(root, "site", "ja4.yaml"))
	p, err := VerifySums(root)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(p, "\n")
	for _, want := range []string{"changed: test/" + id + "/capture.pcap", "not listed: extra.txt", "missing: site/ja4.yaml"} {
		if !strings.Contains(joined, want) {
			t.Errorf("verify lacks %q:\n%s", want, joined)
		}
	}

	// Malformed and hostile SHA256SUMS are rejected.
	for _, bad := range []string{"nothex  file\n", strings.Repeat("a", 64) + "  ../etc/passwd\n", strings.Repeat("a", 64) + " onespace\n"} {
		os.WriteFile(filepath.Join(root, SumsFile), []byte(bad), 0o644)
		if _, err := VerifySums(root); err == nil {
			t.Errorf("accepted SHA256SUMS %q", bad)
		}
	}
	os.Remove(filepath.Join(root, SumsFile))
	if _, err := VerifySums(root); err == nil {
		t.Error("missing SHA256SUMS accepted")
	}
	// Pack refuses a broken dataset and an output inside the dataset.
	if err := Pack(root, filepath.Join(root, "x.tar.gz")); err == nil {
		t.Error("pack into the dataset accepted")
	}
	lp := filepath.Join(root, "test", id, "labels.json")
	os.WriteFile(lp, []byte("{}"), 0o644)
	if err := Pack(root, out1); err == nil {
		t.Error("pack of a broken dataset accepted")
	}
}

func TestAdd(t *testing.T) {
	root := smallDataset(t)
	src := t.TempDir()
	ds, _ := Open(root)
	from := filepath.Join(root, "test", ds.Manifest.Splits["test"][0])
	pcap := filepath.Join(src, "lab.pcap")
	data, _ := os.ReadFile(filepath.Join(from, "capture.pcap"))
	os.WriteFile(pcap, data, 0o644)
	auth := filepath.Join(src, "auth.log")
	os.WriteFile(auth, []byte("Jan  1 00:00:00 h sshd[1]: Accepted password for a from 10.0.0.1 port 1 ssh2\n"), 0o644)
	l := Labels{ID: "lab-001", Class: "beacon_http", Category: CatC2, Hosts: []string{"10.30.0.5"}, HostDays: 1,
		Expect: []Expectation{{Detector: "beacon", Host: "10.30.0.5"}}}
	dir, err := Add(root, AddOptions{Split: "test", Labels: l, Files: []string{pcap, auth, filepath.Join(from, "zeek")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"capture.pcap", "logs/auth.log", "zeek/conn.log", "labels.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	ds, _ = Open(root)
	if ds.Manifest.Synthetic || ds.Manifest.Classes["beacon_http"] != 2 {
		t.Errorf("manifest not updated: %+v", ds.Manifest)
	}
	if p, _ := Check(root); len(p) != 0 {
		t.Errorf("check after add: %v", p)
	}
	cases := []AddOptions{
		{Split: "test", Labels: l, Files: []string{pcap}},                                                         // duplicate id
		{Split: "test", Labels: Labels{ID: "x", Class: "c", Category: "bad", HostDays: 1}, Files: []string{pcap}}, // bad labels
		{Split: "", Labels: withID(l, "y"), Files: []string{pcap}},
		{Split: "test", Labels: withID(l, "../z"), Files: []string{pcap}},
		{Split: "test", Labels: withID(l, "w"), Files: nil},
		{Split: "test", Labels: withID(l, "v"), Files: []string{pcap, pcap}},
		{Split: "test", Labels: withID(l, "u"), Files: []string{filepath.Join(src, "missing.pcap")}},
	}
	for i, c := range cases {
		if _, err := Add(root, c); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	// failed adds leave nothing behind
	for _, id := range []string{"v", "u"} {
		if _, err := os.Stat(filepath.Join(root, "test", id)); err == nil {
			t.Errorf("failed add left %s", id)
		}
	}
	if _, err := Add(t.TempDir(), AddOptions{Split: "test", Labels: withID(l, "t"), Files: []string{pcap}}); err == nil {
		t.Error("add to a non-dataset accepted")
	}
}

func withID(l Labels, id string) Labels {
	l.ID = id
	return l
}

var time2020 = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
