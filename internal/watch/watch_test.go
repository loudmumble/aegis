package watch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/ingest"
	"github.com/loudmumble/aegis/internal/store"
)

// scenarioLogs generates one scenario and returns its Zeek log files.
func scenarioLogs(t *testing.T, class string) (map[string][]byte, dataset.Labels) {
	t.Helper()
	root := t.TempDir()
	if _, err := dataset.Generate(root, dataset.GenOptions{Seed: 5, PerClass: 1, Classes: []string{class}, Splits: []string{"test"}}); err != nil {
		t.Fatal(err)
	}
	ds, _ := dataset.Open(root)
	scens, _ := ds.Scenarios("test")
	dir := filepath.Join(scens[0].Dir, "zeek")
	out := map[string][]byte{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		out[e.Name()] = b
	}
	return out, scens[0].Labels
}

// splitLog returns the header and the data lines of a Zeek TSV log.
func splitLog(b []byte) (header []byte, lines [][]byte) {
	for _, l := range bytes.SplitAfter(b, []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		if l[0] == '#' {
			if !bytes.HasPrefix(l, []byte("#close")) {
				header = append(header, l...)
			}
			continue
		}
		lines = append(lines, l)
	}
	return
}

func newWatcher(t *testing.T, dir, dbPath string) (*Watcher, *store.Store) {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(config.DefaultDetectConfig(), st)
	if err != nil {
		t.Fatal(err)
	}
	return NewWatcher(NewTailer([]string{dir}, ingest.Options{}), e, 0), st
}

func appendFile(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(data)
	f.Close()
}

// TestWatchFollowsGrowingZeekLogs feeds a compromised host's Zeek logs in
// three chunks, like a running Zeek would, and checks that each finding is
// raised exactly once, that partial lines wait for completion, and that a
// restart (new store handle, same file) does not re-alert.
func TestWatchFollowsGrowingZeekLogs(t *testing.T) {
	logs, labels := scenarioLogs(t, "compromised_host")
	dir := t.TempDir()
	db := filepath.Join(t.TempDir(), "aegis.db")
	w, st := newWatcher(t, dir, db)

	// Append each log's data in three byte ranges: the cut points fall in
	// the middle of lines, which must wait until they are complete.
	data := map[string][]byte{}
	for name, b := range logs {
		h, lines := splitLog(b)
		data[name] = bytes.Join(lines, nil)
		appendFile(t, filepath.Join(dir, name), h)
	}
	res, err := w.Step()
	if err != nil {
		t.Fatal(err)
	}
	if res.New != 0 || len(res.Fresh) != 0 {
		t.Fatalf("headers only should yield nothing: %+v", res)
	}
	seen := map[string]int{}
	for chunk := 0; chunk < 3; chunk++ {
		for name, d := range data {
			lo, hi := len(d)*chunk/3, len(d)*(chunk+1)/3
			appendFile(t, filepath.Join(dir, name), d[lo:hi])
		}
		res, err := w.Step()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Files {
			if f.Error != "" {
				t.Errorf("%s: %s", f.Path, f.Error)
			}
			if f.Skipped != 0 {
				t.Errorf("chunk %d: %s skipped %d lines (partial line handling broken?)", chunk, f.Path, f.Skipped)
			}
		}
		for _, f := range res.Fresh {
			seen[f.Key()]++
		}
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("finding %s raised %d times", k, n)
		}
	}
	for _, x := range labels.Expect {
		if !x.Applies("zeek") {
			continue
		}
		found := false
		for k := range seen {
			if strings.HasPrefix(k, x.Detector+"|") && strings.Contains(k, "|"+x.Host+"|") {
				found = true
			}
		}
		if !found {
			t.Errorf("expected %s on %s; raised: %v", x.Detector, x.Host, seen)
		}
	}
	// Nothing new: no alerts.
	if res, _ := w.Step(); res.New != 0 || len(res.Fresh) != 0 {
		t.Errorf("idle poll produced %+v", res)
	}
	st.Close()

	// Restart: a new watcher over the same files and store re-reads the
	// logs from the start but must not raise the same findings again.
	w2, st2 := newWatcher(t, dir, db)
	defer st2.Close()
	res2, err := w2.Step()
	if err != nil {
		t.Fatal(err)
	}
	if res2.New == 0 || len(res2.Fresh) != 0 {
		t.Errorf("restart re-alerted: new=%d fresh=%d", res2.New, len(res2.Fresh))
	}
}

func TestTailerRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.log")
	line := "2024-05-01T10:00:00+00:00 web01 sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2\n"
	os.WriteFile(p, []byte(line+line), 0o644)
	tl := NewTailer([]string{dir}, ingest.Options{})
	set, _, err := tl.Poll()
	if err != nil || len(set.Auth) != 2 {
		t.Fatalf("first poll: %v %v", set.Counts(), err)
	}
	appendFile(t, p, []byte(line))
	if set, _, _ := tl.Poll(); len(set.Auth) != 1 {
		t.Errorf("append: %v", set.Counts())
	}
	// Truncate and rewrite (copytruncate rotation).
	os.WriteFile(p, []byte(line), 0o644)
	if set, _, _ := tl.Poll(); len(set.Auth) != 1 {
		t.Errorf("after truncation: %v", set.Counts())
	}
	// Replace with a new file (rename rotation).
	os.Rename(p, p+".1")
	os.WriteFile(p, []byte(line+line+line), 0o644)
	if set, _, _ := tl.Poll(); len(set.Auth) != 3 {
		t.Errorf("after rename rotation: %v", set.Counts())
	}
}

func TestTailerSkipsAndReportsErrors(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "conn.log.gz"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "weird.log"), []byte("#separator \\x09\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hello\n"), 0o644)
	tl := NewTailer([]string{dir}, ingest.Options{})
	set, reps, err := tl.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if !set.Empty() || len(reps) != 1 || reps[0].Error == "" || !strings.HasSuffix(reps[0].Path, "notes.txt") {
		t.Errorf("expected only notes.txt reported as unrecognized: %+v", reps)
	}
	if _, _, err := NewTailer([]string{filepath.Join(dir, "missing")}, ingest.Options{}).Poll(); err == nil {
		t.Error("missing path should fail")
	}
}
