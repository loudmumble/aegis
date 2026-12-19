// Package watch follows growing log files (Zeek's current logs, Suricata's
// eve.json, access and auth logs) and runs the detectors continuously,
// alerting once per new finding.
package watch

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/events"
	"github.com/loudmumble/aegis/internal/ingest"
)

// maxRead caps the bytes read from one file per poll, so a huge backlog is
// consumed over several polls instead of all at once.
const maxRead = 64 << 20

type fileState struct {
	info   os.FileInfo
	offset int64
	header []byte // Zeek TSV header lines, replayed before each new chunk
	format string
}

// Tailer reads the new complete lines of every log file under its paths.
// Rotation and truncation are detected (a replaced or shrunken file is read
// from the start). Compressed files and captures are skipped: watch follows
// live text logs.
type Tailer struct {
	Paths []string
	Opts  ingest.Options
	files map[string]*fileState
}

// NewTailer creates a tailer.
func NewTailer(paths []string, opts ingest.Options) *Tailer {
	return &Tailer{Paths: paths, Opts: opts, files: map[string]*fileState{}}
}

// FileReport describes what one poll read from one file.
type FileReport struct {
	Path    string
	Format  string
	Bytes   int64
	Records int
	Skipped int
	Error   string
}

func (t *Tailer) list() ([]string, error) {
	var out []string
	for _, p := range t.Paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := strings.ToLower(d.Name())
			if d.IsDir() {
				if path != p && strings.HasPrefix(name, ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || strings.HasPrefix(name, ".") || skipName(name) {
				return nil
			}
			out = append(out, path)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func skipName(name string) bool {
	for _, suf := range []string{".gz", ".bz2", ".xz", ".zst", ".pcap", ".pcapng", ".db", ".db-wal", ".db-shm"} {
		if strings.HasSuffix(name, suf) {
			return true
		}
	}
	// Zeek logs Aegis does not read.
	switch name {
	case "stats.log", "stderr.log", "stdout.log", "reporter.log", "loaded_scripts.log", "packet_filter.log", "capture_loss.log", "notice.log", "weird.log", "files.log", "analyzer.log", "x509.log", "known_hosts.log", "known_services.log", "software.log":
		return true
	}
	return false
}

// Poll reads everything appended since the last poll.
func (t *Tailer) Poll() (*events.Set, []FileReport, error) {
	paths, err := t.list()
	if err != nil {
		return nil, nil, err
	}
	set := &events.Set{}
	var reps []FileReport
	prev := make([]*fileState, 0, len(t.files))
	for _, st := range t.files {
		prev = append(prev, st)
	}
	for _, p := range paths {
		rep, s := t.pollFile(p, prev)
		if rep.Bytes > 0 || rep.Error != "" {
			reps = append(reps, rep)
		}
		set.Merge(s)
	}
	return set, reps, nil
}

func (t *Tailer) pollFile(path string, prev []*fileState) (FileReport, *events.Set) {
	rep := FileReport{Path: path}
	f, err := os.Open(path)
	if err != nil {
		rep.Error = err.Error()
		return rep, nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		rep.Error = err.Error()
		return rep, nil
	}
	st := t.files[path]
	if st == nil || !os.SameFile(st.info, info) {
		// A file renamed by rotation (auth.log → auth.log.1) keeps its
		// read position under the new name.
		for _, other := range prev {
			if other.info != nil && os.SameFile(other.info, info) {
				cp := *other
				st = &cp
				break
			}
		}
	}
	if st == nil || !os.SameFile(st.info, info) || info.Size() < st.offset {
		st = &fileState{}
	}
	t.files[path] = st
	st.info = info
	if info.Size() == st.offset {
		return rep, nil
	}
	if _, err := f.Seek(st.offset, io.SeekStart); err != nil {
		rep.Error = err.Error()
		return rep, nil
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxRead))
	if err != nil {
		rep.Error = err.Error()
		return rep, nil
	}
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		return rep, nil // no complete line yet
	}
	chunk := buf[:end+1]
	if st.offset == 0 {
		st.format = t.Opts.Format
		if st.format == "" || st.format == ingest.FormatAuto {
			st.format = ingest.Detect(path, chunk)
		}
		if st.format == ingest.FormatZeek && bytes.HasPrefix(chunk, []byte("#")) {
			st.header = zeekHeader(chunk)
		}
	}
	st.offset += int64(len(chunk))
	rep.Bytes = int64(len(chunk))
	rep.Format = st.format
	if st.format == "" {
		rep.Error = "unrecognized log format"
		return rep, nil
	}
	if st.format == ingest.FormatPcap {
		rep.Error = "captures are not followed; use 'aegis monitor' for live capture"
		return rep, nil
	}
	var r io.Reader = bytes.NewReader(chunk)
	if len(st.header) > 0 && !bytes.HasPrefix(chunk, []byte("#")) {
		r = io.MultiReader(bytes.NewReader(st.header), r)
	}
	set, skipped, err := ingest.ParseText(path, bufio.NewReader(r), st.format, t.Opts)
	if err != nil {
		rep.Error = err.Error()
	}
	rep.Skipped = skipped
	if set != nil {
		for _, n := range set.Counts() {
			rep.Records += n
		}
	}
	return rep, set
}

// zeekHeader returns the leading '#' lines of a Zeek TSV log.
func zeekHeader(b []byte) []byte {
	var h []byte
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 || b[0] != '#' {
			break
		}
		line := b[:i+1]
		if !bytes.HasPrefix(line, []byte("#close")) {
			h = append(h, line...)
		}
		b = b[i+1:]
	}
	return h
}

// Watcher runs the engine over a sliding window of recent evidence.
type Watcher struct {
	Tailer *Tailer
	Engine *engine.Engine
	// Window is how much recent evidence (seconds) is re-analyzed on every
	// poll, so sessions that span polls are judged whole. History beyond
	// the window lives in the engine's store (beacon pairs, findings).
	Window float64
	buf    *events.Set
	latest float64
}

// NewWatcher creates a watcher.
func NewWatcher(t *Tailer, e *engine.Engine, window float64) *Watcher {
	if window <= 0 {
		window = 6 * 3600
	}
	return &Watcher{Tailer: t, Engine: e, Window: window, buf: &events.Set{}}
}

// StepResult is the outcome of one poll.
type StepResult struct {
	Files    []FileReport
	New      int // records read
	Buffered int // records in the window
	Report   *engine.Report
	Fresh    []engine.Finding // new alert-level findings (not seen before at this severity)
}

// Step polls the files once and runs the detectors when there is new evidence.
func (w *Watcher) Step() (*StepResult, error) {
	set, reps, err := w.Tailer.Poll()
	if err != nil {
		return nil, err
	}
	res := &StepResult{Files: reps}
	for _, n := range set.Counts() {
		res.New += n
	}
	if res.New == 0 {
		return res, nil
	}
	w.buf.Merge(set)
	if _, hi := set.TimeRange(); hi > w.latest {
		w.latest = hi
	}
	w.buf.Prune(w.latest - w.Window)
	w.buf.Sources = nil
	for _, n := range w.buf.Counts() {
		res.Buffered += n
	}
	rep, err := w.Engine.Run(w.buf)
	if err != nil {
		return nil, fmt.Errorf("detectors: %w", err)
	}
	res.Report = rep
	for _, f := range rep.Findings {
		if engine.IsAlert(f.Severity) && rep.NewKeys[f.Key()] {
			res.Fresh = append(res.Fresh, f)
		}
	}
	return res, nil
}
