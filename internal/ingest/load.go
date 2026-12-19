// Package ingest converts Aegis's supported inputs into normalized events:
// pcap/pcapng captures, Zeek logs (TSV or JSON), Suricata EVE JSON, web
// server access logs, sshd auth logs and host-mode process events.
package ingest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/events"
)

// Input formats.
const (
	FormatAuto    = "auto"
	FormatPcap    = "pcap"
	FormatZeek    = "zeek"
	FormatEVE     = "eve"
	FormatWebLog  = "weblog"
	FormatAuthLog = "authlog"
	FormatProc    = "proc"
)

// Formats lists accepted --format values.
var Formats = []string{FormatAuto, FormatPcap, FormatZeek, FormatEVE, FormatWebLog, FormatAuthLog, FormatProc}

// Options controls loading.
type Options struct {
	Format      string  // one of Formats; "" means auto
	FlowTimeout float64 // pcap flow idle timeout (seconds)
	WebHost     string  // server name for web access logs
	AuthYear    int     // year for classic syslog timestamps (0 = current)
}

// FileReport describes one loaded file.
type FileReport struct {
	Path    string         `json:"path"`
	Format  string         `json:"format"`
	Records map[string]int `json:"records"`
	Skipped int            `json:"skipped_lines"`
	Error   string         `json:"error,omitempty"`
}

// Result is the outcome of Load.
type Result struct {
	Events *events.Set
	Flows  []*capture.NetworkFlow // pcap inputs only (research mode)
	Files  []FileReport
}

// Load reads every path (files, or directories walked recursively) and
// merges the evidence. Files whose format cannot be recognized are reported
// with an error and skipped; a path that does not exist is an error.
func Load(paths []string, opts Options) (*Result, error) {
	if opts.Format != "" {
		known := false
		for _, f := range Formats {
			known = known || f == opts.Format
		}
		if !known {
			return nil, fmt.Errorf("unknown input format %q (use one of %s)", opts.Format, strings.Join(Formats, ", "))
		}
	}
	if opts.FlowTimeout <= 0 {
		opts.FlowTimeout = 30
	}
	if opts.WebHost == "" {
		opts.WebHost = "web"
	}
	res := &Result{Events: &events.Set{}}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		var files []string
		if st.IsDir() {
			err := filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.Type().IsRegular() && !strings.HasPrefix(d.Name(), ".") {
					files = append(files, path)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			sort.Strings(files)
		} else {
			files = []string{p}
		}
		for _, f := range files {
			rep := loadFile(res, f, opts, st.IsDir())
			if rep != nil {
				res.Files = append(res.Files, *rep)
			}
		}
	}
	res.Events.Sort()
	return res, nil
}

// loadFile loads one file. In directory mode, unrecognized files are
// silently ignored (nil report) so label files and notes don't cause noise.
func loadFile(res *Result, path string, opts Options, fromDir bool) *FileReport {
	rep := &FileReport{Path: path}
	f, err := os.Open(path)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	defer f.Close()
	var r io.Reader = bufio.NewReaderSize(f, 1<<16)
	name := path
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		defer gz.Close()
		r = bufio.NewReaderSize(gz, 1<<16)
		name = strings.TrimSuffix(strings.TrimSuffix(path, ".gz"), ".GZ")
	}
	br := r.(*bufio.Reader)
	format := opts.Format
	if format == "" || format == FormatAuto {
		head, _ := br.Peek(4096)
		format = Detect(name, head)
	}
	rep.Format = format
	var set *events.Set
	var skipped int
	switch format {
	case FormatPcap:
		src, err := capture.NewPacketSource(br)
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		pr, err := ReadPcapSource(src, opts.FlowTimeout, path)
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		set, skipped = pr.Events, pr.Stats.Skipped
		res.Flows = append(res.Flows, pr.Flows...)
	case FormatZeek, FormatEVE, FormatWebLog, FormatAuthLog, FormatProc:
		set, skipped, err = ParseText(name, br, format, opts)
	case "":
		if fromDir {
			return nil
		}
		rep.Error = "unrecognized input format (use --format to set it)"
		return rep
	default:
		rep.Error = fmt.Sprintf("unknown format %q (use one of %s)", format, strings.Join(Formats, ", "))
		return rep
	}
	if err != nil {
		rep.Error = err.Error()
	}
	rep.Skipped = skipped
	if set != nil {
		rep.Records = set.Counts()
		set.Sources = []string{path}
		res.Events.Merge(set)
	}
	return rep
}

// ParseText parses a text input (every format except pcap) from r. name is
// used to infer the Zeek log kind when the log has no #path header.
func ParseText(name string, r io.Reader, format string, opts Options) (*events.Set, int, error) {
	switch format {
	case FormatZeek:
		return ReadZeek(r, ZeekKindFromName(name))
	case FormatEVE:
		return ReadEVE(r)
	case FormatWebLog:
		host := opts.WebHost
		if host == "" {
			host = "web"
		}
		return ReadWebLog(r, host)
	case FormatAuthLog:
		return ReadAuthLog(r, opts.AuthYear)
	case FormatProc:
		return ReadProcEvents(r)
	}
	return nil, 0, fmt.Errorf("format %q is not a text log format", format)
}

// Detect guesses the format of a file from its name and first bytes.
// It returns "" when the content is not recognized.
func Detect(name string, head []byte) string {
	if len(head) >= 4 {
		le := binary.LittleEndian.Uint32(head[:4])
		switch le {
		case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a:
			return FormatPcap
		}
	}
	lower := strings.ToLower(filepath.Base(name))
	if strings.HasSuffix(lower, ".pcap") || strings.HasSuffix(lower, ".pcapng") {
		return FormatPcap
	}
	text := string(head)
	if strings.HasPrefix(text, "#separator") {
		return FormatZeek
	}
	firstLine := text
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		firstLine = text[:i]
	}
	firstLine = strings.TrimSpace(firstLine)
	if strings.HasPrefix(firstLine, "{") {
		switch {
		case strings.Contains(firstLine, `"event_type"`):
			return FormatEVE
		case strings.Contains(firstLine, `"id.orig_h"`) || strings.Contains(firstLine, `"orig_h"`) || strings.Contains(firstLine, `"_path"`):
			return FormatZeek
		case strings.Contains(firstLine, `"comm"`) && (strings.Contains(firstLine, `"daddr"`) || strings.Contains(firstLine, `"dst_ip"`)):
			return FormatProc
		}
		return ""
	}
	if combinedLog.MatchString(firstLine) {
		return FormatWebLog
	}
	if (authSyslog.MatchString(firstLine) || authISO.MatchString(firstLine)) && bytes.Contains(head, []byte("sshd")) {
		return FormatAuthLog
	}
	if ZeekKindFromName(name) != "" && strings.HasPrefix(text, "#") {
		return FormatZeek
	}
	return ""
}
