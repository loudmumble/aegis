// Package monitor implements live capture: packets are read from a pcap
// stream (normally `tcpdump -w -`), tracked into flows, and analyzed on a
// fixed interval with the shared pipeline.
package monitor

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/loudmumble/aegis/internal/alerting"
	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/ingest"
	"github.com/loudmumble/aegis/internal/pipeline"
)

// MaxPacketsPerFlow bounds memory per active flow.
const MaxPacketsPerFlow = 5000

// Options controls a monitor session.
type Options struct {
	Interval time.Duration
	SkipLLM  bool
	Verbose  bool
	Preserve bool   // keep pcap segments for intervals that raised alerts
	PcapDir  string // where segments are written when Preserve is set
	Source   string // label for alerts, e.g. "live:eth0"
	LLM      pipeline.Generator
}

// Monitor holds live-capture state.
type Monitor struct {
	cfg     config.AegisConfig
	opts    Options
	out     io.Writer
	mu      sync.Mutex
	asm     *ingest.Assembler
	tracker *capture.FlowTracker
	eng     *engine.Engine
	alerted map[string]bool // finding keys already alerted
	seg     *segment
	packets int
	// Stats
	Intervals    int
	AlertsRaised int
	SegmentsKept []string
}

type segment struct {
	path     string
	f        *os.File
	bw       *bufio.Writer
	w        *capture.PcapWriter
	linkType int
	records  int
}

// New creates a Monitor. The detection engine (and its store) lives for the
// whole session, so beaconing is scored across intervals.
func New(cfg config.AegisConfig, opts Options, out io.Writer) *Monitor {
	asm := ingest.NewAssembler(cfg.Capture.FlowTimeout)
	return &Monitor{
		cfg:     cfg,
		opts:    opts,
		out:     out,
		asm:     asm,
		tracker: asm.Tracker(),
		alerted: map[string]bool{},
	}
}

// Engine returns the monitor's detection engine, creating it on first use.
func (m *Monitor) engine() (*engine.Engine, error) {
	if m.eng != nil {
		return m.eng, nil
	}
	st, err := pipeline.OpenStore(m.cfg.Detect.StorePath)
	if err != nil {
		return nil, err
	}
	e, err := engine.New(m.cfg.Detect, st)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	m.eng = e
	return e, nil
}

// Close releases the engine's store.
func (m *Monitor) Close() error {
	if m.eng != nil && m.eng.Store != nil {
		return m.eng.Store.Close()
	}
	return nil
}

// Add ingests one captured record.
func (m *Monitor) Add(rec capture.RawRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.opts.Preserve {
		if err := m.writeSegment(rec); err != nil {
			return err
		}
	}
	p, err := capture.Decode(rec)
	if err != nil {
		return nil // non-TCP/UDP traffic is ignored
	}
	m.packets++
	m.asm.Add(p)
	return nil
}

func (m *Monitor) writeSegment(rec capture.RawRecord) error {
	if m.seg != nil && m.seg.linkType != rec.LinkType {
		m.closeSegment(true)
	}
	if m.seg == nil {
		if err := os.MkdirAll(m.opts.PcapDir, 0o755); err != nil {
			return err
		}
		name := fmt.Sprintf("aegis-%s-%03d.pcap", time.Now().UTC().Format("20060102T150405Z"), m.Intervals%1000)
		path := filepath.Join(m.opts.PcapDir, name)
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		bw := bufio.NewWriter(f)
		w, err := capture.NewPcapWriter(bw, rec.LinkType)
		if err != nil {
			f.Close()
			return err
		}
		m.seg = &segment{path: path, f: f, bw: bw, w: w, linkType: rec.LinkType}
	}
	m.seg.records++
	return m.seg.w.WriteRecord(rec)
}

// closeSegment closes the current segment, deleting it unless keep is true.
func (m *Monitor) closeSegment(keep bool) {
	if m.seg == nil {
		return
	}
	_ = m.seg.bw.Flush() // a kept segment that failed to flush is still usable up to the error
	m.seg.f.Close()
	if keep && m.seg.records > 0 {
		m.SegmentsKept = append(m.SegmentsKept, m.seg.path)
	} else {
		_ = os.Remove(m.seg.path)
	}
	m.seg = nil
}

// AnalyzeInterval runs the pipeline over flows with enough data, routes alerts
// that were not already raised for the same flow and rule, and rotates the
// pcap segment. now is the capture clock (seconds since epoch).
func (m *Monitor) AnalyzeInterval(now float64) (*pipeline.Result, []alerting.Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Intervals++

	m.tracker.ExpireFlows(now)
	completed := m.tracker.DrainCompleted()
	flows := append(completed, m.tracker.GetActiveFlows()...)

	eng, err := m.engine()
	if err != nil {
		return nil, nil, err
	}
	set := m.asm.Events(flows, m.opts.Source)
	res, err := pipeline.RunEvents(set, flows, m.cfg, pipeline.Options{SkipLLM: m.opts.SkipLLM, Source: m.opts.Source, LLM: m.opts.LLM, Engine: eng})
	if err != nil {
		return nil, nil, err
	}
	m.asm.Forget(completed)

	// Only route alerts for findings that are new (or more severe) this session.
	var fresh []alerting.Alert
	for _, a := range res.Alerts {
		k := a.FindingID + "|" + a.Severity
		if a.Finding != nil {
			k = a.Finding.Key() + "|" + a.Severity
		}
		if !m.alerted[k] {
			m.alerted[k] = true
			fresh = append(fresh, a)
		}
	}

	ts := time.Now().Format("15:04:05")
	fmt.Fprintf(m.out, "[%s] interval %d: %d packets, %d connections, %d findings, %d new alerts\n",
		ts, m.Intervals, m.packets, len(set.Conns), len(res.Findings), len(fresh))
	if m.opts.Verbose {
		fmt.Fprintf(m.out, "  %s\n", res.LLMNotice())
	}
	m.packets = 0

	ap := alerting.NewAlertPipeline(m.cfg.Alerts)
	ap.Console = m.out
	for _, err := range ap.Route(fresh) {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
	if len(fresh) > 0 || len(set.Conns) > 0 {
		res.Alerts = fresh
		if err := pipeline.RecordAnalysis(m.cfg, res); err != nil {
			fmt.Fprintf(os.Stderr, "warning: recording analysis: %v\n", err)
		}
	}
	m.AlertsRaised += len(fresh)

	if m.opts.Preserve {
		keep := len(fresh) > 0
		path := ""
		if m.seg != nil {
			path = m.seg.path
		}
		m.closeSegment(keep)
		if keep && path != "" {
			fmt.Fprintf(m.out, "  preserved %s\n", path)
		}
	}
	m.tracker.TrimPackets(MaxPacketsPerFlow)
	return res, fresh, nil
}

// Run reads records from src until ctx is cancelled or src ends, analyzing
// every opts.Interval and once more at the end.
func (m *Monitor) Run(ctx context.Context, src capture.PacketSource) error {
	recs := make(chan capture.RawRecord, 4096)
	errc := make(chan error, 1)
	go func() {
		defer close(recs)
		for {
			rec, err := src.Next()
			if err != nil {
				if err != io.EOF {
					errc <- err
				}
				return
			}
			select {
			case recs <- rec:
			case <-ctx.Done():
				return
			}
		}
	}()

	ticker := time.NewTicker(m.opts.Interval)
	defer ticker.Stop()
	now := func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	for {
		select {
		case <-ctx.Done():
			_, _, err := m.AnalyzeInterval(now())
			m.closeSegment(false)
			return err
		case rec, ok := <-recs:
			if !ok {
				_, _, err := m.AnalyzeInterval(now())
				m.closeSegment(false)
				select {
				case e := <-errc:
					return e
				default:
				}
				return err
			}
			if err := m.Add(rec); err != nil {
				return err
			}
		case <-ticker.C:
			if _, _, err := m.AnalyzeInterval(now()); err != nil {
				return err
			}
		}
	}
}

// TcpdumpCommand builds the tcpdump invocation used for live capture.
func TcpdumpCommand(ctx context.Context, iface, filter string, snaplen int) *exec.Cmd {
	args := []string{"-i", iface, "-n", "-U", "-w", "-"}
	if snaplen > 0 {
		args = append(args, "-s", fmt.Sprint(snaplen))
	}
	if filter != "" {
		args = append(args, filter)
	}
	return exec.CommandContext(ctx, "tcpdump", args...)
}
