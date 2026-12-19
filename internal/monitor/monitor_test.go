package monitor

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
)

func records(t *testing.T, pattern string) []capture.RawRecord {
	pkts, err := capture.GeneratePackets(pattern, 1)
	if err != nil {
		t.Fatal(err)
	}
	var recs []capture.RawRecord
	for _, p := range pkts {
		f, _ := capture.BuildEthernetFrame(p)
		recs = append(recs, capture.RawRecord{Timestamp: p.Timestamp, LinkType: capture.LinkTypeEthernet, Data: f, OrigLen: len(f)})
	}
	return recs
}

func newTestMonitor(t *testing.T, preserve bool) (*Monitor, *bytes.Buffer, config.AegisConfig) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Alerts.JSONLogPath = filepath.Join(dir, "alerts.jsonl")
	cfg.Rules.RulesDir = filepath.Join(dir, "rules")
	var out bytes.Buffer
	m := New(cfg, Options{Interval: time.Hour, SkipLLM: true, Preserve: preserve, PcapDir: filepath.Join(dir, "pcap"), Source: "live:test"}, &out)
	return m, &out, cfg
}

func TestIntervalAlertsAndDedup(t *testing.T) {
	m, out, cfg := newTestMonitor(t, true)
	recs := records(t, "agent")
	half := len(recs) / 2
	for _, r := range recs[:half] {
		m.Add(r)
	}
	_, fresh, err := m.AnalyzeInterval(recs[half-1].Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 1 {
		t.Fatalf("expected 1 alert in first interval, got %d\n%s", len(fresh), out)
	}
	if len(m.SegmentsKept) != 1 {
		t.Fatalf("expected the alerting interval's pcap to be kept")
	}
	if fl, _, err := capture.FlowsFromFile(m.SegmentsKept[0], 30); err != nil || len(fl) != 1 {
		t.Errorf("preserved segment unreadable: %v", err)
	}

	for _, r := range recs[half:] {
		m.Add(r)
	}
	_, fresh, _ = m.AnalyzeInterval(recs[len(recs)-1].Timestamp)
	if len(fresh) != 0 {
		t.Errorf("the same flow/rule must not alert twice, got %d", len(fresh))
	}
	entries, _ := os.ReadDir(filepath.Join(filepath.Dir(cfg.Alerts.JSONLogPath), "pcap"))
	if len(entries) != 1 {
		t.Errorf("non-alerting segments must be deleted, found %d files", len(entries))
	}
	data, _ := os.ReadFile(cfg.Alerts.JSONLogPath)
	if strings.Count(string(data), "\n") != 1 || !strings.Contains(string(data), "live:test") {
		t.Errorf("expected exactly one logged alert: %s", data)
	}
}

func TestHumanTrafficNoAlerts(t *testing.T) {
	m, _, _ := newTestMonitor(t, true)
	recs := records(t, "human")
	for _, r := range recs {
		m.Add(r)
	}
	_, fresh, _ := m.AnalyzeInterval(recs[len(recs)-1].Timestamp)
	if len(fresh) != 0 || len(m.SegmentsKept) != 0 {
		t.Errorf("human traffic should not alert or keep pcaps")
	}
}

func TestRunConsumesStream(t *testing.T) {
	m, out, _ := newTestMonitor(t, false)
	pkts, _ := capture.GeneratePackets("beacon", 2)
	path := filepath.Join(t.TempDir(), "b.pcap")
	capture.WritePcapFile(path, pkts)
	src, closer, err := capture.OpenCapture(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	if err := m.Run(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	if m.AlertsRaised != 1 || !strings.Contains(out.String(), "Periodic callbacks") {
		t.Errorf("expected a beaconing alert at end of stream:\n%s", out)
	}
}

func TestTcpdumpCommand(t *testing.T) {
	c := TcpdumpCommand(context.Background(), "eth0", "tcp port 443", 96)
	got := strings.Join(c.Args, " ")
	if got != "tcpdump -i eth0 -n -U -w - -s 96 tcp port 443" {
		t.Errorf("unexpected tcpdump args: %s", got)
	}
}
