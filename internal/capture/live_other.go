//go:build !linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// ErrPermissionDenied indicates the platform or process lacks raw packet capture access.
var ErrPermissionDenied = errors.New("live AF_PACKET capture is only supported on Linux (or requires elevated privileges)")

// LivePacket represents a captured raw frame with timestamp and link type.
type LivePacket struct {
	Timestamp float64
	LinkType  uint32
	OrigLen   int
	Data      []byte
}

// ValidateInterfaceName validates a network interface name against option/path injection.
func ValidateInterfaceName(iface string) error {
	if iface == "" || strings.HasPrefix(iface, "-") {
		return fmt.Errorf("invalid interface name: %q", iface)
	}
	return nil
}

// OpenRawPacketStream returns ErrPermissionDenied on non-Linux platforms.
func OpenRawPacketStream(ctx context.Context, iface string, snapLen int, out chan<- LivePacket) error {
	return ErrPermissionDenied
}

// ThreadSafeFlowTracker wraps FlowTracker with a mutex for concurrent live capture.
type ThreadSafeFlowTracker struct {
	mu      sync.Mutex
	tracker *FlowTracker
	pkts    int
}

// NewThreadSafeFlowTracker creates a mutex-protected FlowTracker.
func NewThreadSafeFlowTracker(flowTimeout float64) *ThreadSafeFlowTracker {
	return &ThreadSafeFlowTracker{tracker: NewFlowTracker(flowTimeout)}
}

// IngestRaw dissects and records a raw packet safely, enforcing protoFilter.
func (t *ThreadSafeFlowTracker) IngestRaw(pkt LivePacket, protoFilter string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	pf := ParsePacketFilter(protoFilter)
	if ParseRawPacketFiltered(pkt.LinkType, pkt.Data, pkt.Timestamp, pkt.OrigLen, t.tracker, pf) {
		t.pkts++
		return true
	}
	return false
}

// SnapshotAndExpire expires idle flows and returns analyzable flows safely.
func (t *ThreadSafeFlowTracker) SnapshotAndExpire(minPackets int) []*NetworkFlow {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := float64(time.Now().UnixNano()) / 1e9
	t.tracker.ExpireFlows(now)
	analyzable := t.tracker.GetAnalyzableFlows(minPackets)
	completed := append([]*NetworkFlow(nil), t.tracker.CompletedFlows...)
	t.tracker.CompletedFlows = nil
	all := make([]*NetworkFlow, 0, len(analyzable)+len(completed))
	all = append(all, analyzable...)
	for _, f := range completed {
		if f.PacketCount() >= minPackets {
			all = append(all, f)
		}
	}
	return all
}

// PacketCount returns total ingested packets.
func (t *ThreadSafeFlowTracker) PacketCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pkts
}

// PreserveFlowsPCAP writes flagged flows to a timestamped PCAP file in pcapDir.
func PreserveFlowsPCAP(pcapDir string, flows []*NetworkFlow) (string, error) {
	if err := os.MkdirAll(pcapDir, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("aegis_preserved_%s.pcap", time.Now().UTC().Format("20060102_150405"))
	path := pcapDir + "/" + name
	if err := WritePCAP(path, flows); err != nil {
		return "", err
	}
	return path, nil
}
