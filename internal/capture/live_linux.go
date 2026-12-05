//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrPermissionDenied indicates the process lacks CAP_NET_RAW / root privileges.
var ErrPermissionDenied = errors.New("live capture requires CAP_NET_RAW capability or root privileges")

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
	for _, r := range iface {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == ':' || r == '-') {
			return fmt.Errorf("invalid character in interface name: %q", iface)
		}
	}
	return nil
}

// OpenRawPacketStream opens a Linux AF_PACKET raw socket (CGO_ENABLED=0) and
// streams captured frames until ctx is cancelled.
func OpenRawPacketStream(ctx context.Context, iface string, snapLen int, out chan<- LivePacket) error {
	if err := ValidateInterfaceName(iface); err != nil {
		return err
	}
	if snapLen <= 0 || snapLen > 65535 {
		snapLen = 2048
	}

	// ETH_P_ALL in network byte order (0x0003 -> 0x0300)
	proto := int((uint16(0x0003) << 8) | (uint16(0x0003) >> 8))
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, proto)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return ErrPermissionDenied
		}
		return fmt.Errorf("opening AF_PACKET socket: %w", err)
	}
	defer syscall.Close(fd)

	if iface != "any" {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			return fmt.Errorf("interface %q not found: %w", iface, err)
		}
		sll := &syscall.SockaddrLinklayer{
			Protocol: uint16(proto),
			Ifindex:  ifi.Index,
		}
		if err := syscall.Bind(fd, sll); err != nil {
			return fmt.Errorf("binding to interface %q: %w", iface, err)
		}
	}

	// Set 250ms read timeout so ctx cancellation is responsive (< 250ms).
	tv := syscall.Timeval{Sec: 0, Usec: 250000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	buf := make([]byte, snapLen)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("receiving packet: %w", err)
		}
		if n <= 0 {
			continue
		}
		pktCopy := make([]byte, n)
		copy(pktCopy, buf[:n])
		select {
		case out <- LivePacket{
			Timestamp: float64(time.Now().UnixNano()) / 1e9,
			LinkType:  dltEthernet,
			OrigLen:   n,
			Data:      pktCopy,
		}:
		case <-ctx.Done():
			return nil
		}
	}
}

// ThreadSafeFlowTracker wraps FlowTracker with a mutex for concurrent live capture.
type ThreadSafeFlowTracker struct {
	mu      sync.Mutex
	tracker *FlowTracker
	pkts    int
}

// NewThreadSafeFlowTracker creates a mutex-protected FlowTracker.
func NewThreadSafeFlowTracker(flowTimeout float64) *ThreadSafeFlowTracker {
	return &ThreadSafeFlowTracker{
		tracker: NewFlowTracker(flowTimeout),
	}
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
	// Evict consumed completed flows to bound memory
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
