// Package capture provides network flow tracking, packet timing extraction,
// PCAP/PCAPNG reading and writing, and synthetic traffic generation.
package capture

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// TCP flag names used in Packet.Flags. Flags are joined with "|", e.g. "PSH|ACK".
const (
	FlagFIN = "FIN"
	FlagSYN = "SYN"
	FlagRST = "RST"
	FlagPSH = "PSH"
	FlagACK = "ACK"
	FlagURG = "URG"
)

// FlowKey is a bidirectional flow identifier (sorted so A→B and B→A share a key).
// The ordering inside the key is canonical, NOT client/server; use
// NetworkFlow.ClientIP/ClientPort to know which side initiated the flow.
type FlowKey struct {
	SrcIP    string
	SrcPort  int
	DstIP    string
	DstPort  int
	Protocol string
}

// NewFlowKey creates a canonical (sorted) flow key so both directions map to same flow.
func NewFlowKey(srcIP string, srcPort int, dstIP string, dstPort int, protocol string) FlowKey {
	if srcIP > dstIP || (srcIP == dstIP && srcPort > dstPort) {
		return FlowKey{SrcIP: dstIP, SrcPort: dstPort, DstIP: srcIP, DstPort: srcPort, Protocol: protocol}
	}
	return FlowKey{SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP, DstPort: dstPort, Protocol: protocol}
}

// String returns a human-readable representation.
func (k FlowKey) String() string {
	return fmt.Sprintf("%s:%d → %s:%d (%s)", k.SrcIP, k.SrcPort, k.DstIP, k.DstPort, k.Protocol)
}

// Packet is a single observed packet within a flow.
type Packet struct {
	Timestamp   float64
	Size        int
	Direction   string // "forward" (client→server) or "reverse" (server→client)
	Flags       string // TCP flags, e.g. "SYN", "PSH|ACK"
	PayloadSize int
}

// NetworkFlow is a bidirectional network flow with timing data.
//
// "forward" means client→server and "reverse" means server→client, where the
// client is the side that sent the initial SYN (or, for flows whose start was
// not captured, the side with the higher / ephemeral port).
type NetworkFlow struct {
	Key               FlowKey
	ClientIP          string
	ClientPort        int
	Packets           []Packet
	StartTime         float64
	LastSeen          float64
	TotalBytesForward int
	TotalBytesReverse int
	IsComplete        bool
	started           bool
}

// NewNetworkFlow creates an empty flow for the given key. The key's Src side
// is assumed to be the client; FlowTracker overrides this from the first packet.
func NewNetworkFlow(key FlowKey) *NetworkFlow {
	return &NetworkFlow{Key: key, ClientIP: key.SrcIP, ClientPort: key.SrcPort}
}

// ServerIP returns the server-side IP.
func (f *NetworkFlow) ServerIP() string {
	if f.ClientIP == f.Key.SrcIP && f.ClientPort == f.Key.SrcPort {
		return f.Key.DstIP
	}
	return f.Key.SrcIP
}

// ServerPort returns the server-side port.
func (f *NetworkFlow) ServerPort() int {
	if f.ClientIP == f.Key.SrcIP && f.ClientPort == f.Key.SrcPort {
		return f.Key.DstPort
	}
	return f.Key.SrcPort
}

// Label returns "client:port → server:port (proto)" using the detected roles.
func (f *NetworkFlow) Label() string {
	return fmt.Sprintf("%s:%d → %s:%d (%s)", f.ClientIP, f.ClientPort, f.ServerIP(), f.ServerPort(), f.Key.Protocol)
}

// Duration returns the flow duration in seconds.
func (f *NetworkFlow) Duration() float64 {
	if f.started {
		return f.LastSeen - f.StartTime
	}
	return 0.0
}

// PacketCount returns the total number of packets.
func (f *NetworkFlow) PacketCount() int {
	return len(f.Packets)
}

// ForwardPackets returns client→server packets.
func (f *NetworkFlow) ForwardPackets() []Packet {
	return f.filter(func(p Packet) bool { return p.Direction == "forward" })
}

// ReversePackets returns server→client packets.
func (f *NetworkFlow) ReversePackets() []Packet {
	return f.filter(func(p Packet) bool { return p.Direction == "reverse" })
}

// ReverseDataPackets returns server→client packets that carry payload. These
// are the packets whose timing reflects response/token generation; pure ACKs
// and handshake packets are excluded.
func (f *NetworkFlow) ReverseDataPackets() []Packet {
	return f.filter(func(p Packet) bool { return p.Direction == "reverse" && p.PayloadSize > 0 })
}

// DataPackets returns all packets (either direction) that carry payload.
func (f *NetworkFlow) DataPackets() []Packet {
	return f.filter(func(p Packet) bool { return p.PayloadSize > 0 })
}

func (f *NetworkFlow) filter(keep func(Packet) bool) []Packet {
	var result []Packet
	for _, p := range f.Packets {
		if keep(p) {
			result = append(result, p)
		}
	}
	return result
}

// IATs returns inter-arrival times (ms) for the given packet sequence.
func IATs(pkts []Packet) []float64 {
	if len(pkts) < 2 {
		return nil
	}
	iats := make([]float64, 0, len(pkts)-1)
	for i := 1; i < len(pkts); i++ {
		iats = append(iats, (pkts[i].Timestamp-pkts[i-1].Timestamp)*1000)
	}
	return iats
}

// InterArrivalTimes returns all inter-arrival times in milliseconds.
func (f *NetworkFlow) InterArrivalTimes() []float64 { return IATs(f.Packets) }

// ForwardIATs returns inter-arrival times for forward direction only (ms).
func (f *NetworkFlow) ForwardIATs() []float64 { return IATs(f.ForwardPackets()) }

// ReverseIATs returns inter-arrival times for reverse direction only (ms).
func (f *NetworkFlow) ReverseIATs() []float64 { return IATs(f.ReversePackets()) }

// AddPacket adds a packet to this flow; direction is derived from the flow's client side.
func (f *NetworkFlow) AddPacket(timestamp float64, size int, srcIP string, srcPort int, flags string, payloadSize int) {
	direction := "reverse"
	if srcIP == f.ClientIP && srcPort == f.ClientPort {
		direction = "forward"
		f.TotalBytesForward += size
	} else {
		f.TotalBytesReverse += size
	}

	f.Packets = append(f.Packets, Packet{
		Timestamp:   timestamp,
		Size:        size,
		Direction:   direction,
		Flags:       flags,
		PayloadSize: payloadSize,
	})

	if !f.started {
		f.StartTime = timestamp
		f.started = true
	}
	if timestamp > f.LastSeen {
		f.LastSeen = timestamp
	}

	if containsFlag(flags, FlagFIN) || containsFlag(flags, FlagRST) {
		f.IsComplete = true
	}
}

func containsFlag(flags, flag string) bool {
	return flag != "" && strings.Contains(flags, flag)
}

// ToDict serializes for JSON export.
func (f *NetworkFlow) ToDict() map[string]interface{} {
	return map[string]interface{}{
		"flow_key": map[string]interface{}{
			"src_ip":   f.Key.SrcIP,
			"src_port": f.Key.SrcPort,
			"dst_ip":   f.Key.DstIP,
			"dst_port": f.Key.DstPort,
			"protocol": f.Key.Protocol,
		},
		"client":              fmt.Sprintf("%s:%d", f.ClientIP, f.ClientPort),
		"server":              fmt.Sprintf("%s:%d", f.ServerIP(), f.ServerPort()),
		"start_time":          f.StartTime,
		"duration":            f.Duration(),
		"packet_count":        f.PacketCount(),
		"forward_packets":     len(f.ForwardPackets()),
		"reverse_packets":     len(f.ReversePackets()),
		"total_bytes_forward": f.TotalBytesForward,
		"total_bytes_reverse": f.TotalBytesReverse,
		"is_complete":         f.IsComplete,
	}
}

// FlowTracker tracks active network flows and extracts timing data.
type FlowTracker struct {
	Flows          map[FlowKey]*NetworkFlow
	CompletedFlows []*NetworkFlow
	FlowTimeout    float64
	// closing holds flows that saw FIN/RST so trailing packets (FIN/ACK,
	// final ACK) attach to them instead of spawning a new flow.
	closing map[FlowKey]*NetworkFlow
}

// NewFlowTracker creates a FlowTracker with the given idle timeout (seconds).
func NewFlowTracker(flowTimeout float64) *FlowTracker {
	return &FlowTracker{
		Flows:       make(map[FlowKey]*NetworkFlow),
		FlowTimeout: flowTimeout,
		closing:     make(map[FlowKey]*NetworkFlow),
	}
}

// ProcessPacket processes a packet and returns its flow.
func (ft *FlowTracker) ProcessPacket(timestamp float64, srcIP string, srcPort int, dstIP string, dstPort int, protocol string, size int, flags string, payloadSize int) *NetworkFlow {
	key := NewFlowKey(srcIP, srcPort, dstIP, dstPort, protocol)

	// Trailing packets of a flow that just closed.
	if cf, ok := ft.closing[key]; ok {
		isNewSYN := containsFlag(flags, FlagSYN) && !containsFlag(flags, FlagACK)
		if !isNewSYN && timestamp-cf.LastSeen <= ft.FlowTimeout {
			cf.AddPacket(timestamp, size, srcIP, srcPort, flags, payloadSize)
			return cf
		}
		delete(ft.closing, key)
	}

	flow, exists := ft.Flows[key]
	if !exists {
		flow = NewNetworkFlow(key)
		flow.ClientIP, flow.ClientPort = inferClient(srcIP, srcPort, dstIP, dstPort, flags)
		ft.Flows[key] = flow
	}

	flow.AddPacket(timestamp, size, srcIP, srcPort, flags, payloadSize)

	if flow.IsComplete {
		ft.CompletedFlows = append(ft.CompletedFlows, flow)
		delete(ft.Flows, key)
		ft.closing[key] = flow
	}

	return flow
}

// inferClient decides which endpoint is the client from the first packet seen.
func inferClient(srcIP string, srcPort int, dstIP string, dstPort int, flags string) (string, int) {
	syn := containsFlag(flags, FlagSYN)
	ack := containsFlag(flags, FlagACK)
	switch {
	case syn && !ack:
		return srcIP, srcPort // SYN sender is the client
	case syn && ack:
		return dstIP, dstPort // SYN-ACK sender is the server
	case srcPort > dstPort:
		return srcIP, srcPort // mid-stream: ephemeral (higher) port is the client
	case dstPort > srcPort:
		return dstIP, dstPort
	default:
		return srcIP, srcPort
	}
}

// ExpireFlows expires flows idle for longer than FlowTimeout relative to
// currentTime (seconds since epoch). currentTime 0 means "now".
func (ft *FlowTracker) ExpireFlows(currentTime float64) []*NetworkFlow {
	if currentTime == 0 {
		currentTime = float64(time.Now().UnixNano()) / 1e9
	}
	var expired []*NetworkFlow
	for key, flow := range ft.Flows {
		if currentTime-flow.LastSeen > ft.FlowTimeout {
			flow.IsComplete = true
			expired = append(expired, flow)
			delete(ft.Flows, key)
		}
	}
	for key, flow := range ft.closing {
		if currentTime-flow.LastSeen > ft.FlowTimeout {
			delete(ft.closing, key)
		}
	}
	sortByStart(expired)
	ft.CompletedFlows = append(ft.CompletedFlows, expired...)
	return expired
}

// GetActiveFlows returns all currently active flows, ordered by start time.
func (ft *FlowTracker) GetActiveFlows() []*NetworkFlow {
	result := make([]*NetworkFlow, 0, len(ft.Flows))
	for _, flow := range ft.Flows {
		result = append(result, flow)
	}
	sortByStart(result)
	return result
}

// AllFlows returns completed flows followed by active flows.
func (ft *FlowTracker) AllFlows() []*NetworkFlow {
	all := make([]*NetworkFlow, 0, len(ft.CompletedFlows)+len(ft.Flows))
	all = append(all, ft.CompletedFlows...)
	return append(all, ft.GetActiveFlows()...)
}

// GetAnalyzableFlows returns active flows with enough packets for cadence analysis.
func (ft *FlowTracker) GetAnalyzableFlows(minPackets int) []*NetworkFlow {
	var result []*NetworkFlow
	for _, flow := range ft.GetActiveFlows() {
		if flow.PacketCount() >= minPackets {
			result = append(result, flow)
		}
	}
	return result
}

// Stats returns flow tracking statistics.
func (ft *FlowTracker) Stats() map[string]int {
	totalPackets := 0
	for _, f := range ft.Flows {
		totalPackets += f.PacketCount()
	}
	for _, f := range ft.CompletedFlows {
		totalPackets += f.PacketCount()
	}
	return map[string]int{
		"active_flows":    len(ft.Flows),
		"completed_flows": len(ft.CompletedFlows),
		"total_packets":   totalPackets,
	}
}

func sortByStart(flows []*NetworkFlow) {
	sort.SliceStable(flows, func(i, j int) bool {
		if flows[i].StartTime != flows[j].StartTime {
			return flows[i].StartTime < flows[j].StartTime
		}
		return flows[i].Key.String() < flows[j].Key.String()
	})
}

// SortFlowsByPacketCount sorts flows by packet count descending.
func SortFlowsByPacketCount(flows []*NetworkFlow) {
	sort.SliceStable(flows, func(i, j int) bool {
		return flows[i].PacketCount() > flows[j].PacketCount()
	})
}

// TrimPackets keeps only the most recent max packets of each active flow, to
// bound memory during long-running live capture. Byte counters are unchanged.
func (ft *FlowTracker) TrimPackets(max int) {
	if max <= 0 {
		return
	}
	for _, f := range ft.Flows {
		if len(f.Packets) > max {
			f.Packets = append([]Packet(nil), f.Packets[len(f.Packets)-max:]...)
		}
	}
}

// DrainCompleted returns and forgets completed flows.
func (ft *FlowTracker) DrainCompleted() []*NetworkFlow {
	out := ft.CompletedFlows
	ft.CompletedFlows = nil
	return out
}
