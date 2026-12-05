// Package capture provides network flow tracking and packet timing extraction.
package capture

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// FlowKey is a bidirectional flow identifier (sorted so A→B and B→A share a key).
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
	Direction   string // "forward" or "reverse"
	Flags       string // TCP flags: SYN, ACK, PSH, FIN, RST
	PayloadSize int
}

// NetworkFlow is a bidirectional network flow with timing data.
type NetworkFlow struct {
	Key               FlowKey
	Packets           []Packet
	StartTime         float64
	LastSeen          float64
	TotalBytesForward int
	TotalBytesReverse int
	IsComplete        bool
	ServerName        string
	hasPackets        bool
}

// NewNetworkFlow creates an empty flow for the given key.
func NewNetworkFlow(key FlowKey) *NetworkFlow {
	return &NetworkFlow{Key: key}
}

// Duration returns the flow duration in seconds.
func (f *NetworkFlow) Duration() float64 {
	if f.hasPackets || f.StartTime > 0 {
		return f.LastSeen - f.StartTime
	}
	return 0.0
}

// PacketCount returns the total number of packets.
func (f *NetworkFlow) PacketCount() int {
	return len(f.Packets)
}

// ForwardPackets returns packets in the forward direction.
func (f *NetworkFlow) ForwardPackets() []Packet {
	var result []Packet
	for _, p := range f.Packets {
		if p.Direction == "forward" {
			result = append(result, p)
		}
	}
	return result
}

// ReversePackets returns packets in the reverse direction.
func (f *NetworkFlow) ReversePackets() []Packet {
	var result []Packet
	for _, p := range f.Packets {
		if p.Direction == "reverse" {
			result = append(result, p)
		}
	}
	return result
}

// InterArrivalTimes returns all inter-arrival times in milliseconds.
func (f *NetworkFlow) InterArrivalTimes() []float64 {
	if len(f.Packets) < 2 {
		return nil
	}
	iats := make([]float64, 0, len(f.Packets)-1)
	for i := 1; i < len(f.Packets); i++ {
		delta := (f.Packets[i].Timestamp - f.Packets[i-1].Timestamp) * 1000
		iats = append(iats, delta)
	}
	return iats
}

// ForwardIATs returns inter-arrival times for forward direction only (ms).
func (f *NetworkFlow) ForwardIATs() []float64 {
	fwd := f.ForwardPackets()
	if len(fwd) < 2 {
		return nil
	}
	iats := make([]float64, 0, len(fwd)-1)
	for i := 1; i < len(fwd); i++ {
		delta := (fwd[i].Timestamp - fwd[i-1].Timestamp) * 1000
		iats = append(iats, delta)
	}
	return iats
}

// ReverseIATs returns inter-arrival times for reverse direction only (ms).
func (f *NetworkFlow) ReverseIATs() []float64 {
	rev := f.ReversePackets()
	if len(rev) < 2 {
		return nil
	}
	iats := make([]float64, 0, len(rev)-1)
	for i := 1; i < len(rev); i++ {
		delta := (rev[i].Timestamp - rev[i-1].Timestamp) * 1000
		iats = append(iats, delta)
	}
	return iats
}

// PayloadReverseIATs returns reverse-direction IATs (ms) computed strictly over
// payload-bearing packets (excluding zero-payload TCP ACK/SYN/FIN control packets).
// Falls back to ReverseIATs if no payload-size metadata is present.
func (f *NetworkFlow) PayloadReverseIATs() []float64 {
	rev := f.ReversePackets()
	var payloadPkts []Packet
	for _, p := range rev {
		if p.PayloadSize > 0 {
			payloadPkts = append(payloadPkts, p)
		}
	}
	if len(payloadPkts) < 2 {
		return f.ReverseIATs()
	}
	iats := make([]float64, 0, len(payloadPkts)-1)
	for i := 1; i < len(payloadPkts); i++ {
		delta := (payloadPkts[i].Timestamp - payloadPkts[i-1].Timestamp) * 1000
		iats = append(iats, delta)
	}
	return iats
}

// PayloadInterArrivalTimes returns all-direction IATs (ms) over payload-bearing packets,
// falling back to InterArrivalTimes when no payload metadata is present.
func (f *NetworkFlow) PayloadInterArrivalTimes() []float64 {
	var payloadPkts []Packet
	for _, p := range f.Packets {
		if p.PayloadSize > 0 {
			payloadPkts = append(payloadPkts, p)
		}
	}
	if len(payloadPkts) < 2 {
		return f.InterArrivalTimes()
	}
	iats := make([]float64, 0, len(payloadPkts)-1)
	for i := 1; i < len(payloadPkts); i++ {
		delta := (payloadPkts[i].Timestamp - payloadPkts[i-1].Timestamp) * 1000
		iats = append(iats, delta)
	}
	return iats
}

// AddPacket adds a packet to this flow, determining direction automatically.
func (f *NetworkFlow) AddPacket(timestamp float64, size int, srcIP string, srcPort int, flags string, payloadSize int) {
	direction := "forward"
	if srcIP == f.Key.SrcIP && srcPort == f.Key.SrcPort {
		direction = "forward"
		f.TotalBytesForward += size
	} else {
		direction = "reverse"
		f.TotalBytesReverse += size
	}

	pkt := Packet{
		Timestamp:   timestamp,
		Size:        size,
		Direction:   direction,
		Flags:       flags,
		PayloadSize: payloadSize,
	}
	f.Packets = append(f.Packets, pkt)

	if !f.hasPackets {
		f.StartTime = timestamp
		f.hasPackets = true
	}
	f.LastSeen = timestamp

	if containsFlag(flags, "FIN") || containsFlag(flags, "RST") || containsFlag(flags, "F") || containsFlag(flags, "R") {
		f.IsComplete = true
	}
}

func containsFlag(flags, flag string) bool {
	for i := 0; i <= len(flags)-len(flag); i++ {
		if flags[i:i+len(flag)] == flag {
			return true
		}
	}
	return false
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
		"start_time":          f.StartTime,
		"duration":            f.Duration(),
		"packet_count":        f.PacketCount(),
		"forward_packets":     len(f.ForwardPackets()),
		"reverse_packets":     len(f.ReversePackets()),
		"total_bytes_forward": f.TotalBytesForward,
		"total_bytes_reverse": f.TotalBytesReverse,
		"is_complete":         f.IsComplete,
		"server_name":         f.ServerName,
	}
}

// FlowTracker tracks active network flows and extracts timing data.
type FlowTracker struct {
	Flows          map[FlowKey]*NetworkFlow
	CompletedFlows []*NetworkFlow
	FlowTimeout    float64
	DNSNames       map[string]string
}

// NewFlowTracker creates a FlowTracker with the given timeout.
func NewFlowTracker(flowTimeout float64) *FlowTracker {
	return &FlowTracker{
		Flows:       make(map[FlowKey]*NetworkFlow),
		FlowTimeout: flowTimeout,
		DNSNames:    make(map[string]string),
	}
}

// RecordDNS caches an IP -> hostname mapping from passive DNS observation.
func (ft *FlowTracker) RecordDNS(ip, hostname string) {
	if ip == "" || hostname == "" {
		return
	}
	if ft.DNSNames == nil {
		ft.DNSNames = make(map[string]string)
	}
	ft.DNSNames[ip] = hostname
}

// ResolveHost looks up a passively observed hostname for an IP.
func (ft *FlowTracker) ResolveHost(ip string) string {
	if ft.DNSNames == nil {
		return ""
	}
	return ft.DNSNames[ip]
}

// ProcessPacket processes a packet and returns its flow.
func (ft *FlowTracker) ProcessPacket(timestamp float64, srcIP string, srcPort int, dstIP string, dstPort int, protocol string, size int, flags string, payloadSize int) *NetworkFlow {
	key := NewFlowKey(srcIP, srcPort, dstIP, dstPort, protocol)

	flow, exists := ft.Flows[key]
	if !exists {
		flow = NewNetworkFlow(key)
		if host := ft.ResolveHost(dstIP); host != "" {
			flow.ServerName = host
		} else if host := ft.ResolveHost(srcIP); host != "" {
			flow.ServerName = host
		}
		ft.Flows[key] = flow
	}

	flow.AddPacket(timestamp, size, srcIP, srcPort, flags, payloadSize)

	if flow.IsComplete {
		ft.CompletedFlows = append(ft.CompletedFlows, flow)
		delete(ft.Flows, key)
	}

	return flow
}

// ExpireFlows expires flows that have been idle too long.
func (ft *FlowTracker) ExpireFlows(currentTime float64) []*NetworkFlow {
	if currentTime == 0 {
		currentTime = float64(time.Now().Unix())
	}
	var expired []*NetworkFlow
	var keysToRemove []FlowKey

	for key, flow := range ft.Flows {
		if currentTime-flow.LastSeen > ft.FlowTimeout {
			flow.IsComplete = true
			expired = append(expired, flow)
			keysToRemove = append(keysToRemove, key)
		}
	}

	for _, key := range keysToRemove {
		delete(ft.Flows, key)
	}

	ft.CompletedFlows = append(ft.CompletedFlows, expired...)
	return expired
}

// GetActiveFlows returns all currently active flows.
func (ft *FlowTracker) GetActiveFlows() []*NetworkFlow {
	result := make([]*NetworkFlow, 0, len(ft.Flows))
	for _, flow := range ft.Flows {
		result = append(result, flow)
	}
	return result
}

// GetAnalyzableFlows returns active flows with enough packets for cadence analysis.
func (ft *FlowTracker) GetAnalyzableFlows(minPackets int) []*NetworkFlow {
	var result []*NetworkFlow
	for _, flow := range ft.Flows {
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

// GenerateTestFlows generates synthetic network flows for testing.
// Patterns: "agent" (regular LLM streaming), "human" (irregular), "mixed" (transition).
func GenerateTestFlows(pattern string) ([]*NetworkFlow, error) {
	tracker := NewFlowTracker(30.0)

	srcIP := "10.0.0.50"
	dstIP := "192.168.1.100"
	srcPort := 54321
	dstPort := 443

	baseTime := 1000000000.0

	switch pattern {
	case "agent":
		t := baseTime
		for i := 0; i < 200; i++ {
			if i%20 == 0 {
				tracker.ProcessPacket(t, srcIP, srcPort, dstIP, dstPort, "tcp", 150+pseudoRandInt(200), "PA", 150)
				t += 0.001 + pseudoRandFloat()*0.004
			}
			iat := pseudoGauss(0.045, 0.003)
			if iat < 0.010 {
				iat = 0.010
			}
			t += iat
			tracker.ProcessPacket(t, dstIP, dstPort, srcIP, srcPort, "tcp", 20+pseudoRandInt(60), "PA", 50)
		}

	case "human":
		t := baseTime
		for i := 0; i < 100; i++ {
			thinkTime := pseudoExpovariate(0.5)
			if thinkTime > 15.0 {
				thinkTime = 15.0
			}
			t += thinkTime
			tracker.ProcessPacket(t, srcIP, srcPort, dstIP, dstPort, "tcp", 10+pseudoRandInt(200), "PA", 100)

			respDelay := 0.05 + pseudoRandFloat()*1.95
			t += respDelay
			tracker.ProcessPacket(t, dstIP, dstPort, srcIP, srcPort, "tcp", 50+pseudoRandInt(5000), "PA", 500)
		}

	case "mixed":
		t := baseTime
		// Phase 1: Human (50 exchanges)
		for i := 0; i < 50; i++ {
			t += pseudoExpovariate(0.5)
			tracker.ProcessPacket(t, srcIP, srcPort, dstIP, dstPort, "tcp", 10+pseudoRandInt(200), "PA", 100)
			t += 0.05 + pseudoRandFloat()*1.95
			tracker.ProcessPacket(t, dstIP, dstPort, srcIP, srcPort, "tcp", 50+pseudoRandInt(1000), "PA", 200)
		}
		// Phase 2: Agent (150 tokens)
		for i := 0; i < 150; i++ {
			if i%25 == 0 {
				tracker.ProcessPacket(t, srcIP, srcPort, dstIP, dstPort, "tcp", 200+pseudoRandInt(300), "PA", 300)
				t += 0.001 + pseudoRandFloat()*0.004
			}
			iat := pseudoGauss(0.045, 0.003)
			if iat < 0.010 {
				iat = 0.010
			}
			t += iat
			tracker.ProcessPacket(t, dstIP, dstPort, srcIP, srcPort, "tcp", 20+pseudoRandInt(60), "PA", 50)
		}

	default:
		return nil, fmt.Errorf("unknown pattern: %s. Use: agent, human, mixed", pattern)
	}

	// Expire all flows
	tracker.ExpireFlows(baseTime + 100000)
	all := append(tracker.CompletedFlows, tracker.GetActiveFlows()...)
	return all, nil
}

// Simple deterministic pseudo-random functions for test data generation.
var (
	pseudoMu   sync.Mutex
	pseudoSeed uint64 = 42
)

func pseudoRandFloat() float64 {
	pseudoMu.Lock()
	pseudoSeed = pseudoSeed*6364136223846793005 + 1442695040888963407
	val := float64(pseudoSeed>>33) / float64(1<<31)
	pseudoMu.Unlock()
	return val
}

func pseudoRandInt(max int) int {
	return int(pseudoRandFloat() * float64(max))
}

func pseudoGauss(mean, std float64) float64 {
	// Box-Muller transform
	u1 := pseudoRandFloat()
	u2 := pseudoRandFloat()
	if u1 < 1e-10 {
		u1 = 1e-10
	}
	z := math.Sqrt(-2*math.Log(u1)) * math.Cos(2*math.Pi*u2)
	return mean + std*z
}

func pseudoExpovariate(lambda float64) float64 {
	u := pseudoRandFloat()
	if u < 1e-10 {
		u = 1e-10
	}
	return -math.Log(u) / lambda
}

// ResetPseudoSeed resets the pseudo-random seed for reproducible tests.
func ResetPseudoSeed() {
	pseudoMu.Lock()
	pseudoSeed = 42
	pseudoMu.Unlock()
}

// SortFlowsByPacketCount sorts flows by packet count descending.
func SortFlowsByPacketCount(flows []*NetworkFlow) {
	sort.Slice(flows, func(i, j int) bool {
		return flows[i].PacketCount() > flows[j].PacketCount()
	})
}
