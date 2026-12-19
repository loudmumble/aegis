package capture

import (
	"math"
	"reflect"
	"testing"
)

func TestNewFlowKeyCanonical(t *testing.T) {
	k1 := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	k2 := NewFlowKey("10.0.0.2", 80, "10.0.0.1", 1234, "tcp")
	if k1 != k2 {
		t.Errorf("expected canonical keys to be equal: %v vs %v", k1, k2)
	}
}

func TestNewFlowKeySameIP(t *testing.T) {
	k1 := NewFlowKey("10.0.0.1", 1234, "10.0.0.1", 80, "tcp")
	k2 := NewFlowKey("10.0.0.1", 80, "10.0.0.1", 1234, "tcp")
	if k1 != k2 {
		t.Errorf("expected same-IP keys to be equal: %v vs %v", k1, k2)
	}
}

func TestFlowKeyString(t *testing.T) {
	k := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	s := k.String()
	if s == "" {
		t.Error("expected non-empty string")
	}
}

func TestNewNetworkFlow(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	if flow.PacketCount() != 0 {
		t.Error("expected zero packets initially")
	}
	if flow.Duration() != 0 {
		t.Error("expected zero duration initially")
	}
}

func TestAddPacketForward(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 100, key.SrcIP, key.SrcPort, "PA", 80)

	if flow.PacketCount() != 1 {
		t.Errorf("expected 1 packet, got %d", flow.PacketCount())
	}
	if flow.TotalBytesForward != 100 {
		t.Errorf("expected 100 forward bytes, got %d", flow.TotalBytesForward)
	}
	if flow.StartTime != 1000.0 {
		t.Errorf("expected start time 1000, got %f", flow.StartTime)
	}
}

func TestAddPacketReverse(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 200, key.DstIP, key.DstPort, "PA", 150)

	if flow.TotalBytesReverse != 200 {
		t.Errorf("expected 200 reverse bytes, got %d", flow.TotalBytesReverse)
	}
	if flow.Packets[0].Direction != "reverse" {
		t.Errorf("expected reverse direction, got %s", flow.Packets[0].Direction)
	}
}

func TestAddPacketFIN(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 50, key.SrcIP, key.SrcPort, "FIN", 0)

	if !flow.IsComplete {
		t.Error("expected flow to be complete after FIN")
	}
}

func TestAddPacketRST(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 50, key.SrcIP, key.SrcPort, "RST", 0)

	if !flow.IsComplete {
		t.Error("expected flow to be complete after RST")
	}
}

func TestDuration(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 100, key.SrcIP, key.SrcPort, "", 0)
	flow.AddPacket(1005.0, 100, key.SrcIP, key.SrcPort, "", 0)

	if flow.Duration() != 5.0 {
		t.Errorf("expected duration 5.0, got %f", flow.Duration())
	}
}

func TestForwardReversePackets(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 100, key.SrcIP, key.SrcPort, "", 0)
	flow.AddPacket(1001.0, 200, key.DstIP, key.DstPort, "", 0)
	flow.AddPacket(1002.0, 100, key.SrcIP, key.SrcPort, "", 0)

	if len(flow.ForwardPackets()) != 2 {
		t.Errorf("expected 2 forward packets, got %d", len(flow.ForwardPackets()))
	}
	if len(flow.ReversePackets()) != 1 {
		t.Errorf("expected 1 reverse packet, got %d", len(flow.ReversePackets()))
	}
}

func TestInterArrivalTimes(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 100, key.SrcIP, key.SrcPort, "", 0)
	flow.AddPacket(1000.050, 100, key.SrcIP, key.SrcPort, "", 0) // 50ms
	flow.AddPacket(1000.100, 100, key.SrcIP, key.SrcPort, "", 0) // 50ms

	iats := flow.InterArrivalTimes()
	if len(iats) != 2 {
		t.Fatalf("expected 2 IATs, got %d", len(iats))
	}
	if math.Abs(iats[0]-50.0) > 0.01 {
		t.Errorf("expected IAT ~50ms, got %f", iats[0])
	}
}

func TestInterArrivalTimesInsufficient(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 100, key.SrcIP, key.SrcPort, "", 0)

	iats := flow.InterArrivalTimes()
	if iats != nil {
		t.Error("expected nil IATs for single packet")
	}
}

func TestForwardIATs(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 100, key.SrcIP, key.SrcPort, "", 0)
	flow.AddPacket(1000.010, 200, key.DstIP, key.DstPort, "", 0) // reverse
	flow.AddPacket(1000.050, 100, key.SrcIP, key.SrcPort, "", 0) // forward

	fwdIATs := flow.ForwardIATs()
	if len(fwdIATs) != 1 {
		t.Fatalf("expected 1 forward IAT, got %d", len(fwdIATs))
	}
	if math.Abs(fwdIATs[0]-50.0) > 0.01 {
		t.Errorf("expected forward IAT ~50ms, got %f", fwdIATs[0])
	}
}

func TestReverseIATs(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 200, key.DstIP, key.DstPort, "", 0)
	flow.AddPacket(1000.010, 100, key.SrcIP, key.SrcPort, "", 0) // forward
	flow.AddPacket(1000.045, 200, key.DstIP, key.DstPort, "", 0)

	revIATs := flow.ReverseIATs()
	if len(revIATs) != 1 {
		t.Fatalf("expected 1 reverse IAT, got %d", len(revIATs))
	}
	if math.Abs(revIATs[0]-45.0) > 0.01 {
		t.Errorf("expected reverse IAT ~45ms, got %f", revIATs[0])
	}
}

func TestToDict(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := NewNetworkFlow(key)
	flow.AddPacket(1000.0, 100, key.SrcIP, key.SrcPort, "", 0)

	d := flow.ToDict()
	if d["packet_count"] != 1 {
		t.Errorf("expected packet_count 1, got %v", d["packet_count"])
	}
	fk := d["flow_key"].(map[string]interface{})
	if fk["protocol"] != "tcp" {
		t.Errorf("expected protocol tcp, got %v", fk["protocol"])
	}
}

func TestFlowTrackerProcessPacket(t *testing.T) {
	ft := NewFlowTracker(30.0)
	flow := ft.ProcessPacket(1000.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)
	if flow == nil {
		t.Fatal("expected non-nil flow")
	}
	if len(ft.Flows) != 1 {
		t.Errorf("expected 1 active flow, got %d", len(ft.Flows))
	}
}

func TestFlowTrackerCompleteOnFIN(t *testing.T) {
	ft := NewFlowTracker(30.0)
	ft.ProcessPacket(1000.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)
	ft.ProcessPacket(1001.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 50, "FIN", 0)

	if len(ft.Flows) != 0 {
		t.Errorf("expected 0 active flows after FIN, got %d", len(ft.Flows))
	}
	if len(ft.CompletedFlows) != 1 {
		t.Errorf("expected 1 completed flow, got %d", len(ft.CompletedFlows))
	}
}

func TestFlowTrackerExpireFlows(t *testing.T) {
	ft := NewFlowTracker(30.0)
	ft.ProcessPacket(1000.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)

	expired := ft.ExpireFlows(1100.0) // 100s later
	if len(expired) != 1 {
		t.Errorf("expected 1 expired flow, got %d", len(expired))
	}
	if len(ft.Flows) != 0 {
		t.Errorf("expected 0 active flows after expire, got %d", len(ft.Flows))
	}
}

func TestFlowTrackerExpireFlowsNotExpired(t *testing.T) {
	ft := NewFlowTracker(30.0)
	ft.ProcessPacket(1000.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)

	expired := ft.ExpireFlows(1010.0) // only 10s later
	if len(expired) != 0 {
		t.Errorf("expected 0 expired flows, got %d", len(expired))
	}
	if len(ft.Flows) != 1 {
		t.Errorf("expected 1 active flow, got %d", len(ft.Flows))
	}
}

func TestGetActiveFlows(t *testing.T) {
	ft := NewFlowTracker(30.0)
	ft.ProcessPacket(1000.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)
	ft.ProcessPacket(1000.0, "10.0.0.3", 5678, "10.0.0.4", 443, "tcp", 200, "", 0)

	active := ft.GetActiveFlows()
	if len(active) != 2 {
		t.Errorf("expected 2 active flows, got %d", len(active))
	}
}

func TestGetAnalyzableFlows(t *testing.T) {
	ft := NewFlowTracker(30.0)
	// Add 25 packets to one flow
	for i := 0; i < 25; i++ {
		ft.ProcessPacket(1000.0+float64(i)*0.05, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)
	}
	// Add 5 packets to another
	for i := 0; i < 5; i++ {
		ft.ProcessPacket(1000.0+float64(i)*0.05, "10.0.0.3", 5678, "10.0.0.4", 443, "tcp", 100, "", 0)
	}

	analyzable := ft.GetAnalyzableFlows(20)
	if len(analyzable) != 1 {
		t.Errorf("expected 1 analyzable flow, got %d", len(analyzable))
	}
}

func TestStats(t *testing.T) {
	ft := NewFlowTracker(30.0)
	ft.ProcessPacket(1000.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)
	ft.ProcessPacket(1001.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)

	stats := ft.Stats()
	if stats["active_flows"] != 1 {
		t.Errorf("expected 1 active flow, got %d", stats["active_flows"])
	}
	if stats["total_packets"] != 2 {
		t.Errorf("expected 2 total packets, got %d", stats["total_packets"])
	}
}

func TestGenerateTestFlowsAgent(t *testing.T) {
	flows, err := GenerateTestFlows("agent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(flows) == 0 {
		t.Fatal("expected at least one flow")
	}
	totalPkts := 0
	for _, f := range flows {
		totalPkts += f.PacketCount()
	}
	if totalPkts < 100 {
		t.Errorf("expected at least 100 packets in agent pattern, got %d", totalPkts)
	}
}

func TestGenerateTestFlowsHuman(t *testing.T) {
	flows, err := GenerateTestFlows("human")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(flows) == 0 {
		t.Fatal("expected at least one flow")
	}
}

func TestGenerateTestFlowsMixed(t *testing.T) {
	flows, err := GenerateTestFlows("mixed")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(flows) == 0 {
		t.Fatal("expected at least one flow")
	}
}

func TestGenerateTestFlowsInvalid(t *testing.T) {
	_, err := GenerateTestFlows("invalid")
	if err == nil {
		t.Error("expected error for invalid pattern")
	}
}

func TestSortFlowsByPacketCount(t *testing.T) {
	key1 := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	key2 := NewFlowKey("10.0.0.3", 5678, "10.0.0.4", 443, "tcp")
	f1 := NewNetworkFlow(key1)
	f2 := NewNetworkFlow(key2)
	f1.AddPacket(1000.0, 100, key1.SrcIP, key1.SrcPort, "", 0)
	f2.AddPacket(1000.0, 100, key2.SrcIP, key2.SrcPort, "", 0)
	f2.AddPacket(1001.0, 100, key2.SrcIP, key2.SrcPort, "", 0)

	flows := []*NetworkFlow{f1, f2}
	SortFlowsByPacketCount(flows)
	if flows[0].PacketCount() < flows[1].PacketCount() {
		t.Error("expected flows sorted by packet count descending")
	}
}

func TestContainsFlag(t *testing.T) {
	if !containsFlag("FINSYN", "FIN") {
		t.Error("expected FIN in FINSYN")
	}
	if !containsFlag("RST", "RST") {
		t.Error("expected RST in RST")
	}
	if containsFlag("PA", "FIN") {
		t.Error("expected FIN not in PA")
	}
	if containsFlag("", "FIN") {
		t.Error("expected FIN not in empty")
	}
}

func TestMultipleFlowsSameTracker(t *testing.T) {
	ft := NewFlowTracker(30.0)
	ft.ProcessPacket(1000.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 100, "", 0)
	ft.ProcessPacket(1000.0, "10.0.0.3", 5678, "10.0.0.4", 443, "tcp", 200, "", 0)
	ft.ProcessPacket(1001.0, "10.0.0.1", 1234, "10.0.0.2", 80, "tcp", 150, "", 0)

	if len(ft.Flows) != 2 {
		t.Errorf("expected 2 active flows, got %d", len(ft.Flows))
	}

	// Get the first flow
	key := NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := ft.Flows[key]
	if flow.PacketCount() != 2 {
		t.Errorf("expected 2 packets in first flow, got %d", flow.PacketCount())
	}
}

func TestGenerateDeterministic(t *testing.T) {
	a, _ := GeneratePackets("agent", 7)
	b, _ := GeneratePackets("agent", 7)
	c, _ := GeneratePackets("agent", 8)
	if len(a) != len(b) || !reflect.DeepEqual(a[10], b[10]) {
		t.Error("expected identical output for the same seed")
	}
	if reflect.DeepEqual(a[10], c[10]) {
		t.Error("expected different output for a different seed")
	}
}
