package capture

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestValidateInterfaceName(t *testing.T) {
	if err := ValidateInterfaceName("eth0"); err != nil {
		t.Errorf("expected eth0 valid, got %v", err)
	}
	if err := ValidateInterfaceName("any"); err != nil {
		t.Errorf("expected any valid, got %v", err)
	}
	for _, bad := range []string{"", "-i", "eth0;id", "eth0 rm"} {
		if err := ValidateInterfaceName(bad); err == nil {
			t.Errorf("expected interface %q to be rejected", bad)
		}
	}
}

func TestThreadSafeFlowTrackerConcurrentAndPreserve(t *testing.T) {
	ts := NewThreadSafeFlowTracker(30.0)
	frame := buildEthernetIPv4TCP(flatPacket{
		timestamp: 1000.0,
		srcIP:     "10.0.0.1",
		srcPort:   50000,
		dstIP:     "10.0.0.2",
		dstPort:   443,
		flags:     "PA",
		payload:   50,
	})

	baseTS := float64(time.Now().UnixNano()) / 1e9
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			ts.IngestRaw(LivePacket{
				Timestamp: baseTS + float64(i)*0.045,
				LinkType:  dltEthernet,
				OrigLen:   len(frame),
				Data:      frame,
			}, "tcp")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_ = ts.SnapshotAndExpire(20)
		}
	}()
	wg.Wait()

	if ts.PacketCount() != 60 {
		t.Errorf("expected 60 ingested packets, got %d", ts.PacketCount())
	}

	flows := ts.SnapshotAndExpire(20)
	if len(flows) == 0 {
		t.Fatal("expected at least 1 analyzable flow")
	}
	dir := filepath.Join(t.TempDir(), "preserved")
	out, err := PreserveFlowsPCAP(dir, flows)
	if err != nil {
		t.Fatalf("PreserveFlowsPCAP failed: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("expected preserved pcap at %s: %v", out, err)
	}
}
