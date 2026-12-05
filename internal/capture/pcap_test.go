package capture

import (
	"path/filepath"
	"testing"
)

func TestPCAPWriteAndReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	for _, pattern := range []string{"agent", "human", "mixed"} {
		t.Run(pattern, func(t *testing.T) {
			ResetPseudoSeed()
			outPath := filepath.Join(dir, pattern+".pcap")
			writtenFlows, err := WriteTestPCAP(outPath, pattern)
			if err != nil {
				t.Fatalf("WriteTestPCAP(%s) failed: %v", pattern, err)
			}
			if len(writtenFlows) == 0 {
				t.Fatalf("expected non-empty flows for %s", pattern)
			}

			tracker := NewFlowTracker(30.0)
			readFlows, err := ReadPCAP(outPath, tracker)
			if err != nil {
				t.Fatalf("ReadPCAP(%s) failed: %v", pattern, err)
			}
			if len(readFlows) == 0 {
				t.Fatalf("expected flows read back from %s", outPath)
			}

			writtenPkts := 0
			for _, f := range writtenFlows {
				writtenPkts += f.PacketCount()
			}
			readPkts := 0
			for _, f := range readFlows {
				readPkts += f.PacketCount()
			}
			if readPkts != writtenPkts {
				t.Errorf("packet count mismatch for %s: wrote %d, read %d", pattern, writtenPkts, readPkts)
			}
		})
	}
}
