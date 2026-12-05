package capture

import (
	"encoding/binary"
	"path/filepath"
	"testing"
)

func buildTestTLSClientHello(sni string) []byte {
	sniBytes := []byte(sni)
	// SNI extension payload: listLen(2) + type(1)=0 + nameLen(2) + name
	sniList := make([]byte, 2+1+2+len(sniBytes))
	binary.BigEndian.PutUint16(sniList[0:2], uint16(3+len(sniBytes)))
	sniList[2] = 0x00
	binary.BigEndian.PutUint16(sniList[3:5], uint16(len(sniBytes)))
	copy(sniList[5:], sniBytes)

	// Extension header: type(2)=0x0000 + len(2) + sniList
	ext := make([]byte, 4+len(sniList))
	binary.BigEndian.PutUint16(ext[0:2], 0x0000)
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(sniList)))
	copy(ext[4:], sniList)

	// ClientHello body: version(2) + random(32) + sessIDLen(1) + cipherLen(2)+2 + compLen(1)+1 + extTotal(2) + ext
	body := make([]byte, 2+32+1+4+2+2+len(ext))
	body[0], body[1] = 0x03, 0x03
	pos := 34
	body[pos] = 0 // sessIDLen
	pos++
	binary.BigEndian.PutUint16(body[pos:pos+2], 2) // cipherLen
	pos += 4
	body[pos] = 1 // compLen
	pos += 2
	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(len(ext)))
	pos += 2
	copy(body[pos:], ext)

	// Handshake header: 0x01 + len(3)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS Record header: 0x16 + version(2) + len(2)
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1], rec[2] = 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestIPv6AndPCAPNGRoundTrip(t *testing.T) {
	key := NewFlowKey("2001:db8::1", 51234, "2001:db8::2", 443, "tcp")
	flow := NewNetworkFlow(key)
	base := 1700000000.0
	for i := 0; i < 30; i++ {
		flow.AddPacket(base+float64(i)*0.045, 100, "2001:db8::2", 443, "PA", 60)
	}

	outPath := filepath.Join(t.TempDir(), "ipv6.pcapng")
	if err := WritePCAPNG(outPath, []*NetworkFlow{flow}); err != nil {
		t.Fatalf("WritePCAPNG failed: %v", err)
	}

	tracker := NewFlowTracker(30.0)
	flows, err := ReadPCAP(outPath, tracker)
	if err != nil {
		t.Fatalf("ReadPCAP(.pcapng) failed: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected 1 IPv6 flow, got %d", len(flows))
	}
	if flows[0].PacketCount() != 30 {
		t.Errorf("expected 30 packets, got %d", flows[0].PacketCount())
	}
	if flows[0].Key.SrcIP != "2001:db8::1" || flows[0].Key.DstIP != "2001:db8::2" {
		t.Errorf("unexpected IPv6 flow key: %s", flows[0].Key.String())
	}
}

func TestPayloadIATExcludesZeroPayloadACKs(t *testing.T) {
	key := NewFlowKey("10.0.0.1", 50000, "10.0.0.2", 443, "tcp")
	flow := NewNetworkFlow(key)
	base := 1700000000.0
	for i := 0; i < 10; i++ {
		// Real payload packet every 50ms
		flow.AddPacket(base+float64(i)*0.050, 120, "10.0.0.2", 443, "PA", 80)
		// Interleaved zero-payload TCP ACK 1ms later
		flow.AddPacket(base+float64(i)*0.050+0.001, 54, "10.0.0.2", 443, "A", 0)
	}
	payloadIATs := flow.PayloadReverseIATs()
	if len(payloadIATs) != 9 {
		t.Fatalf("expected 9 payload IATs, got %d", len(payloadIATs))
	}
	for _, iat := range payloadIATs {
		if iat < 49.0 || iat > 51.0 {
			t.Errorf("expected ~50ms payload IAT (excluding ACKs), got %.2fms", iat)
		}
	}
}

func TestExtractTLSSNI(t *testing.T) {
	hello := buildTestTLSClientHello("api.anthropic.com")
	if got := ExtractTLSSNI(hello); got != "api.anthropic.com" {
		t.Errorf("expected api.anthropic.com, got %q", got)
	}
}

func TestPacketFilter(t *testing.T) {
	f := ParsePacketFilter("tcp and port 443")
	if !f.Match("tcp", "10.0.0.1", 50000, "10.0.0.2", 443) {
		t.Error("expected tcp:443 to match")
	}
	if f.Match("udp", "10.0.0.1", 50000, "10.0.0.2", 443) {
		t.Error("expected udp:443 to be rejected")
	}
	if f.Match("tcp", "10.0.0.1", 50000, "10.0.0.2", 80) {
		t.Error("expected tcp:80 to be rejected")
	}

	fNot := ParsePacketFilter("tcp and not port 22")
	if fNot.Match("tcp", "10.0.0.1", 50000, "10.0.0.2", 22) {
		t.Error("expected port 22 to be excluded")
	}
	if !fNot.Match("tcp", "10.0.0.1", 50000, "10.0.0.2", 443) {
		t.Error("expected port 443 to pass")
	}
}
