package capture

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestPcapRoundTrip(t *testing.T) {
	pkts, err := GeneratePackets("agent", 1)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "a.pcap")
	if err := WritePcapFile(path, pkts); err != nil {
		t.Fatal(err)
	}
	src, closer, err := OpenCapture(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	for i := 0; ; i++ {
		rec, err := src.Next()
		if err == io.EOF {
			if i != len(pkts) {
				t.Fatalf("read %d records, wrote %d", i, len(pkts))
			}
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(rec)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		want := pkts[i]
		if got.SrcIP != want.SrcIP || got.DstPort != want.DstPort || got.Flags != want.Flags ||
			got.PayloadLen != want.PayloadLen || got.Protocol != "tcp" {
			t.Fatalf("record %d mismatch: got %+v want %+v", i, got, want)
		}
		if d := got.Timestamp - want.Timestamp; d > 1e-6 || d < -1e-6 {
			t.Fatalf("record %d timestamp drift %g", i, d)
		}
	}
}

func TestFlowsFromFileDirection(t *testing.T) {
	pkts, _ := GeneratePackets("agent", 1)
	path := filepath.Join(t.TempDir(), "a.pcap")
	WritePcapFile(path, pkts)
	flows, st, err := FlowsFromFile(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 || st.Decoded != len(pkts) || st.Skipped != 0 {
		t.Fatalf("unexpected flows=%d stats=%+v", len(flows), st)
	}
	f := flows[0]
	if f.ClientIP != "10.0.0.50" || f.ServerPort() != 443 {
		t.Errorf("client/server roles wrong: %s", f.Label())
	}
	if n := len(f.ReverseDataPackets()); n != 200 {
		t.Errorf("expected 200 server data packets, got %d", n)
	}
}

// A client whose IP sorts after the server's must still be the client.
func TestDirectionIndependentOfIPOrder(t *testing.T) {
	ft := NewFlowTracker(30)
	ft.ProcessPacket(1, "192.168.9.9", 50000, "10.0.0.1", 443, "tcp", 60, "SYN", 0)
	ft.ProcessPacket(2, "10.0.0.1", 443, "192.168.9.9", 50000, "tcp", 60, "SYN|ACK", 0)
	ft.ProcessPacket(3, "10.0.0.1", 443, "192.168.9.9", 50000, "tcp", 100, "PSH|ACK", 60)
	f := ft.GetActiveFlows()[0]
	if f.ClientIP != "192.168.9.9" {
		t.Fatalf("expected SYN sender as client, got %s", f.ClientIP)
	}
	if len(f.ReverseDataPackets()) != 1 {
		t.Error("server data should be reverse direction")
	}

	// Mid-stream capture (no SYN): the ephemeral port side is the client.
	ft2 := NewFlowTracker(30)
	ft2.ProcessPacket(1, "10.0.0.1", 443, "192.168.9.9", 50000, "tcp", 100, "PSH|ACK", 60)
	if c := ft2.GetActiveFlows()[0].ClientIP; c != "192.168.9.9" {
		t.Errorf("mid-stream client should be the high-port side, got %s", c)
	}
}

func TestTrailingPacketsAttachToClosedFlow(t *testing.T) {
	ft := NewFlowTracker(30)
	ft.ProcessPacket(1, "10.0.0.1", 5000, "10.0.0.2", 80, "tcp", 60, "SYN", 0)
	ft.ProcessPacket(2, "10.0.0.1", 5000, "10.0.0.2", 80, "tcp", 60, "FIN|ACK", 0)
	ft.ProcessPacket(3, "10.0.0.2", 80, "10.0.0.1", 5000, "tcp", 60, "FIN|ACK", 0)
	ft.ProcessPacket(4, "10.0.0.1", 5000, "10.0.0.2", 80, "tcp", 60, "ACK", 0)
	if len(ft.Flows) != 0 || len(ft.CompletedFlows) != 1 || ft.CompletedFlows[0].PacketCount() != 4 {
		t.Errorf("teardown packets split the flow: active=%d completed=%d", len(ft.Flows), len(ft.CompletedFlows))
	}
	// A new SYN on the same 5-tuple starts a new flow.
	ft.ProcessPacket(5, "10.0.0.1", 5000, "10.0.0.2", 80, "tcp", 60, "SYN", 0)
	if len(ft.Flows) != 1 {
		t.Error("expected a new flow after a fresh SYN")
	}
}

func buildPcap(t *testing.T, order binary.ByteOrder, nano bool, linkType int, frames [][]byte, ts []float64) []byte {
	t.Helper()
	var b bytes.Buffer
	magic := uint32(0xa1b2c3d4)
	if nano {
		magic = 0xa1b23c4d
	}
	hdr := make([]byte, 24)
	order.PutUint32(hdr[0:], magic)
	order.PutUint16(hdr[4:], 2)
	order.PutUint16(hdr[6:], 4)
	order.PutUint32(hdr[16:], 65535)
	order.PutUint32(hdr[20:], uint32(linkType))
	b.Write(hdr)
	for i, f := range frames {
		rh := make([]byte, 16)
		sec := uint32(ts[i])
		frac := ts[i] - float64(sec)
		if nano {
			order.PutUint32(rh[4:], uint32(frac*1e9+0.5))
		} else {
			order.PutUint32(rh[4:], uint32(frac*1e6+0.5))
		}
		order.PutUint32(rh[0:], sec)
		order.PutUint32(rh[8:], uint32(len(f)))
		order.PutUint32(rh[12:], uint32(len(f)))
		b.Write(rh)
		b.Write(f)
	}
	return b.Bytes()
}

func sampleFrame(t *testing.T) []byte {
	f, err := BuildEthernetFrame(DecodedPacket{SrcIP: "10.1.1.1", DstIP: "10.2.2.2", SrcPort: 40000, DstPort: 443, Protocol: "tcp", Flags: "PSH|ACK", PayloadLen: 123})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPcapVariants(t *testing.T) {
	eth := sampleFrame(t)
	ip := eth[14:]
	sll := append(append(make([]byte, 14), 0x08, 0x00), ip...)
	sll2 := append(append([]byte{0x08, 0x00}, make([]byte, 18)...), ip...)
	vlan := append(append(append([]byte{}, eth[:12]...), 0x81, 0x00, 0x00, 0x05, 0x08, 0x00), ip...)
	null := append([]byte{2, 0, 0, 0}, ip...)

	cases := []struct {
		name     string
		order    binary.ByteOrder
		nano     bool
		linkType int
		frame    []byte
	}{
		{"ethernet-le", binary.LittleEndian, false, LinkTypeEthernet, eth},
		{"ethernet-be-nano", binary.BigEndian, true, LinkTypeEthernet, eth},
		{"raw", binary.LittleEndian, false, LinkTypeRaw, ip},
		{"sll", binary.LittleEndian, false, LinkTypeLinuxSLL, sll},
		{"sll2", binary.LittleEndian, false, LinkTypeSLL2, sll2},
		{"vlan", binary.LittleEndian, false, LinkTypeEthernet, vlan},
		{"null", binary.LittleEndian, false, LinkTypeNull, null},
	}
	for _, c := range cases {
		data := buildPcap(t, c.order, c.nano, c.linkType, [][]byte{c.frame}, []float64{1700000000.123456})
		src, err := NewPacketSource(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		rec, err := src.Next()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		p, err := Decode(rec)
		if err != nil {
			t.Fatalf("%s decode: %v", c.name, err)
		}
		if p.SrcIP != "10.1.1.1" || p.DstPort != 443 || p.PayloadLen != 123 || p.Flags != "PSH|ACK" {
			t.Errorf("%s: wrong decode %+v", c.name, p)
		}
		if d := p.Timestamp - 1700000000.123456; d > 1e-5 || d < -1e-5 {
			t.Errorf("%s: timestamp %f", c.name, p.Timestamp)
		}
	}
}

func TestDecodeIPv6UDP(t *testing.T) {
	ip6 := make([]byte, 40+8+10)
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:], 18)
	ip6[6] = 17
	ip6[23] = 1 // ::1
	ip6[39] = 2 // ::2
	binary.BigEndian.PutUint16(ip6[40:], 5353)
	binary.BigEndian.PutUint16(ip6[42:], 53)
	p, err := Decode(RawRecord{LinkType: LinkTypeRaw, Data: ip6})
	if err != nil {
		t.Fatal(err)
	}
	if p.Protocol != "udp" || p.SrcIP != "::1" || p.DstPort != 53 || p.PayloadLen != 10 {
		t.Errorf("bad IPv6/UDP decode: %+v", p)
	}
}

func TestDecodeSnaplenTruncatedUsesIPLength(t *testing.T) {
	eth := sampleFrame(t)
	p, err := Decode(RawRecord{LinkType: LinkTypeEthernet, Data: eth[:54]}) // headers only
	if err != nil {
		t.Fatal(err)
	}
	if p.PayloadLen != 123 {
		t.Errorf("payload length should come from the IP header, got %d", p.PayloadLen)
	}
}

func TestPcapNG(t *testing.T) {
	frame := sampleFrame(t)
	le := binary.LittleEndian
	var b bytes.Buffer
	block := func(typ uint32, body []byte) {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		total := uint32(12 + len(body))
		h := make([]byte, 8)
		le.PutUint32(h[0:], typ)
		le.PutUint32(h[4:], total)
		b.Write(h)
		b.Write(body)
		tr := make([]byte, 4)
		le.PutUint32(tr, total)
		b.Write(tr)
	}
	shb := make([]byte, 16)
	le.PutUint32(shb[0:], 0x1A2B3C4D)
	le.PutUint16(shb[4:], 1)
	for i := 8; i < 16; i++ {
		shb[i] = 0xff
	}
	block(0x0A0D0D0A, shb)
	idb := make([]byte, 8)
	le.PutUint16(idb[0:], LinkTypeEthernet)
	// if_tsresol = 9 (nanoseconds), then opt_endofopt
	idb = append(idb, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0)
	block(1, idb)
	ts := uint64(1700000000123456789)
	epb := make([]byte, 20)
	le.PutUint32(epb[4:], uint32(ts>>32))
	le.PutUint32(epb[8:], uint32(ts))
	le.PutUint32(epb[12:], uint32(len(frame)))
	le.PutUint32(epb[16:], uint32(len(frame)))
	block(6, append(epb, frame...))

	src, err := NewPacketSource(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := src.Next()
	if err != nil {
		t.Fatal(err)
	}
	p, err := Decode(rec)
	if err != nil {
		t.Fatal(err)
	}
	if p.DstPort != 443 || p.Timestamp < 1700000000.123 || p.Timestamp > 1700000000.124 {
		t.Errorf("bad pcapng decode: %+v", p)
	}
	if _, err := src.Next(); err != io.EOF {
		t.Errorf("expected EOF, got %v", err)
	}
}

func TestRejectsNonCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(path, []byte("this is not a capture file at all"), 0o644)
	if _, _, err := FlowsFromFile(path, 30); err == nil {
		t.Error("expected an error for a non-capture file")
	}
}

func TestTruncatedCaptureEndsCleanly(t *testing.T) {
	pkts, _ := GeneratePackets("human", 3)
	path := filepath.Join(t.TempDir(), "h.pcap")
	WritePcapFile(path, pkts)
	data, _ := os.ReadFile(path)
	os.WriteFile(path, data[:len(data)-7], 0o644)
	flows, st, err := FlowsFromFile(path, 30)
	if err != nil {
		t.Fatalf("truncated tail should not be fatal: %v", err)
	}
	if st.Decoded != len(pkts)-1 || len(flows) != 1 {
		t.Errorf("expected all but the last packet, got %d", st.Decoded)
	}
}
