package capture

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// pcapngSeed builds a minimal little-endian pcapng stream: SHB, IDB with an
// if_tsresol option, and one EPB carrying frame.
func pcapngSeed(frame []byte) []byte {
	var b bytes.Buffer
	le := binary.LittleEndian
	block := func(typ uint32, body []byte) {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		total := uint32(12 + len(body))
		binary.Write(&b, le, typ)
		binary.Write(&b, le, total)
		b.Write(body)
		binary.Write(&b, le, total)
	}
	shb := make([]byte, 16)
	le.PutUint32(shb[0:], 0x1A2B3C4D)
	le.PutUint16(shb[4:], 1)
	le.PutUint64(shb[8:], ^uint64(0))
	block(0x0A0D0D0A, shb)
	idb := make([]byte, 8)
	le.PutUint16(idb[0:], 1)
	idb = append(idb, 9, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0) // if_tsresol=6, end
	block(1, idb)
	epb := make([]byte, 20)
	le.PutUint32(epb[12:], uint32(len(frame)))
	le.PutUint32(epb[16:], uint32(len(frame)))
	block(6, append(epb, frame...))
	return b.Bytes()
}

func fuzzSeeds(f *testing.F) {
	pkts, err := GeneratePackets("agent", 1)
	if err != nil {
		f.Fatal(err)
	}
	if len(pkts) > 40 {
		pkts = pkts[:40]
	}
	p := filepath.Join(f.TempDir(), "s.pcap")
	if err := WritePcapFile(p, pkts); err != nil {
		f.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	frame, _ := BuildEthernetFrame(pkts[0])
	f.Add(pcapngSeed(frame))
	f.Add([]byte{0x0A, 0x0D, 0x0D, 0x0A})
	f.Add([]byte{0xd4, 0xc3, 0xb2, 0xa1})
}

// FuzzPacketSource feeds arbitrary bytes to the pcap/pcapng readers and the
// decoder. They must return errors, never panic or loop forever.
func FuzzPacketSource(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		src, err := NewPacketSource(bytes.NewReader(data))
		if err != nil {
			return
		}
		ft := NewFlowTracker(30)
		for i := 0; i < 10000; i++ {
			rec, err := src.Next()
			if err != nil {
				return
			}
			p, err := Decode(rec)
			if err != nil {
				continue
			}
			ft.Track(p)
		}
	})
}

// FuzzDecode decodes arbitrary frames on each supported link type.
func FuzzDecode(f *testing.F) {
	pkts, _ := GeneratePackets("agent", 2)
	for _, p := range pkts[:5] {
		frame, _ := BuildEthernetFrame(p)
		f.Add(frame, 1)
		if len(frame) > 14 {
			f.Add(frame[14:], 101) // raw IP
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, link int) {
		for _, lt := range []int{link, 0, 1, 12, 101, 113, 276} {
			Decode(RawRecord{Timestamp: 1, LinkType: lt, OrigLen: len(data), Data: data})
		}
	})
}

// TestParseTSResolPadding: an option whose padded length runs past the end
// of the block must not panic.
func TestParseTSResolPadding(t *testing.T) {
	if got := parseTSResol([]byte{2, 0, 1, 0, 0}, binary.LittleEndian, 1e6); got != 1e6 {
		t.Errorf("got %v", got)
	}
	if got := parseTSResol([]byte{9, 0, 1, 0, 0x89}, binary.LittleEndian, 1e6); got != 512 {
		t.Errorf("power-of-two resolution: got %v", got)
	}
}
