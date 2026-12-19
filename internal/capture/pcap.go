package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"strings"
)

// Link-layer types supported by the decoder.
const (
	LinkTypeNull     = 0   // BSD loopback
	LinkTypeEthernet = 1   // Ethernet II
	LinkTypeRaw      = 101 // raw IPv4/IPv6
	LinkTypeRaw12    = 12  // raw IP (OpenBSD value)
	LinkTypeRaw14    = 14  // raw IP (some BSDs)
	LinkTypeLoop     = 108 // OpenBSD loopback
	LinkTypeLinuxSLL = 113 // Linux cooked capture v1 ("-i any")
	LinkTypeIPv4     = 228
	LinkTypeIPv6     = 229
	LinkTypeSLL2     = 276 // Linux cooked capture v2
)

// DecodedPacket is the timing/header metadata Aegis extracts from a captured frame.
type DecodedPacket struct {
	Timestamp  float64 // seconds since epoch
	SrcIP      string
	DstIP      string
	SrcPort    int
	DstPort    int
	Protocol   string // "tcp" or "udp"
	Size       int    // IP packet length on the wire (from the IP header)
	Flags      string // TCP flags, "|"-joined
	PayloadLen int    // L4 payload length (from IP length minus headers)
	// Payload holds the captured L4 payload bytes, which may be shorter than
	// PayloadLen when the capture was truncated (snaplen). It is capped at
	// MaxKeptPayload bytes and is only used for protocol metadata (TLS
	// ClientHello, DNS answers, HTTP request lines); payloads are never
	// stored or exported.
	Payload []byte
	// Seq and Ack are TCP sequence and acknowledgment numbers. They are only
	// used when writing synthetic frames (WritePcapFile fills them in so
	// that TCP reassemblers such as Zeek's see a consistent stream).
	Seq, Ack uint32
}

// MaxKeptPayload caps how many payload bytes Decode keeps per packet.
const MaxKeptPayload = 4096

// RawRecord is one captured frame as stored in a capture file.
type RawRecord struct {
	Timestamp float64
	LinkType  int
	OrigLen   int
	Data      []byte
}

// PacketSource yields capture records one at a time.
type PacketSource interface {
	// Next returns the next record, or io.EOF when the source is exhausted.
	Next() (RawRecord, error)
}

// ErrNotDecodable marks frames that are not TCP/UDP over IPv4/IPv6.
var ErrNotDecodable = errors.New("not a TCP/UDP over IP packet")

// OpenCapture opens a .pcap or .pcapng file. The caller must Close the returned closer.
func OpenCapture(path string) (PacketSource, io.Closer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	src, err := NewPacketSource(f)
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return src, f, nil
}

// NewPacketSource detects the capture format (pcap or pcapng) from the stream header.
func NewPacketSource(r io.Reader) (PacketSource, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("reading capture header: %w", err)
	}
	switch {
	case binary.LittleEndian.Uint32(magic) == 0x0A0D0D0A:
		return newPcapNGReader(br)
	default:
		return newPcapReader(br)
	}
}

// ---- classic pcap ----

type pcapReader struct {
	r        *bufio.Reader
	order    binary.ByteOrder
	nano     bool
	linkType int
	hdr      [16]byte
}

func newPcapReader(r *bufio.Reader) (*pcapReader, error) {
	var gh [24]byte
	if _, err := io.ReadFull(r, gh[:]); err != nil {
		return nil, fmt.Errorf("reading pcap global header: %w", err)
	}
	pr := &pcapReader{r: r}
	switch {
	case binary.LittleEndian.Uint32(gh[0:4]) == 0xa1b2c3d4:
		pr.order = binary.LittleEndian
	case binary.BigEndian.Uint32(gh[0:4]) == 0xa1b2c3d4:
		pr.order = binary.BigEndian
	case binary.LittleEndian.Uint32(gh[0:4]) == 0xa1b23c4d:
		pr.order, pr.nano = binary.LittleEndian, true
	case binary.BigEndian.Uint32(gh[0:4]) == 0xa1b23c4d:
		pr.order, pr.nano = binary.BigEndian, true
	default:
		return nil, fmt.Errorf("unrecognized capture format (magic %x): expected pcap or pcapng", gh[0:4])
	}
	pr.linkType = int(pr.order.Uint32(gh[20:24]) & 0x0FFFFFFF)
	return pr, nil
}

func (pr *pcapReader) Next() (RawRecord, error) {
	if _, err := io.ReadFull(pr.r, pr.hdr[:]); err != nil {
		if err == io.ErrUnexpectedEOF {
			return RawRecord{}, io.EOF // truncated trailing record (e.g. killed capture)
		}
		return RawRecord{}, err
	}
	sec := pr.order.Uint32(pr.hdr[0:4])
	frac := pr.order.Uint32(pr.hdr[4:8])
	incl := pr.order.Uint32(pr.hdr[8:12])
	orig := pr.order.Uint32(pr.hdr[12:16])
	if incl > 1<<18 {
		return RawRecord{}, fmt.Errorf("corrupt pcap record (caplen %d)", incl)
	}
	data := make([]byte, incl)
	if _, err := io.ReadFull(pr.r, data); err != nil {
		if err == io.ErrUnexpectedEOF {
			return RawRecord{}, io.EOF
		}
		return RawRecord{}, err
	}
	ts := float64(sec)
	if pr.nano {
		ts += float64(frac) / 1e9
	} else {
		ts += float64(frac) / 1e6
	}
	return RawRecord{Timestamp: ts, LinkType: pr.linkType, OrigLen: int(orig), Data: data}, nil
}

// ---- pcapng ----

type ngInterface struct {
	linkType int
	tsDiv    float64 // ticks per second
}

type pcapngReader struct {
	r      *bufio.Reader
	order  binary.ByteOrder
	ifaces []ngInterface
}

func newPcapNGReader(r *bufio.Reader) (*pcapngReader, error) {
	nr := &pcapngReader{r: r}
	// Section header is read lazily by Next (it handles SHB blocks).
	return nr, nil
}

func (nr *pcapngReader) Next() (RawRecord, error) {
	for {
		var bh [8]byte
		if _, err := io.ReadFull(nr.r, bh[:]); err != nil {
			if err == io.ErrUnexpectedEOF {
				return RawRecord{}, io.EOF
			}
			return RawRecord{}, err
		}
		blockType := binary.LittleEndian.Uint32(bh[0:4])
		if blockType == 0x0A0D0D0A { // Section Header Block: byte order is in its body
			var bom [4]byte
			if _, err := io.ReadFull(nr.r, bom[:]); err != nil {
				return RawRecord{}, io.EOF
			}
			switch {
			case binary.LittleEndian.Uint32(bom[:]) == 0x1A2B3C4D:
				nr.order = binary.LittleEndian
			case binary.BigEndian.Uint32(bom[:]) == 0x1A2B3C4D:
				nr.order = binary.BigEndian
			default:
				return RawRecord{}, fmt.Errorf("corrupt pcapng section header")
			}
			total := nr.order.Uint32(bh[4:8])
			if total < 16 || total > 1<<20 {
				return RawRecord{}, fmt.Errorf("corrupt pcapng section header length %d", total)
			}
			if _, err := io.CopyN(io.Discard, nr.r, int64(total-12)); err != nil {
				return RawRecord{}, io.EOF
			}
			nr.ifaces = nil
			continue
		}
		if nr.order == nil {
			return RawRecord{}, fmt.Errorf("pcapng block before section header")
		}
		blockType = nr.order.Uint32(bh[0:4])
		total := nr.order.Uint32(bh[4:8])
		if total < 12 || total > 1<<20 {
			return RawRecord{}, fmt.Errorf("corrupt pcapng block length %d", total)
		}
		body := make([]byte, total-12)
		if _, err := io.ReadFull(nr.r, body); err != nil {
			return RawRecord{}, io.EOF
		}
		var trailer [4]byte
		if _, err := io.ReadFull(nr.r, trailer[:]); err != nil {
			return RawRecord{}, io.EOF
		}

		switch blockType {
		case 1: // Interface Description Block
			if len(body) < 8 {
				return RawRecord{}, fmt.Errorf("corrupt pcapng IDB")
			}
			iface := ngInterface{linkType: int(nr.order.Uint16(body[0:2])), tsDiv: 1e6}
			iface.tsDiv = parseTSResol(body[8:], nr.order, iface.tsDiv)
			nr.ifaces = append(nr.ifaces, iface)
		case 6: // Enhanced Packet Block
			if len(body) < 20 {
				return RawRecord{}, fmt.Errorf("corrupt pcapng EPB")
			}
			ifID := int(nr.order.Uint32(body[0:4]))
			if ifID >= len(nr.ifaces) {
				return RawRecord{}, fmt.Errorf("pcapng EPB references unknown interface %d", ifID)
			}
			ts := uint64(nr.order.Uint32(body[4:8]))<<32 | uint64(nr.order.Uint32(body[8:12]))
			capLen := int(nr.order.Uint32(body[12:16]))
			origLen := int(nr.order.Uint32(body[16:20]))
			if 20+capLen > len(body) {
				return RawRecord{}, fmt.Errorf("corrupt pcapng EPB caplen")
			}
			iface := nr.ifaces[ifID]
			return RawRecord{
				Timestamp: float64(ts) / iface.tsDiv,
				LinkType:  iface.linkType,
				OrigLen:   origLen,
				Data:      body[20 : 20+capLen],
			}, nil
		case 3: // Simple Packet Block (no timestamp: unusable for timing analysis)
			continue
		default:
			continue // NRB, ISB, custom blocks, etc.
		}
	}
}

func parseTSResol(opts []byte, order binary.ByteOrder, def float64) float64 {
	for len(opts) >= 4 {
		code := order.Uint16(opts[0:2])
		l := int(order.Uint16(opts[2:4]))
		if code == 0 {
			break
		}
		if 4+l > len(opts) {
			break
		}
		if code == 9 && l >= 1 { // if_tsresol
			v := opts[4]
			if v&0x80 != 0 {
				return float64(uint64(1) << (v & 0x7f))
			}
			d := 1.0
			for i := 0; i < int(v); i++ {
				d *= 10
			}
			return d
		}
		next := 4 + ((l + 3) &^ 3)
		if next > len(opts) {
			break
		}
		opts = opts[next:]
	}
	return def
}

// ---- decoding ----

// Decode extracts IP/TCP/UDP metadata from a raw record.
func Decode(rec RawRecord) (DecodedPacket, error) {
	data := rec.Data
	var ethType uint16
	switch rec.LinkType {
	case LinkTypeEthernet:
		if len(data) < 14 {
			return DecodedPacket{}, ErrNotDecodable
		}
		ethType = binary.BigEndian.Uint16(data[12:14])
		data = data[14:]
		for ethType == 0x8100 || ethType == 0x88a8 { // VLAN / QinQ
			if len(data) < 4 {
				return DecodedPacket{}, ErrNotDecodable
			}
			ethType = binary.BigEndian.Uint16(data[2:4])
			data = data[4:]
		}
	case LinkTypeLinuxSLL:
		if len(data) < 16 {
			return DecodedPacket{}, ErrNotDecodable
		}
		ethType = binary.BigEndian.Uint16(data[14:16])
		data = data[16:]
	case LinkTypeSLL2:
		if len(data) < 20 {
			return DecodedPacket{}, ErrNotDecodable
		}
		ethType = binary.BigEndian.Uint16(data[0:2])
		data = data[20:]
	case LinkTypeNull, LinkTypeLoop:
		if len(data) < 4 {
			return DecodedPacket{}, ErrNotDecodable
		}
		data = data[4:]
		ethType = ipVersionEthType(data)
	case LinkTypeRaw, LinkTypeRaw12, LinkTypeRaw14, LinkTypeIPv4, LinkTypeIPv6:
		ethType = ipVersionEthType(data)
	default:
		return DecodedPacket{}, fmt.Errorf("unsupported link type %d", rec.LinkType)
	}

	p := DecodedPacket{Timestamp: rec.Timestamp}
	var l4 []byte
	var proto uint8
	var l4Len int
	switch ethType {
	case 0x0800:
		if len(data) < 20 || data[0]>>4 != 4 {
			return p, ErrNotDecodable
		}
		ihl := int(data[0]&0x0f) * 4
		if ihl < 20 || len(data) < ihl {
			return p, ErrNotDecodable
		}
		total := int(binary.BigEndian.Uint16(data[2:4]))
		fragOff := binary.BigEndian.Uint16(data[6:8]) & 0x1fff
		if fragOff != 0 {
			return p, ErrNotDecodable // non-first fragment has no L4 header
		}
		proto = data[9]
		p.SrcIP = net.IP(data[12:16]).String()
		p.DstIP = net.IP(data[16:20]).String()
		p.Size = total
		l4 = data[ihl:]
		l4Len = total - ihl
	case 0x86DD:
		if len(data) < 40 || data[0]>>4 != 6 {
			return p, ErrNotDecodable
		}
		payloadLen := int(binary.BigEndian.Uint16(data[4:6]))
		proto = data[6]
		p.SrcIP = net.IP(data[8:24]).String()
		p.DstIP = net.IP(data[24:40]).String()
		p.Size = 40 + payloadLen
		l4 = data[40:]
		l4Len = payloadLen
		// Skip common extension headers.
		for proto == 0 || proto == 43 || proto == 60 {
			if len(l4) < 8 {
				return p, ErrNotDecodable
			}
			extLen := (int(l4[1]) + 1) * 8
			if len(l4) < extLen {
				return p, ErrNotDecodable
			}
			proto = l4[0]
			l4 = l4[extLen:]
			l4Len -= extLen
		}
	default:
		return p, ErrNotDecodable
	}

	switch proto {
	case 6: // TCP
		if len(l4) < 20 {
			return p, ErrNotDecodable
		}
		p.Protocol = "tcp"
		p.SrcPort = int(binary.BigEndian.Uint16(l4[0:2]))
		p.DstPort = int(binary.BigEndian.Uint16(l4[2:4]))
		dataOff := int(l4[12]>>4) * 4
		p.Flags = tcpFlagString(l4[13])
		p.PayloadLen = l4Len - dataOff
		if dataOff >= 20 && dataOff <= len(l4) {
			p.Payload = keepPayload(l4[dataOff:], p.PayloadLen)
		}
	case 17: // UDP
		if len(l4) < 8 {
			return p, ErrNotDecodable
		}
		p.Protocol = "udp"
		p.SrcPort = int(binary.BigEndian.Uint16(l4[0:2]))
		p.DstPort = int(binary.BigEndian.Uint16(l4[2:4]))
		p.PayloadLen = l4Len - 8
		p.Payload = keepPayload(l4[8:], p.PayloadLen)
	default:
		return p, ErrNotDecodable
	}
	if p.PayloadLen < 0 {
		p.PayloadLen = 0
	}
	return p, nil
}

// keepPayload copies at most min(len(b), declared, MaxKeptPayload) bytes.
func keepPayload(b []byte, declared int) []byte {
	n := len(b)
	if declared < n {
		n = declared
	}
	if n > MaxKeptPayload {
		n = MaxKeptPayload
	}
	if n <= 0 {
		return nil
	}
	return append([]byte(nil), b[:n]...)
}

func ipVersionEthType(data []byte) uint16 {
	if len(data) == 0 {
		return 0
	}
	switch data[0] >> 4 {
	case 4:
		return 0x0800
	case 6:
		return 0x86DD
	}
	return 0
}

func tcpFlagString(b byte) string {
	var parts []string
	if b&0x02 != 0 {
		parts = append(parts, FlagSYN)
	}
	if b&0x01 != 0 {
		parts = append(parts, FlagFIN)
	}
	if b&0x04 != 0 {
		parts = append(parts, FlagRST)
	}
	if b&0x08 != 0 {
		parts = append(parts, FlagPSH)
	}
	if b&0x10 != 0 {
		parts = append(parts, FlagACK)
	}
	if b&0x20 != 0 {
		parts = append(parts, FlagURG)
	}
	return strings.Join(parts, "|")
}

func tcpFlagByte(flags string) byte {
	var b byte
	for name, bit := range map[string]byte{FlagFIN: 0x01, FlagSYN: 0x02, FlagRST: 0x04, FlagPSH: 0x08, FlagACK: 0x10, FlagURG: 0x20} {
		if containsFlag(flags, name) {
			b |= bit
		}
	}
	return b
}

// Track feeds a decoded packet into the flow tracker.
func (ft *FlowTracker) Track(p DecodedPacket) *NetworkFlow {
	return ft.ProcessPacket(p.Timestamp, p.SrcIP, p.SrcPort, p.DstIP, p.DstPort, p.Protocol, p.Size, p.Flags, p.PayloadLen)
}

// ReadStats summarizes a capture read.
type ReadStats struct {
	Records   int `json:"records"`
	Decoded   int `json:"decoded"`
	Skipped   int `json:"skipped"`
	FirstTime float64
	LastTime  float64
}

// FlowsFromSource reads every record from src and returns all tracked flows.
func FlowsFromSource(src PacketSource, flowTimeout float64) ([]*NetworkFlow, ReadStats, error) {
	ft := NewFlowTracker(flowTimeout)
	var st ReadStats
	for {
		rec, err := src.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, st, err
		}
		st.Records++
		p, err := Decode(rec)
		if err != nil {
			st.Skipped++
			continue
		}
		st.Decoded++
		if st.Decoded == 1 {
			st.FirstTime = p.Timestamp
		}
		st.LastTime = p.Timestamp
		ft.Track(p)
		// Expire idle flows as capture time advances so a reused 5-tuple
		// after a long gap becomes a separate flow.
		if st.Decoded%1000 == 0 {
			ft.ExpireFlows(p.Timestamp)
		}
	}
	return ft.AllFlows(), st, nil
}

// FlowsFromFile reads a pcap/pcapng file into flows.
func FlowsFromFile(path string, flowTimeout float64) ([]*NetworkFlow, ReadStats, error) {
	src, closer, err := OpenCapture(path)
	if err != nil {
		return nil, ReadStats{}, err
	}
	defer closer.Close()
	return FlowsFromSource(src, flowTimeout)
}

// ---- writing ----

// PcapWriter writes classic microsecond pcap files with Ethernet framing.
type PcapWriter struct {
	w io.Writer
}

// NewPcapWriter writes the pcap global header and returns a writer.
func NewPcapWriter(w io.Writer, linkType int) (*PcapWriter, error) {
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 262144)
	binary.LittleEndian.PutUint32(gh[20:24], uint32(linkType))
	if _, err := w.Write(gh[:]); err != nil {
		return nil, err
	}
	return &PcapWriter{w: w}, nil
}

// WriteRecord writes one raw record.
func (pw *PcapWriter) WriteRecord(rec RawRecord) error {
	var h [16]byte
	sec := uint32(rec.Timestamp)
	usec := uint32((rec.Timestamp-float64(sec))*1e6 + 0.5)
	if usec >= 1000000 {
		sec++
		usec -= 1000000
	}
	orig := rec.OrigLen
	if orig < len(rec.Data) {
		orig = len(rec.Data)
	}
	binary.LittleEndian.PutUint32(h[0:4], sec)
	binary.LittleEndian.PutUint32(h[4:8], usec)
	binary.LittleEndian.PutUint32(h[8:12], uint32(len(rec.Data)))
	binary.LittleEndian.PutUint32(h[12:16], uint32(orig))
	if _, err := pw.w.Write(h[:]); err != nil {
		return err
	}
	_, err := pw.w.Write(rec.Data)
	return err
}

// BuildEthernetFrame builds an Ethernet/IPv4/TCP (or UDP) frame for a decoded
// packet description. Payload bytes come from p.Payload when set and are
// zero-filled otherwise; the IP total length reflects p.PayloadLen (or
// len(p.Payload) when that is larger).
func BuildEthernetFrame(p DecodedPacket) ([]byte, error) {
	src := net.ParseIP(p.SrcIP).To4()
	dst := net.ParseIP(p.DstIP).To4()
	if src == nil || dst == nil {
		return nil, fmt.Errorf("only IPv4 addresses are supported for synthetic frames")
	}
	l4HdrLen := 20
	ipProto := byte(6)
	if p.Protocol == "udp" {
		l4HdrLen = 8
		ipProto = 17
	}
	if len(p.Payload) > p.PayloadLen {
		p.PayloadLen = len(p.Payload)
	}
	total := 20 + l4HdrLen + p.PayloadLen
	if total > 65535 {
		return nil, fmt.Errorf("packet too large for IPv4: %d bytes", total)
	}
	frame := make([]byte, 14+total)
	// Ethernet: locally administered MACs.
	copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x02})
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x01})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	ip[8] = 64
	ip[9] = ipProto
	copy(ip[12:16], src)
	copy(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip[:20]))
	l4 := ip[20:]
	binary.BigEndian.PutUint16(l4[0:2], uint16(p.SrcPort))
	binary.BigEndian.PutUint16(l4[2:4], uint16(p.DstPort))
	if ipProto == 6 {
		binary.BigEndian.PutUint32(l4[4:8], p.Seq)
		binary.BigEndian.PutUint32(l4[8:12], p.Ack)
		l4[12] = 5 << 4
		l4[13] = tcpFlagByte(p.Flags)
		binary.BigEndian.PutUint16(l4[14:16], 65535)
	} else {
		binary.BigEndian.PutUint16(l4[4:6], uint16(8+p.PayloadLen))
	}
	copy(l4[l4HdrLen:], p.Payload)
	return frame, nil
}

func ipChecksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// WritePcapFile writes decoded packets to a pcap file as Ethernet frames.
func WritePcapFile(path string, pkts []DecodedPacket) error {
	return writePcap(path, pkts, false)
}

// WritePcapFileTruncated writes packets like WritePcapFile, but stores only
// the headers and any explicit Payload bytes of each frame (as a capture
// with a small snaplen would). The IP length still records the full
// payload, so timing and size analysis are unaffected.
func WritePcapFileTruncated(path string, pkts []DecodedPacket) error {
	return writePcap(path, pkts, true)
}

// seqTracker assigns TCP sequence and acknowledgment numbers to synthetic
// packets: each direction of a connection starts at a deterministic initial
// sequence number, advances by the payload length, and SYN and FIN each
// consume one number.
type seqTracker struct{ nextSeq map[string]uint32 }

func newSeqTracker() *seqTracker { return &seqTracker{nextSeq: map[string]uint32{}} }

func (t *seqTracker) assign(p DecodedPacket) (seq, ack uint32) {
	key := fmt.Sprintf("%s:%d>%s:%d", p.SrcIP, p.SrcPort, p.DstIP, p.DstPort)
	rev := fmt.Sprintf("%s:%d>%s:%d", p.DstIP, p.DstPort, p.SrcIP, p.SrcPort)
	syn := strings.Contains(p.Flags, "SYN")
	cur, ok := t.nextSeq[key]
	if !ok || syn {
		h := fnv.New32a()
		h.Write([]byte(key))
		cur = h.Sum32() &^ 0xff
	}
	seq = cur
	cur += uint32(p.PayloadLen)
	if syn {
		cur++
	}
	if strings.Contains(p.Flags, "FIN") {
		cur++
	}
	t.nextSeq[key] = cur
	if strings.Contains(p.Flags, "ACK") {
		ack = t.nextSeq[rev]
	}
	return seq, ack
}

func writePcap(path string, pkts []DecodedPacket, truncate bool) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	bw := bufio.NewWriter(f)
	pw, err := NewPcapWriter(bw, LinkTypeEthernet)
	if err != nil {
		f.Close()
		return err
	}
	seq := newSeqTracker()
	for _, p := range pkts {
		if p.Protocol == "tcp" && p.Seq == 0 && p.Ack == 0 {
			p.Seq, p.Ack = seq.assign(p)
		}
		frame, err := BuildEthernetFrame(p)
		if err != nil {
			f.Close()
			return err
		}
		orig := len(frame)
		if truncate {
			hdr := 14 + 20 + 20
			if p.Protocol == "udp" {
				hdr = 14 + 20 + 8
			}
			if keep := hdr + len(p.Payload); keep < len(frame) {
				frame = frame[:keep]
			}
		}
		if err := pw.WriteRecord(RawRecord{Timestamp: p.Timestamp, Data: frame, OrigLen: orig}); err != nil {
			f.Close()
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
