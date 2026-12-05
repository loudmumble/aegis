package capture

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	pcapMagicMicroLE = 0xa1b2c3d4
	pcapMagicMicroBE = 0xd4c3b2a1
	pcapMagicNanoLE  = 0xa1b23c4d
	pcapMagicNanoBE  = 0x4d3cb2a1
	pcapngSHBType    = 0x0a0d0d0a
	pcapngIDBType    = 0x00000001
	pcapngEPBType    = 0x00000006

	dltEthernet = 1
	dltRaw      = 101
	dltLinuxSLL = 113

	maxPCAPPacketLen = 1 << 20 // 1 MiB safety cap per packet
)

// ExtractTLSSNI parses a plaintext TLS ClientHello record and returns the SNI
// hostname (extension type 0x0000), or "" if not a ClientHello with SNI.
func ExtractTLSSNI(payload []byte) string {
	// TLS record header: type(1)=0x16 (Handshake), version(2), length(2)
	if len(payload) < 5 || payload[0] != 0x16 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if len(payload) < 5+recLen {
		recLen = len(payload) - 5
	}
	hs := payload[5 : 5+recLen]
	// Handshake header: type(1)=0x01 (ClientHello), length(3)
	if len(hs) < 4 || hs[0] != 0x01 {
		return ""
	}
	// ClientHello: version(2) + random(32) = 34 bytes after handshake header
	pos := 4 + 2 + 32
	if pos >= len(hs) {
		return ""
	}
	// Session ID
	sessLen := int(hs[pos])
	pos += 1 + sessLen
	if pos+2 > len(hs) {
		return ""
	}
	// Cipher Suites
	cipherLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > len(hs) {
		return ""
	}
	// Compression Methods
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return ""
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > len(hs) {
		extEnd = len(hs)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			// Server Name List: listLen(2), nameType(1)=0x00 (host_name), nameLen(2), name
			snPos := pos + 2
			if snPos+3 <= pos+extLen && hs[snPos] == 0x00 {
				nameLen := int(binary.BigEndian.Uint16(hs[snPos+1 : snPos+3]))
				nameStart := snPos + 3
				if nameStart+nameLen <= pos+extLen && nameLen > 0 {
					return strings.ToLower(string(hs[nameStart : nameStart+nameLen]))
				}
			}
		}
		pos += extLen
	}
	return ""
}

// ExtractDNSRecords parses a DNS response payload (UDP/53) and returns IP -> hostname mappings
// from A (type 1) and AAAA (type 28) answer records.
func ExtractDNSRecords(payload []byte) map[string]string {
	if len(payload) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(payload[2:4])
	if flags&0x8000 == 0 {
		return nil // Not a response
	}
	qdCount := int(binary.BigEndian.Uint16(payload[4:6]))
	anCount := int(binary.BigEndian.Uint16(payload[6:8]))
	if anCount == 0 || anCount > 64 {
		return nil
	}

	pos := 12
	for i := 0; i < qdCount; i++ {
		_, next, ok := readDNSName(payload, pos, 0)
		if !ok || next+4 > len(payload) {
			return nil
		}
		pos = next + 4 // qtype(2) + qclass(2)
	}

	records := make(map[string]string)
	for i := 0; i < anCount; i++ {
		name, next, ok := readDNSName(payload, pos, 0)
		if !ok || next+10 > len(payload) {
			break
		}
		rtype := binary.BigEndian.Uint16(payload[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(payload[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdLen > len(payload) {
			break
		}
		rdata := payload[rdataStart : rdataStart+rdLen]
		if rtype == 1 && rdLen == 4 && name != "" {
			records[net.IP(rdata).String()] = strings.ToLower(name)
		} else if rtype == 28 && rdLen == 16 && name != "" {
			records[net.IP(rdata).String()] = strings.ToLower(name)
		}
		pos = rdataStart + rdLen
	}
	return records
}

func readDNSName(msg []byte, pos int, depth int) (string, int, bool) {
	if depth > 10 || pos >= len(msg) {
		return "", pos, false
	}
	var labels []string
	jumped := false
	endPos := pos
	for pos < len(msg) {
		l := int(msg[pos])
		if l == 0 {
			if !jumped {
				endPos = pos + 1
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if pos+1 >= len(msg) {
				return "", pos, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3fff)
			if !jumped {
				endPos = pos + 2
				jumped = true
			}
			sub, _, ok := readDNSName(msg, ptr, depth+1)
			if !ok {
				return "", pos, false
			}
			if sub != "" {
				labels = append(labels, sub)
			}
			break
		}
		pos++
		if pos+l > len(msg) {
			return "", pos, false
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
		if !jumped {
			endPos = pos
		}
	}
	return strings.Join(labels, "."), endPos, true
}

// ParseRawPacket dissects an Ethernet/RawIP/LinuxSLL frame into IPv4/IPv6 + TCP/UDP
// fields (plus passive TLS SNI & DNS metadata) and feeds it into tracker.
func ParseRawPacket(linkType uint32, raw []byte, timestamp float64, origLen int, tracker *FlowTracker) bool {
	return ParseRawPacketFiltered(linkType, raw, timestamp, origLen, tracker, nil)
}

// ParseRawPacketFiltered dissects a raw frame and applies an optional PacketFilter.
func ParseRawPacketFiltered(linkType uint32, raw []byte, timestamp float64, origLen int, tracker *FlowTracker, filter *PacketFilter) bool {
	var ipData []byte
	var etherType uint16

	switch linkType {
	case dltEthernet:
		if len(raw) < 14 {
			return false
		}
		etherType = binary.BigEndian.Uint16(raw[12:14])
		offset := 14
		if etherType == 0x8100 && len(raw) >= 18 {
			etherType = binary.BigEndian.Uint16(raw[16:18])
			offset = 18
		}
		ipData = raw[offset:]
	case dltRaw:
		if len(raw) < 1 {
			return false
		}
		switch raw[0] >> 4 {
		case 4:
			etherType = 0x0800
		case 6:
			etherType = 0x86dd
		default:
			return false
		}
		ipData = raw
	case dltLinuxSLL:
		if len(raw) < 16 {
			return false
		}
		etherType = binary.BigEndian.Uint16(raw[14:16])
		ipData = raw[16:]
	default:
		return false
	}

	var srcIP, dstIP string
	var proto byte
	var transport []byte

	switch etherType {
	case 0x0800: // IPv4
		if len(ipData) < 20 || (ipData[0]>>4) != 4 {
			return false
		}
		ihl := int(ipData[0]&0x0f) * 4
		if ihl < 20 || len(ipData) < ihl {
			return false
		}
		proto = ipData[9]
		srcIP = net.IP(ipData[12:16]).String()
		dstIP = net.IP(ipData[16:20]).String()
		transport = ipData[ihl:]
	case 0x86dd: // IPv6
		if len(ipData) < 40 || (ipData[0]>>4) != 6 {
			return false
		}
		proto = ipData[6]
		srcIP = net.IP(ipData[8:24]).String()
		dstIP = net.IP(ipData[24:40]).String()
		transport = ipData[40:]
		// Skip common IPv6 extension headers (Hop-by-Hop=0, Routing=43, DestOpts=60)
		for (proto == 0 || proto == 43 || proto == 60) && len(transport) >= 8 {
			nextProto := transport[0]
			extLen := (int(transport[1]) + 1) * 8
			if extLen > len(transport) {
				return false
			}
			proto = nextProto
			transport = transport[extLen:]
		}
	default:
		return false
	}

	switch proto {
	case 6: // TCP
		if len(transport) < 20 {
			return false
		}
		srcPort := int(binary.BigEndian.Uint16(transport[0:2]))
		dstPort := int(binary.BigEndian.Uint16(transport[2:4]))
		if filter != nil && !filter.Match("tcp", srcIP, srcPort, dstIP, dstPort) {
			return false
		}
		dataOffset := int(transport[12]>>4) * 4
		if dataOffset < 20 {
			dataOffset = 20
		}
		flags := decodeTCPFlags(transport[13])
		var payload []byte
		if len(transport) > dataOffset {
			payload = transport[dataOffset:]
		}
		flow := tracker.ProcessPacket(timestamp, srcIP, srcPort, dstIP, dstPort, "tcp", origLen, flags, len(payload))
		if flow != nil && flow.ServerName == "" && len(payload) > 5 {
			if sni := ExtractTLSSNI(payload); sni != "" {
				flow.ServerName = sni
			}
		}
		return true
	case 17: // UDP
		if len(transport) < 8 {
			return false
		}
		srcPort := int(binary.BigEndian.Uint16(transport[0:2]))
		dstPort := int(binary.BigEndian.Uint16(transport[2:4]))
		payload := transport[8:]
		// Always passively learn DNS records even if a TCP-only filter is active
		if srcPort == 53 || dstPort == 53 {
			for ip, host := range ExtractDNSRecords(payload) {
				tracker.RecordDNS(ip, host)
			}
		}
		if filter != nil && !filter.Match("udp", srcIP, srcPort, dstIP, dstPort) {
			return false
		}
		tracker.ProcessPacket(timestamp, srcIP, srcPort, dstIP, dstPort, "udp", origLen, "", len(payload))
		return true
	default:
		return false
	}
}

func decodeTCPFlags(b byte) string {
	var sb strings.Builder
	if b&0x01 != 0 {
		sb.WriteByte('F')
	}
	if b&0x02 != 0 {
		sb.WriteByte('S')
	}
	if b&0x04 != 0 {
		sb.WriteByte('R')
	}
	if b&0x08 != 0 {
		sb.WriteByte('P')
	}
	if b&0x10 != 0 {
		sb.WriteByte('A')
	}
	if b&0x20 != 0 {
		sb.WriteByte('U')
	}
	return sb.String()
}

func encodeTCPFlags(flags string) byte {
	var b byte
	if strings.Contains(flags, "FIN") || strings.Contains(flags, "F") {
		b |= 0x01
	}
	if strings.Contains(flags, "SYN") || strings.Contains(flags, "S") {
		b |= 0x02
	}
	if strings.Contains(flags, "RST") || strings.Contains(flags, "R") {
		b |= 0x04
	}
	if strings.Contains(flags, "PSH") || strings.Contains(flags, "P") {
		b |= 0x08
	}
	if strings.Contains(flags, "ACK") || strings.Contains(flags, "A") {
		b |= 0x10
	}
	if strings.Contains(flags, "URG") || strings.Contains(flags, "U") {
		b |= 0x20
	}
	if b == 0 {
		b = 0x18 // default PSH+ACK
	}
	return b
}

// ReadPCAP streams a standard libpcap (.pcap) or PCAPNG (.pcapng) file and extracts all flows.
func ReadPCAP(path string, tracker *FlowTracker) ([]*NetworkFlow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadPCAPStream(f, tracker)
}

// ReadPCAPStream auto-detects libpcap or PCAPNG format from r and extracts all flows.
func ReadPCAPStream(r io.Reader, tracker *FlowTracker) ([]*NetworkFlow, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	peek, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("peeking capture magic: %w", err)
	}
	if binary.LittleEndian.Uint32(peek) == pcapngSHBType {
		return readPCAPNGStream(br, tracker)
	}

	var gh [24]byte
	if _, err := io.ReadFull(br, gh[:]); err != nil {
		return nil, fmt.Errorf("reading pcap global header: %w", err)
	}

	magic := binary.LittleEndian.Uint32(gh[0:4])
	var order binary.ByteOrder
	var nano bool
	switch magic {
	case pcapMagicMicroLE:
		order = binary.LittleEndian
	case pcapMagicMicroBE:
		order = binary.BigEndian
	case pcapMagicNanoLE:
		order = binary.LittleEndian
		nano = true
	case pcapMagicNanoBE:
		order = binary.BigEndian
		nano = true
	default:
		return nil, fmt.Errorf("unsupported pcap magic: 0x%08x", magic)
	}

	linkType := order.Uint32(gh[20:24])
	var ph [16]byte
	var lastTS float64

	for {
		_, err := io.ReadFull(br, ph[:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading pcap packet header: %w", err)
		}

		tsSec := order.Uint32(ph[0:4])
		tsSub := order.Uint32(ph[4:8])
		inclLen := order.Uint32(ph[8:12])
		origLen := order.Uint32(ph[12:16])

		if inclLen > maxPCAPPacketLen {
			return nil, fmt.Errorf("pcap packet length %d exceeds safety cap %d", inclLen, maxPCAPPacketLen)
		}
		pktBuf := make([]byte, inclLen)
		if _, err := io.ReadFull(br, pktBuf); err != nil {
			break
		}

		var ts float64
		if nano {
			ts = float64(tsSec) + float64(tsSub)/1e9
		} else {
			ts = float64(tsSec) + float64(tsSub)/1e6
		}
		lastTS = ts
		ParseRawPacket(linkType, pktBuf, ts, int(origLen), tracker)
	}

	if lastTS > 0 {
		tracker.ExpireFlows(lastTS + tracker.FlowTimeout + 1)
	}
	all := make([]*NetworkFlow, 0, len(tracker.CompletedFlows)+len(tracker.Flows))
	all = append(all, tracker.CompletedFlows...)
	all = append(all, tracker.GetActiveFlows()...)
	return all, nil
}

// readPCAPNGStream parses PCAPNG Section Header, Interface Description, and Enhanced Packet blocks.
func readPCAPNGStream(br *bufio.Reader, tracker *FlowTracker) ([]*NetworkFlow, error) {
	type ifaceInfo struct {
		linkType uint32
		tsRes    float64 // ticks per second
	}
	var order binary.ByteOrder = binary.LittleEndian
	var ifaces []ifaceInfo
	var lastTS float64

	var hdr [8]byte
	for {
		_, err := io.ReadFull(br, hdr[:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading pcapng block header: %w", err)
		}
		blockType := binary.LittleEndian.Uint32(hdr[0:4])
		var blockLen uint32
		if blockType == pcapngSHBType {
			// Peek next 4 bytes (byte-order magic) to determine endianness
			boPeek, err := br.Peek(4)
			if err != nil {
				return nil, fmt.Errorf("reading pcapng SHB byte-order magic: %w", err)
			}
			if binary.LittleEndian.Uint32(boPeek) == 0x1a2b3c4d {
				order = binary.LittleEndian
			} else if binary.BigEndian.Uint32(boPeek) == 0x1a2b3c4d {
				order = binary.BigEndian
			} else {
				return nil, fmt.Errorf("invalid pcapng SHB byte-order magic")
			}
			blockLen = order.Uint32(hdr[4:8])
			ifaces = nil // New section resets interfaces
		} else {
			blockType = order.Uint32(hdr[0:4])
			blockLen = order.Uint32(hdr[4:8])
		}

		if blockLen < 12 || blockLen > maxPCAPPacketLen+4096 {
			return nil, fmt.Errorf("invalid pcapng block length: %d", blockLen)
		}
		bodyLen := int(blockLen) - 12
		body := make([]byte, bodyLen)
		if _, err := io.ReadFull(br, body); err != nil {
			break
		}
		var trailer [4]byte
		if _, err := io.ReadFull(br, trailer[:]); err != nil {
			break
		}

		switch blockType {
		case pcapngIDBType:
			if len(body) >= 8 {
				lt := uint32(order.Uint16(body[0:2]))
				tsRes := 1e6 // default microsecond resolution
				// Parse optional IDB options for if_tsresol (code 9)
				optPos := 8
				for optPos+4 <= len(body) {
					optCode := order.Uint16(body[optPos : optPos+2])
					optLen := int(order.Uint16(body[optPos+2 : optPos+4]))
					optPos += 4
					if optCode == 0 {
						break
					}
					if optPos+optLen > len(body) {
						break
					}
					if optCode == 9 && optLen >= 1 {
						b := body[optPos]
						if b&0x80 != 0 {
							tsRes = math.Pow(2, float64(b&0x7f))
						} else {
							tsRes = math.Pow(10, float64(b&0x7f))
						}
					}
					padded := (optLen + 3) &^ 3
					optPos += padded
				}
				ifaces = append(ifaces, ifaceInfo{linkType: lt, tsRes: tsRes})
			}
		case pcapngEPBType:
			if len(body) >= 20 {
				ifaceID := int(order.Uint32(body[0:4]))
				tsHigh := uint64(order.Uint32(body[4:8]))
				tsLow := uint64(order.Uint32(body[8:12]))
				capLen := int(order.Uint32(body[12:16]))
				origLen := int(order.Uint32(body[16:20]))
				if 20+capLen <= len(body) && ifaceID < len(ifaces) {
					tsRaw := (tsHigh << 32) | tsLow
					ts := float64(tsRaw) / ifaces[ifaceID].tsRes
					lastTS = ts
					ParseRawPacket(ifaces[ifaceID].linkType, body[20:20+capLen], ts, origLen, tracker)
				}
			}
		}
	}

	if lastTS > 0 {
		tracker.ExpireFlows(lastTS + tracker.FlowTimeout + 1)
	}
	all := make([]*NetworkFlow, 0, len(tracker.CompletedFlows)+len(tracker.Flows))
	all = append(all, tracker.CompletedFlows...)
	all = append(all, tracker.GetActiveFlows()...)
	return all, nil
}

type flatPacket struct {
	timestamp float64
	srcIP     string
	srcPort   int
	dstIP     string
	dstPort   int
	flags     string
	payload   int
}

// WritePCAP writes flows to a standard Wireshark/Scapy-compatible libpcap (.pcap) file.
func WritePCAP(path string, flows []*NetworkFlow) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	all := flattenFlows(flows)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	bw := bufio.NewWriter(f)

	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], pcapMagicMicroLE)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 65535)
	binary.LittleEndian.PutUint32(gh[20:24], dltEthernet)
	if _, err := bw.Write(gh[:]); err != nil {
		return err
	}

	for _, pkt := range all {
		frame := buildEthernetIPTCP(pkt)
		sec, frac := math.Modf(pkt.timestamp)
		usec := uint32(math.Round(frac * 1e6))
		if usec >= 1000000 {
			sec++
			usec -= 1000000
		}
		var ph [16]byte
		binary.LittleEndian.PutUint32(ph[0:4], uint32(sec))
		binary.LittleEndian.PutUint32(ph[4:8], usec)
		binary.LittleEndian.PutUint32(ph[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(ph[12:16], uint32(len(frame)))
		if _, err := bw.Write(ph[:]); err != nil {
			return err
		}
		if _, err := bw.Write(frame); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// WritePCAPNG writes flows to a standard Wireshark-compatible PCAPNG (.pcapng) file.
func WritePCAPNG(path string, flows []*NetworkFlow) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	all := flattenFlows(flows)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	bw := bufio.NewWriter(f)

	// Section Header Block (28 bytes)
	var shb [28]byte
	binary.LittleEndian.PutUint32(shb[0:4], pcapngSHBType)
	binary.LittleEndian.PutUint32(shb[4:8], 28)
	binary.LittleEndian.PutUint32(shb[8:12], 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(shb[12:14], 1)
	binary.LittleEndian.PutUint16(shb[14:16], 0)
	binary.LittleEndian.PutUint64(shb[16:24], 0xffffffffffffffff)
	binary.LittleEndian.PutUint32(shb[24:28], 28)
	if _, err := bw.Write(shb[:]); err != nil {
		return err
	}

	// Interface Description Block (20 bytes, DLT_EN10MB)
	var idb [20]byte
	binary.LittleEndian.PutUint32(idb[0:4], pcapngIDBType)
	binary.LittleEndian.PutUint32(idb[4:8], 20)
	binary.LittleEndian.PutUint16(idb[8:10], dltEthernet)
	binary.LittleEndian.PutUint32(idb[12:16], 65535)
	binary.LittleEndian.PutUint32(idb[16:20], 20)
	if _, err := bw.Write(idb[:]); err != nil {
		return err
	}

	// Enhanced Packet Blocks
	for _, pkt := range all {
		frame := buildEthernetIPTCP(pkt)
		paddedLen := (len(frame) + 3) &^ 3
		blockLen := uint32(32 + paddedLen)
		tsMicro := uint64(math.Round(pkt.timestamp * 1e6))

		var epbHdr [28]byte
		binary.LittleEndian.PutUint32(epbHdr[0:4], pcapngEPBType)
		binary.LittleEndian.PutUint32(epbHdr[4:8], blockLen)
		binary.LittleEndian.PutUint32(epbHdr[8:12], 0) // interface 0
		binary.LittleEndian.PutUint32(epbHdr[12:16], uint32(tsMicro>>32))
		binary.LittleEndian.PutUint32(epbHdr[16:20], uint32(tsMicro&0xffffffff))
		binary.LittleEndian.PutUint32(epbHdr[20:24], uint32(len(frame)))
		binary.LittleEndian.PutUint32(epbHdr[24:28], uint32(len(frame)))
		if _, err := bw.Write(epbHdr[:]); err != nil {
			return err
		}
		if _, err := bw.Write(frame); err != nil {
			return err
		}
		if pad := paddedLen - len(frame); pad > 0 {
			var zeros [4]byte
			_, _ = bw.Write(zeros[:pad])
		}
		var trailer [4]byte
		binary.LittleEndian.PutUint32(trailer[:], blockLen)
		if _, err := bw.Write(trailer[:]); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func flattenFlows(flows []*NetworkFlow) []flatPacket {
	var all []flatPacket
	for _, flow := range flows {
		for _, p := range flow.Packets {
			fp := flatPacket{
				timestamp: p.Timestamp,
				flags:     p.Flags,
				payload:   p.PayloadSize,
			}
			if p.Direction == "forward" {
				fp.srcIP, fp.srcPort = flow.Key.SrcIP, flow.Key.SrcPort
				fp.dstIP, fp.dstPort = flow.Key.DstIP, flow.Key.DstPort
			} else {
				fp.srcIP, fp.srcPort = flow.Key.DstIP, flow.Key.DstPort
				fp.dstIP, fp.dstPort = flow.Key.SrcIP, flow.Key.SrcPort
			}
			all = append(all, fp)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].timestamp < all[j].timestamp
	})
	return all
}

func buildEthernetIPTCP(pkt flatPacket) []byte {
	srcParsed := net.ParseIP(pkt.srcIP)
	dstParsed := net.ParseIP(pkt.dstIP)
	if srcParsed != nil && dstParsed != nil && srcParsed.To4() == nil && dstParsed.To4() == nil {
		return buildEthernetIPv6TCP(pkt, srcParsed.To16(), dstParsed.To16())
	}
	return buildEthernetIPv4TCP(pkt)
}

func buildEthernetIPv6TCP(pkt flatPacket, src, dst net.IP) []byte {
	payloadLen := pkt.payload
	if payloadLen < 0 {
		payloadLen = 0
	}
	if payloadLen > 1400 {
		payloadLen = 1400
	}
	tcpLen := 20 + payloadLen
	frame := make([]byte, 14+40+tcpLen)
	frame[5] = 0x01
	frame[11] = 0x02
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)

	ip6 := frame[14 : 14+40]
	ip6[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(ip6[4:6], uint16(tcpLen))
	ip6[6] = 6  // TCP
	ip6[7] = 64 // Hop limit
	copy(ip6[8:24], src)
	copy(ip6[24:40], dst)

	tcp := frame[54 : 54+20]
	binary.BigEndian.PutUint16(tcp[0:2], uint16(pkt.srcPort))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(pkt.dstPort))
	tcp[12] = 0x50
	tcp[13] = encodeTCPFlags(pkt.flags)
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	return frame
}

func buildEthernetIPv4TCP(pkt flatPacket) []byte {
	payloadLen := pkt.payload
	if payloadLen < 0 {
		payloadLen = 0
	}
	if payloadLen > 1400 {
		payloadLen = 1400
	}
	totalIPLen := 20 + 20 + payloadLen
	frame := make([]byte, 14+totalIPLen)

	frame[5] = 0x01
	frame[11] = 0x02
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)

	ip := frame[14 : 14+20]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(totalIPLen))
	ip[8] = 64
	ip[9] = 6
	src := net.ParseIP(pkt.srcIP).To4()
	dst := net.ParseIP(pkt.dstIP).To4()
	if src == nil {
		src = net.IPv4(10, 0, 0, 1).To4()
	}
	if dst == nil {
		dst = net.IPv4(10, 0, 0, 2).To4()
	}
	copy(ip[12:16], src)
	copy(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ipv4Checksum(ip))

	tcp := frame[34 : 34+20]
	binary.BigEndian.PutUint16(tcp[0:2], uint16(pkt.srcPort))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(pkt.dstPort))
	tcp[12] = 0x50
	tcp[13] = encodeTCPFlags(pkt.flags)
	binary.BigEndian.PutUint16(tcp[14:16], 65535)

	return frame
}

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// WriteTestPCAP generates synthetic flows for pattern and writes them to path.
func WriteTestPCAP(path string, pattern string) ([]*NetworkFlow, error) {
	flows, err := GenerateTestFlows(pattern)
	if err != nil {
		return nil, err
	}
	if err := WritePCAP(path, flows); err != nil {
		return nil, err
	}
	return flows, nil
}
