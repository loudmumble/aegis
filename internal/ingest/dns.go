package ingest

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

var errBadDNS = errors.New("malformed DNS message")

// DNSMessage holds what Aegis extracts from a DNS response.
type DNSMessage struct {
	Response bool
	Query    string
	QType    string
	Answers  []string
}

func dnsTypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 5:
		return "CNAME"
	case 28:
		return "AAAA"
	case 65:
		return "HTTPS"
	case 16:
		return "TXT"
	}
	return ""
}

// readName decodes a possibly compressed domain name starting at off.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumped := false
	next := 0
	for hops := 0; hops < 64; hops++ {
		if off >= len(msg) {
			return "", 0, errBadDNS
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if !jumped {
				next = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, errBadDNS
			}
			if !jumped {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			jumped = true
		default:
			if off+1+l > len(msg) {
				return "", 0, errBadDNS
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, errBadDNS
}

// ParseDNS parses a DNS message (UDP payload). It returns the first question
// and the A, AAAA and CNAME answers.
func ParseDNS(msg []byte) (*DNSMessage, error) {
	if len(msg) < 12 {
		return nil, errBadDNS
	}
	m := &DNSMessage{Response: msg[2]&0x80 != 0}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		name, n, err := readName(msg, off)
		if err != nil || n+4 > len(msg) {
			return nil, errBadDNS
		}
		if i == 0 {
			m.Query = name
			m.QType = dnsTypeName(binary.BigEndian.Uint16(msg[n : n+2]))
		}
		off = n + 4
	}
	for i := 0; i < an; i++ {
		_, n, err := readName(msg, off)
		if err != nil || n+10 > len(msg) {
			return m, errBadDNS
		}
		typ := binary.BigEndian.Uint16(msg[n : n+2])
		rdl := int(binary.BigEndian.Uint16(msg[n+8 : n+10]))
		rd := n + 10
		if rd+rdl > len(msg) {
			return m, errBadDNS
		}
		switch typ {
		case 1:
			if rdl == 4 {
				m.Answers = append(m.Answers, net.IP(msg[rd:rd+4]).String())
			}
		case 28:
			if rdl == 16 {
				m.Answers = append(m.Answers, net.IP(msg[rd:rd+16]).String())
			}
		case 5:
			if cn, _, err := readName(msg, rd); err == nil {
				m.Answers = append(m.Answers, cn)
			}
		}
		off = rd + rdl
	}
	return m, nil
}

// BuildDNSResponse encodes a DNS response with A and AAAA records (and an
// optional CNAME chain head). Addresses that do not parse are left out. Used by the synthetic dataset generator and tests.
func BuildDNSResponse(id uint16, query string, cname string, addrs []string) []byte {
	encName := func(n string) []byte {
		var b []byte
		for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
		return append(b, 0)
	}
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	msg[2] = 0x81
	msg[3] = 0x80
	binary.BigEndian.PutUint16(msg[4:6], 1)
	var ips []net.IP
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			ips = append(ips, ip)
		}
	}
	n := len(ips)
	if cname != "" {
		n++
	}
	binary.BigEndian.PutUint16(msg[6:8], uint16(n))
	msg = append(msg, encName(query)...)
	msg = append(msg, 0, 1, 0, 1)
	owner := []byte{0xc0, 12}
	if cname != "" {
		cn := encName(cname)
		msg = append(msg, owner...)
		msg = append(msg, 0, 5, 0, 1, 0, 0, 0, 60)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(cn)))
		cnOff := len(msg)
		msg = append(msg, cn...)
		owner = []byte{0xc0 | byte(cnOff>>8), byte(cnOff)}
	}
	for _, ip := range ips {
		msg = append(msg, owner...)
		if v4 := ip.To4(); v4 != nil {
			msg = append(msg, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			msg = append(msg, v4...)
		} else {
			msg = append(msg, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16)
			msg = append(msg, ip.To16()...)
		}
	}
	return msg
}
