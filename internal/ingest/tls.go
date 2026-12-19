package ingest

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ClientHello holds the fields of a TLS ClientHello that Aegis uses.
type ClientHello struct {
	LegacyVersion     uint16
	SupportedVersions []uint16
	Ciphers           []uint16
	Extensions        []uint16 // in wire order
	SNI               string
	ALPN              []string
	SigAlgs           []uint16 // in wire order
}

var errNotClientHello = errors.New("not a TLS ClientHello")

// isGREASE reports whether v is a GREASE value (RFC 8701).
func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// ParseClientHello parses a TLS record carrying a ClientHello. It needs the
// whole handshake message in b (a ClientHello split across TCP segments is
// not reassembled; the first segment almost always holds it).
func ParseClientHello(b []byte) (*ClientHello, error) {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 {
		return nil, errNotClientHello
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	b = b[5:]
	if recLen < len(b) {
		b = b[:recLen]
	}
	if len(b) < 4 || b[0] != 0x01 {
		return nil, errNotClientHello
	}
	hsLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	b = b[4:]
	if hsLen > len(b) {
		return nil, fmt.Errorf("truncated ClientHello (%d of %d bytes)", len(b), hsLen)
	}
	b = b[:hsLen]
	ch := &ClientHello{}
	if len(b) < 34 {
		return nil, errNotClientHello
	}
	ch.LegacyVersion = binary.BigEndian.Uint16(b[0:2])
	b = b[34:] // version + random
	// session id
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return nil, errNotClientHello
	}
	b = b[1+int(b[0]):]
	// cipher suites
	if len(b) < 2 {
		return nil, errNotClientHello
	}
	cl := int(binary.BigEndian.Uint16(b[0:2]))
	if cl%2 != 0 || len(b) < 2+cl {
		return nil, errNotClientHello
	}
	for i := 0; i < cl; i += 2 {
		ch.Ciphers = append(ch.Ciphers, binary.BigEndian.Uint16(b[2+i:4+i]))
	}
	b = b[2+cl:]
	// compression methods
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return nil, errNotClientHello
	}
	b = b[1+int(b[0]):]
	if len(b) == 0 {
		return ch, nil // no extensions
	}
	if len(b) < 2 {
		return nil, errNotClientHello
	}
	el := int(binary.BigEndian.Uint16(b[0:2]))
	b = b[2:]
	if el > len(b) {
		return nil, errNotClientHello
	}
	b = b[:el]
	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b[0:2])
		l := int(binary.BigEndian.Uint16(b[2:4]))
		if len(b) < 4+l {
			return nil, errNotClientHello
		}
		data := b[4 : 4+l]
		b = b[4+l:]
		ch.Extensions = append(ch.Extensions, typ)
		switch typ {
		case 0x0000: // server_name
			if len(data) >= 5 && data[2] == 0 {
				nl := int(binary.BigEndian.Uint16(data[3:5]))
				if len(data) >= 5+nl {
					ch.SNI = strings.ToLower(string(data[5 : 5+nl]))
				}
			}
		case 0x0010: // ALPN
			if len(data) >= 2 {
				d := data[2:]
				for len(d) >= 1 && len(d) >= 1+int(d[0]) {
					if d[0] > 0 {
						ch.ALPN = append(ch.ALPN, string(d[1:1+int(d[0])]))
					}
					d = d[1+int(d[0]):]
				}
			}
		case 0x000d: // signature_algorithms
			if len(data) >= 2 {
				n := int(binary.BigEndian.Uint16(data[0:2]))
				for i := 0; i+1 < n && 3+i < len(data); i += 2 {
					ch.SigAlgs = append(ch.SigAlgs, binary.BigEndian.Uint16(data[2+i:4+i]))
				}
			}
		case 0x002b: // supported_versions
			if len(data) >= 1 {
				n := int(data[0])
				for i := 0; i+1 < n && 2+i < len(data); i += 2 {
					ch.SupportedVersions = append(ch.SupportedVersions, binary.BigEndian.Uint16(data[1+i:3+i]))
				}
			}
		}
	}
	return ch, nil
}

func tlsVersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

// TLSVersionName returns a Zeek-style version name for the highest offered version.
func (ch *ClientHello) TLSVersionName() string {
	switch ch.maxVersion() {
	case 0x0304:
		return "TLSv13"
	case 0x0303:
		return "TLSv12"
	case 0x0302:
		return "TLSv11"
	case 0x0301:
		return "TLSv10"
	}
	return ""
}

func (ch *ClientHello) maxVersion() uint16 {
	best := uint16(0)
	for _, v := range ch.SupportedVersions {
		if !isGREASE(v) && v > best {
			best = v
		}
	}
	if best == 0 {
		best = ch.LegacyVersion
	}
	return best
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func trunc12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// JA4 computes the JA4 TLS client fingerprint (FoxIO JA4 specification) for
// a ClientHello seen over TCP.
func (ch *ClientHello) JA4() string {
	var ciphers []string
	for _, c := range ch.Ciphers {
		if !isGREASE(c) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", c))
		}
	}
	var exts []string
	extCount := 0
	for _, e := range ch.Extensions {
		if isGREASE(e) {
			continue
		}
		extCount++
		if e == 0x0000 || e == 0x0010 {
			continue
		}
		exts = append(exts, fmt.Sprintf("%04x", e))
	}
	sni := "i"
	if ch.SNI != "" {
		sni = "d"
	}
	alpn := "00"
	if len(ch.ALPN) > 0 && ch.ALPN[0] != "" {
		a := ch.ALPN[0]
		f, l := a[0], a[len(a)-1]
		if isAlnum(f) && isAlnum(l) {
			alpn = string([]byte{f, l})
		} else {
			h := hex.EncodeToString([]byte(a))
			alpn = string([]byte{h[0], h[len(h)-1]})
		}
	}
	nc, ne := len(ciphers), extCount
	if nc > 99 {
		nc = 99
	}
	if ne > 99 {
		ne = 99
	}
	a := fmt.Sprintf("t%s%s%02d%02d%s", tlsVersionCode(ch.maxVersion()), sni, nc, ne, alpn)

	sort.Strings(ciphers)
	b := "000000000000"
	if len(ciphers) > 0 {
		b = trunc12(strings.Join(ciphers, ","))
	}
	sort.Strings(exts)
	c := "000000000000"
	if len(exts) > 0 {
		in := strings.Join(exts, ",")
		var sigs []string
		for _, s := range ch.SigAlgs {
			if !isGREASE(s) {
				sigs = append(sigs, fmt.Sprintf("%04x", s))
			}
		}
		if len(sigs) > 0 {
			in += "_" + strings.Join(sigs, ",")
		}
		c = trunc12(in)
	}
	return a + "_" + b + "_" + c
}

// BuildClientHello encodes a minimal but valid TLS 1.3-style ClientHello
// record. It is used by the synthetic dataset generator and in tests.
func BuildClientHello(sni string, alpn []string, ciphers, extraExts []uint16) []byte {
	var exts []byte
	addExt := func(typ uint16, data []byte) {
		exts = binary.BigEndian.AppendUint16(exts, typ)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(data)))
		exts = append(exts, data...)
	}
	if sni != "" {
		var d []byte
		d = binary.BigEndian.AppendUint16(d, uint16(len(sni)+3))
		d = append(d, 0)
		d = binary.BigEndian.AppendUint16(d, uint16(len(sni)))
		d = append(d, sni...)
		addExt(0x0000, d)
	}
	if len(alpn) > 0 {
		var list []byte
		for _, a := range alpn {
			list = append(list, byte(len(a)))
			list = append(list, a...)
		}
		addExt(0x0010, append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...))
	}
	addExt(0x000d, []byte{0, 4, 0x04, 0x03, 0x08, 0x04})
	addExt(0x002b, []byte{4, 0x03, 0x04, 0x03, 0x03})
	for _, e := range extraExts {
		addExt(e, nil)
	}
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // session id
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(ciphers)))
	for _, c := range ciphers {
		body = binary.BigEndian.AppendUint16(body, c)
	}
	body = append(body, 1, 0) // compression: null
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	return append(rec, hs...)
}
