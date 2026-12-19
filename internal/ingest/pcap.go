package ingest

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/events"
)

// flowMeta is protocol metadata gathered from a flow's payloads.
type flowMeta struct {
	uid         string
	service     string
	sawHello    bool
	sawServerTL bool
	pending     []int // indexes into set.HTTP awaiting a response
}

// PcapResult is what ReadPcap returns.
type PcapResult struct {
	Events *events.Set
	Flows  []*capture.NetworkFlow
	Stats  capture.ReadStats
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "}

// Assembler turns decoded packets into flows and events incrementally. It
// is used for capture files and for live monitoring.
type Assembler struct {
	ft      *capture.FlowTracker
	meta    map[*capture.NetworkFlow]*flowMeta
	set     *events.Set // TLS, DNS and HTTP records gathered so far
	nextUID int
	Stats   capture.ReadStats
}

// NewAssembler creates an assembler with the given flow idle timeout.
func NewAssembler(flowTimeout float64) *Assembler {
	return &Assembler{ft: capture.NewFlowTracker(flowTimeout), meta: map[*capture.NetworkFlow]*flowMeta{}, set: &events.Set{}}
}

// Tracker exposes the flow tracker.
func (a *Assembler) Tracker() *capture.FlowTracker { return a.ft }

// Add processes one decoded packet.
func (a *Assembler) Add(p capture.DecodedPacket) {
	a.Stats.Decoded++
	if a.Stats.Decoded == 1 {
		a.Stats.FirstTime = p.Timestamp
	}
	a.Stats.LastTime = p.Timestamp
	flow := a.ft.Track(p)
	m := a.meta[flow]
	if m == nil {
		a.nextUID++
		m = &flowMeta{uid: fmt.Sprintf("P%06d", a.nextUID)}
		a.meta[flow] = m
	}
	if len(p.Payload) > 0 {
		inspectPayload(a.set, flow, m, p)
	}
	if a.Stats.Decoded%1000 == 0 {
		a.ft.ExpireFlows(p.Timestamp)
	}
}

// Events returns a Set with one Conn per flow plus the TLS, DNS and HTTP
// records gathered so far.
func (a *Assembler) Events(flows []*capture.NetworkFlow, source string) *events.Set {
	set := &events.Set{Sources: []string{source}}
	set.TLS = append(set.TLS, a.set.TLS...)
	set.DNS = append(set.DNS, a.set.DNS...)
	set.HTTP = append(set.HTTP, a.set.HTTP...)
	for _, f := range flows {
		m := a.meta[f]
		if m == nil {
			m = &flowMeta{}
		}
		set.Conns = append(set.Conns, FlowToConn(f, m.uid, m.service))
	}
	set.Sort()
	return set
}

// Forget drops gathered records and the metadata of the given (finished)
// flows; live monitoring calls it after each interval.
func (a *Assembler) Forget(done []*capture.NetworkFlow) {
	a.set = &events.Set{}
	for _, f := range done {
		delete(a.meta, f)
	}
	for _, m := range a.meta {
		m.pending = nil
	}
}

// ReadPcapSource converts packets into flows (for research-mode cadence
// analysis) and normalized events: one Conn per flow with its packet series,
// TLS records from ClientHellos (SNI and JA4), DNS answers, and HTTP
// requests from cleartext HTTP. Payload bytes are inspected in memory only.
func ReadPcapSource(src capture.PacketSource, flowTimeout float64, sourceName string) (*PcapResult, error) {
	a := NewAssembler(flowTimeout)
	for {
		rec, err := src.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		a.Stats.Records++
		p, err := capture.Decode(rec)
		if err != nil {
			a.Stats.Skipped++
			continue
		}
		a.Add(p)
	}
	flows := a.ft.AllFlows()
	return &PcapResult{Events: a.Events(flows, sourceName), Flows: flows, Stats: a.Stats}, nil
}

// ReadPcapFile opens and converts a pcap or pcapng file.
func ReadPcapFile(path string, flowTimeout float64) (*PcapResult, error) {
	src, closer, err := capture.OpenCapture(path)
	if err != nil {
		return nil, err
	}
	defer closer.Close()
	return ReadPcapSource(src, flowTimeout, path)
}

func inspectPayload(set *events.Set, flow *capture.NetworkFlow, m *flowMeta, p capture.DecodedPacket) {
	fromClient := p.SrcIP == flow.ClientIP && p.SrcPort == flow.ClientPort
	pl := p.Payload
	switch {
	case p.Protocol == "udp" && (p.SrcPort == 53 || p.DstPort == 53 || p.SrcPort == 5353):
		m.service = "dns"
		if msg, err := ParseDNS(pl); err == nil && msg.Response && msg.Query != "" {
			set.DNS = append(set.DNS, events.DNS{TS: p.Timestamp, UID: m.uid, OrigH: p.DstIP, RespH: p.SrcIP,
				Query: msg.Query, QType: msg.QType, Answers: msg.Answers})
		}
	case p.Protocol == "tcp" && fromClient && !m.sawHello && len(pl) > 5 && pl[0] == 0x16:
		if ch, err := ParseClientHello(pl); err == nil {
			m.service = "ssl"
			m.sawHello = true
			set.TLS = append(set.TLS, events.TLS{TS: p.Timestamp, UID: m.uid, OrigH: p.SrcIP, OrigP: p.SrcPort, RespH: p.DstIP, RespP: p.DstPort,
				SNI: ch.SNI, JA4: ch.JA4(), Version: ch.TLSVersionName()})
		}
	case p.Protocol == "tcp" && !fromClient && m.sawHello && !m.sawServerTL && len(pl) > 5 && pl[0] == 0x16:
		// ServerHello: mark the most recent TLS record for this flow established.
		m.sawServerTL = true
		for i := len(set.TLS) - 1; i >= 0; i-- {
			if set.TLS[i].UID == m.uid {
				set.TLS[i].Established = true
				break
			}
		}
	case p.Protocol == "tcp" && bytes.HasPrefix(pl, []byte("SSH-")):
		m.service = "ssh"
	case p.Protocol == "tcp" && fromClient && hasHTTPMethod(pl):
		m.service = "http"
		if h, ok := parseHTTPRequest(pl); ok {
			h.TS, h.UID, h.OrigH, h.OrigP, h.RespH, h.RespP = p.Timestamp, m.uid, p.SrcIP, p.SrcPort, p.DstIP, p.DstPort
			set.HTTP = append(set.HTTP, h)
			m.pending = append(m.pending, len(set.HTTP)-1)
		}
	case p.Protocol == "tcp" && !fromClient && bytes.HasPrefix(pl, []byte("HTTP/1.")) && len(m.pending) > 0:
		idx := m.pending[0]
		m.pending = m.pending[1:]
		line := firstLine(pl)
		parts := strings.SplitN(line, " ", 3)
		if len(parts) >= 2 {
			set.HTTP[idx].Status, _ = strconv.Atoi(parts[1])
		}
		if cl := headerValue(pl, "content-length"); cl != "" {
			set.HTTP[idx].RespLen, _ = strconv.ParseInt(cl, 10, 64)
		}
	}
}

func hasHTTPMethod(b []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

func firstLine(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	}
	return strings.TrimRight(string(b), "\r")
}

func headerValue(b []byte, name string) string {
	lines := strings.Split(string(b), "\n")
	for _, l := range lines[1:] {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			break
		}
		if i := strings.IndexByte(l, ':'); i > 0 && strings.EqualFold(strings.TrimSpace(l[:i]), name) {
			return strings.TrimSpace(l[i+1:])
		}
	}
	return ""
}

func parseHTTPRequest(b []byte) (events.HTTP, bool) {
	parts := strings.SplitN(firstLine(b), " ", 3)
	if len(parts) < 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return events.HTTP{}, false
	}
	h := events.HTTP{Method: parts[0], URI: parts[1], Host: headerValue(b, "host"), UserAgent: headerValue(b, "user-agent")}
	if cl := headerValue(b, "content-length"); cl != "" {
		h.ReqLen, _ = strconv.ParseInt(cl, 10, 64)
	}
	return h, true
}

// FlowToConn summarizes a tracked flow as a Conn with its payload packet series.
func FlowToConn(f *capture.NetworkFlow, uid, service string) events.Conn {
	c := events.Conn{
		TS: f.StartTime, UID: uid, OrigH: f.ClientIP, OrigP: f.ClientPort, RespH: f.ServerIP(), RespP: f.ServerPort(),
		Proto: f.Key.Protocol, Service: service, Duration: f.Duration(),
	}
	sawSYN, sawSYNACK, sawFIN, sawRST := false, false, false, false
	for _, p := range f.Packets {
		fwd := p.Direction == "forward"
		if fwd {
			c.OrigPkts++
			c.OrigBytes += int64(p.PayloadSize)
		} else {
			c.RespPkts++
			c.RespBytes += int64(p.PayloadSize)
		}
		if strings.Contains(p.Flags, capture.FlagSYN) {
			if strings.Contains(p.Flags, capture.FlagACK) {
				sawSYNACK = true
			} else {
				sawSYN = true
			}
		}
		sawFIN = sawFIN || strings.Contains(p.Flags, capture.FlagFIN)
		sawRST = sawRST || strings.Contains(p.Flags, capture.FlagRST)
		if p.PayloadSize > 0 && len(c.Pkts) < events.MaxPktsPerConn {
			d := int8(1)
			if !fwd {
				d = -1
			}
			c.Pkts = append(c.Pkts, events.Pkt{T: p.Timestamp, Dir: d, Len: p.PayloadSize})
		}
	}
	switch {
	case f.Key.Protocol != "tcp":
		c.ConnState = "OTH"
	case sawRST:
		c.ConnState = "RSTO"
	case sawSYN && !sawSYNACK:
		c.ConnState = "S0"
	case sawSYN && sawFIN:
		c.ConnState = "SF"
	case sawSYN:
		c.ConnState = "S1"
	default:
		c.ConnState = "OTH"
	}
	if c.Service == "" {
		switch {
		case f.Key.Protocol == "udp" && (c.RespP == 53 || c.OrigP == 53):
			c.Service = "dns"
		}
	}
	return c
}

// FlowsToEvents converts already-tracked flows (for example synthetic ones)
// into a Set of Conn records. Flows carry no payload, so no TLS/DNS/HTTP
// records are produced.
func FlowsToEvents(flows []*capture.NetworkFlow, source string) *events.Set {
	set := &events.Set{Sources: []string{source}}
	for i, f := range flows {
		set.Conns = append(set.Conns, FlowToConn(f, fmt.Sprintf("F%06d", i+1), ""))
	}
	set.Sort()
	return set
}
