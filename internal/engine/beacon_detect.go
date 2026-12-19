package engine

import (
	"fmt"
	"sort"
)

// Beacon classes.
const (
	ClassBeacon          = "beacon"           // periodic callbacks across connections
	ClassSessionBeacon   = "session_beacon"   // periodic callbacks inside one long connection
	ClassKeepaliveBeacon = "keepalive_beacon" // periodic, but tiny constant-size heartbeats (down-weighted)
)

func (e *Engine) skipService(svc string) bool {
	for _, s := range e.Cfg.Beacon.SkipServices {
		if s == svc {
			return true
		}
	}
	return false
}

func (e *Engine) detectBeacons(c *ctx, rep *Report) ([]Finding, error) {
	cfg := e.Cfg.Beacon
	var cands []PairConn
	var out []Finding
	for i := range c.set.Conns {
		cn := &c.set.Conns[i]
		if !e.Internal.contains(cn.OrigH) {
			continue
		}
		svc := cn.Service
		if svc == "" && cn.Proto == "udp" && (cn.RespP == 53 || cn.RespP == 5353) {
			svc = "dns"
		}
		if e.skipService(svc) {
			continue
		}
		tag := c.tags[i]
		if tag == TagMedia || tag == TagBulk {
			rep.Suppressed["tag:"+tag]++
			continue
		}
		name := c.uidName[cn.UID]
		if name == "" {
			name = c.resolvedName(cn.OrigH, cn.RespH, cn.TS)
		}
		if why := e.Allow.Why(cn.OrigH, cn.RespH, cn.RespP, cn.Proto, name, c.uidJA4[cn.UID]); why != "" {
			rep.Suppressed["allowlist"]++
			continue
		}
		dst := cn.RespH
		if name != "" {
			dst = name
		}
		cands = append(cands, PairConn{Src: cn.OrigH, Dst: dst, DstIP: cn.RespH, Port: cn.RespP, Proto: cn.Proto, TS: cn.TS, Bytes: cn.OrigBytes})
		// Callbacks inside a single long connection.
		if len(cn.Pkts) > 0 && cn.Duration >= 60 {
			ex := Exchanges(cn.Pkts, 1.0)
			if len(ex) >= cfg.MinConnections {
				ts := make([]float64, len(ex))
				sz := make([]float64, len(ex))
				for j, x := range ex {
					ts[j] = x.Start
					sz[j] = float64(x.OrigBytes + x.RespBytes)
				}
				bs := ScoreBeacon(ts, sz)
				class := ClassSessionBeacon
				if tag == TagKeepalive {
					class = ClassKeepaliveBeacon
				}
				fired := bs.Score >= cfg.Threshold
				rep.Candidates = append(rep.Candidates, Candidate{Detector: DetBeacon, Class: class, Host: cn.OrigH, Peer: cn.RespH, PeerName: dst, Score: bs.Score, Fired: fired && class == ClassSessionBeacon})
				if fired {
					out = append(out, e.beaconFinding(cn.OrigH, dst, cn.RespH, class, bs, cn.TS, cn.End()))
				}
			}
		}
	}
	if err := e.Store.AddPairConns(cands); err != nil {
		return nil, err
	}
	pairs := groupPairs(cands)
	keys := make([]string, 0, len(pairs))
	for k := range pairs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lookback := float64(cfg.LookbackDays) * 86400
	for _, k := range keys {
		cur := pairs[k]
		first := cur[0]
		latest := cur[0].TS
		for _, x := range cur {
			if x.TS > latest {
				latest = x.TS
			}
		}
		hist, err := e.Store.PairHistory(first.Src, first.Dst, latest-lookback)
		if err != nil {
			return nil, err
		}
		all := dedupPairConns(append(append([]PairConn(nil), hist...), cur...))
		if len(all) < cfg.MinConnections {
			continue
		}
		ts := make([]float64, len(all))
		sz := make([]float64, len(all))
		for i, x := range all {
			ts[i] = x.TS
			sz[i] = float64(x.Bytes)
		}
		bs := ScoreBeacon(ts, sz)
		fired := bs.Score >= cfg.Threshold
		rep.Candidates = append(rep.Candidates, Candidate{Detector: DetBeacon, Class: ClassBeacon, Host: first.Src, Peer: first.DstIP, PeerName: first.Dst, Score: bs.Score, Fired: fired})
		if fired {
			out = append(out, e.beaconFinding(first.Src, first.Dst, first.DstIP, ClassBeacon, bs, all[0].TS, all[len(all)-1].TS))
		}
	}
	return out, nil
}

func (e *Engine) beaconFinding(src, dst, dstIP, class string, bs BeaconScore, first, last float64) Finding {
	f := Finding{Detector: DetBeacon, Class: class, Score: bs.Score, Host: src, Peer: dstIP, PeerName: dst,
		FirstSeen: first, LastSeen: last, Metrics: bs.metrics(), MITRE: []string{"T1071", "T1573"}, Tags: []string{"beacon", "c2"}}
	if dst == dstIP {
		f.PeerName = ""
	}
	unit := "connections"
	switch class {
	case ClassBeacon:
		f.RuleID, f.Severity = "AEGIS-B01", e.singleSeverity()
		f.Title = "Periodic callbacks (beaconing) across connections"
	case ClassSessionBeacon:
		f.RuleID, f.Severity = "AEGIS-B02", e.singleSeverity()
		f.Title = "Periodic callbacks inside one long-lived connection"
		unit = "exchanges"
	default:
		f.RuleID, f.Severity = "AEGIS-B03", "info"
		f.Title = "Periodic tiny heartbeats in a long-lived connection (likely keepalive)"
		unit = "exchanges"
	}
	f.Summary = fmt.Sprintf("%s → %s: %d %s about every %s (beacon score %.2f).", src, dst, bs.Count, unit, describeInterval(bs.MedianInterval), bs.Score)
	f.Evidence = []string{
		fmt.Sprintf("%d %s over %s, median interval %s", bs.Count, unit, describeInterval(last-first), describeInterval(bs.MedianInterval)),
		fmt.Sprintf("interval consistency %.2f (skew %.2f, spread %.2f), coverage %.2f of the span", bs.TSScore, bs.TSSkew, bs.TSMADM, bs.Coverage),
		fmt.Sprintf("size consistency %.2f (median %.0f bytes)", bs.DSScore, bs.MedianBytes),
	}
	if class == ClassKeepaliveBeacon {
		f.Evidence = append(f.Evidence, "exchanges are tiny and constant-size, like websocket or application heartbeats")
	}
	return f
}
