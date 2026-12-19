package engine

import (
	"math"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/events"
)

// Flow tags. Tagged connections are removed from (media, bulk) or
// down-weighted in (keepalive) timing analysis, because their regularity is
// a property of the application, not of automation.
const (
	TagNone      = ""
	TagMedia     = "media"     // RTP-like realtime media or game traffic: small, high-rate UDP
	TagBulk      = "bulk"      // large transfers: downloads, updates, video segments
	TagKeepalive = "keepalive" // long-lived connection whose periodic traffic is tiny, constant-size heartbeats
)

// Tagger assigns flow tags.
type Tagger struct {
	cfg config.TaggingConfig
}

// NewTagger creates a tagger.
func NewTagger(cfg config.TaggingConfig) *Tagger { return &Tagger{cfg: cfg} }

// Tag classifies one connection.
func (t *Tagger) Tag(c *events.Conn) string {
	total := c.OrigBytes + c.RespBytes
	pkts := c.OrigPkts + c.RespPkts
	if t.cfg.BulkMinBytes > 0 && total >= t.cfg.BulkMinBytes {
		return TagBulk
	}
	if c.Proto == "udp" && c.Duration >= 3 && pkts > 0 {
		pps := float64(pkts) / c.Duration
		meanSize := float64(total) / float64(pkts)
		if pps >= t.cfg.MediaMinPPS && meanSize <= t.cfg.MediaMaxMeanBytes {
			return TagMedia
		}
	}
	if c.Proto == "tcp" && c.Duration >= 120 {
		if len(c.Pkts) > 0 {
			if ex := Exchanges(c.Pkts, 1.0); len(ex) >= 3 {
				sizes := make([]float64, len(ex))
				for i, e := range ex {
					sizes[i] = float64(e.OrigBytes + e.RespBytes)
				}
				if median(sizes) <= t.cfg.KeepaliveMaxBytes && mad(sizes) <= t.cfg.KeepaliveMaxSizeSD {
					return TagKeepalive
				}
			}
		} else if pkts > 0 {
			// Conn summary only: tiny packets at a low rate for a long time.
			meanSize := float64(total) / float64(pkts)
			pps := float64(pkts) / c.Duration
			if c.Duration >= 300 && meanSize <= t.cfg.KeepaliveMaxBytes/2 && pps <= 1 {
				return TagKeepalive
			}
		}
	}
	return TagNone
}

// Exchange is a burst of data inside one connection: a data packet (from
// either side) after at least `quiet` seconds of silence, plus everything
// until the next such packet.
type Exchange struct {
	Start     float64
	OrigBytes int64
	RespBytes int64
}

// Exchanges splits a packet series into exchanges.
func Exchanges(pkts []events.Pkt, quiet float64) []Exchange {
	var out []Exchange
	last := math.Inf(-1)
	for _, p := range pkts {
		if p.T-last >= quiet {
			out = append(out, Exchange{Start: p.T})
		}
		last = p.T
		if len(out) == 0 {
			continue
		}
		e := &out[len(out)-1]
		if p.Dir > 0 {
			e.OrigBytes += int64(p.Len)
		} else {
			e.RespBytes += int64(p.Len)
		}
	}
	return out
}
