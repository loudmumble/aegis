package engine

import (
	"github.com/loudmumble/aegis/internal/events"
)

// StreamShape summarizes how much a connection looks like an LLM response
// stream: a prompt-sized request followed by many small server packets
// arriving at token cadence (tens of milliseconds apart) for a second or more.
type StreamShape struct {
	Score          float64
	Turns          int // request/response turns with enough server packets
	StreamingTurns int // turns that look like token streaming
	MedianIATms    float64
	MeanServerLen  float64
}

// streamPorts are the destination ports where stream shape is evaluated.
var streamPorts = map[int]bool{443: true, 80: true, 8443: true, 8080: true, 8000: true}

// ScoreStreamShape scores a connection's packet series.
func ScoreStreamShape(pkts []events.Pkt) StreamShape {
	var ss StreamShape
	type turn struct {
		reqBytes int
		server   []events.Pkt
	}
	var turns []turn
	inServer := false
	for _, p := range pkts {
		if p.Dir > 0 {
			if len(turns) == 0 || inServer {
				turns = append(turns, turn{})
				inServer = false
			}
			turns[len(turns)-1].reqBytes += p.Len
			continue
		}
		if len(turns) == 0 {
			continue
		}
		inServer = true
		turns[len(turns)-1].server = append(turns[len(turns)-1].server, p)
	}
	var iatAll []float64
	lenSum, lenN := 0, 0
	for _, t := range turns {
		if len(t.server) < 12 {
			continue
		}
		ss.Turns++
		var iats []float64
		for i := 1; i < len(t.server); i++ {
			iats = append(iats, (t.server[i].T-t.server[i-1].T)*1000)
		}
		sl := 0
		for _, p := range t.server {
			sl += p.Len
		}
		meanLen := float64(sl) / float64(len(t.server))
		span := t.server[len(t.server)-1].T - t.server[0].T
		med := median(iats)
		burst := 0
		for _, v := range iats {
			if v < 2 {
				burst++
			}
		}
		burstFrac := float64(burst) / float64(len(iats))
		cv := 0.0
		if m := mean(iats); m > 0 {
			cv = stddev(iats) / m
		}
		if t.reqBytes >= 200 && med >= 8 && med <= 200 && meanLen <= 700 && span >= 0.8 && burstFrac <= 0.3 && cv <= 1.5 {
			ss.StreamingTurns++
			iatAll = append(iatAll, iats...)
			lenSum += sl
			lenN += len(t.server)
		}
	}
	if ss.StreamingTurns > 0 {
		ss.MedianIATms = median(iatAll)
		ss.MeanServerLen = float64(lenSum) / float64(lenN)
		frac := float64(ss.StreamingTurns) / float64(ss.Turns)
		extra := float64(ss.StreamingTurns-1) * 0.08
		if extra > 0.3 {
			extra = 0.3
		}
		ss.Score = clamp01((0.6 + extra) * (0.5 + 0.5*frac))
		if ss.Score > 0.95 {
			ss.Score = 0.95
		}
	}
	return ss
}
