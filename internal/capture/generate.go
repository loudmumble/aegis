package capture

import (
	"fmt"
	"math/rand"
	"sort"
)

// DefaultSeed is the RNG seed used for synthetic traffic unless one is given.
const DefaultSeed int64 = 42

// Patterns lists the synthetic traffic patterns understood by GeneratePackets.
var Patterns = []string{"agent", "human", "mixed", "beacon"}

// GeneratePackets synthesizes a single TCP session with the requested timing
// pattern, including a TCP handshake, payload-carrying data packets, client
// ACKs and a FIN teardown. Output is deterministic for a given seed.
//
//	agent  — request/response turns with server data every ~45ms ± 3ms (LLM token streaming)
//	human  — exponential think time (mean 2s, capped 15s) and 50ms–2s response delays
//	mixed  — 50 human exchanges followed by agent-style streaming (human→agent handoff)
//	beacon — client callback every 5s ± 10% jitter with a small server reply (C2 beaconing)
func GeneratePackets(pattern string, seed int64) ([]DecodedPacket, error) {
	rng := rand.New(rand.NewSource(seed))
	g := &gen{
		rng:     rng,
		client:  "10.0.0.50",
		server:  "192.168.1.100",
		cport:   54321,
		sport:   443,
		t:       1700000000.0,
		packets: nil,
	}

	g.handshake()
	switch pattern {
	case "agent":
		g.agentStream(200, 20)
	case "human":
		g.humanExchanges(100)
	case "mixed":
		g.humanExchanges(50)
		g.agentStream(150, 25)
	case "beacon":
		g.beacons(60, 5.0, 0.10)
	default:
		return nil, fmt.Errorf("unknown pattern: %s. Use: agent, human, mixed, beacon", pattern)
	}
	g.teardown()

	sort.SliceStable(g.packets, func(i, j int) bool { return g.packets[i].Timestamp < g.packets[j].Timestamp })
	return g.packets, nil
}

// GenerateTestFlows generates synthetic flows for the pattern using DefaultSeed.
func GenerateTestFlows(pattern string) ([]*NetworkFlow, error) {
	return GenerateTestFlowsSeed(pattern, DefaultSeed)
}

// GenerateTestFlowsSeed generates synthetic flows for the pattern and seed.
func GenerateTestFlowsSeed(pattern string, seed int64) ([]*NetworkFlow, error) {
	pkts, err := GeneratePackets(pattern, seed)
	if err != nil {
		return nil, err
	}
	ft := NewFlowTracker(30.0)
	for _, p := range pkts {
		ft.Track(p)
	}
	return ft.AllFlows(), nil
}

type gen struct {
	rng            *rand.Rand
	client, server string
	cport, sport   int
	t              float64
	packets        []DecodedPacket
}

func (g *gen) emit(fromClient bool, flags string, payload int) {
	p := DecodedPacket{Timestamp: g.t, Protocol: "tcp", Flags: flags, PayloadLen: payload, Size: 40 + payload}
	if fromClient {
		p.SrcIP, p.SrcPort, p.DstIP, p.DstPort = g.client, g.cport, g.server, g.sport
	} else {
		p.SrcIP, p.SrcPort, p.DstIP, p.DstPort = g.server, g.sport, g.client, g.cport
	}
	g.packets = append(g.packets, p)
}

// emitAt emits a packet at an explicit time without advancing the clock.
func (g *gen) emitAt(ts float64, fromClient bool, flags string, payload int) {
	saved := g.t
	g.t = ts
	g.emit(fromClient, flags, payload)
	g.t = saved
}

func (g *gen) handshake() {
	g.emit(true, FlagSYN, 0)
	g.t += 0.020
	g.emit(false, FlagSYN+"|"+FlagACK, 0)
	g.t += 0.020
	g.emit(true, FlagACK, 0)
	g.t += 0.010
}

func (g *gen) teardown() {
	g.t += 0.5
	g.emit(true, FlagFIN+"|"+FlagACK, 0)
	g.t += 0.020
	g.emit(false, FlagFIN+"|"+FlagACK, 0)
	g.t += 0.020
	g.emit(true, FlagACK, 0)
}

func (g *gen) gauss(mean, std, min float64) float64 {
	v := mean + std*g.rng.NormFloat64()
	if v < min {
		v = min
	}
	return v
}

// agentStream emits `tokens` server data packets at LLM-token cadence, with a
// client request every `perTurn` tokens. Client ACKs are emitted off-cadence
// (they do not shift the server's token timing).
func (g *gen) agentStream(tokens, perTurn int) {
	for i := 0; i < tokens; i++ {
		if i%perTurn == 0 {
			g.emit(true, FlagPSH+"|"+FlagACK, 150+g.rng.Intn(300))
			g.t += 0.001 + g.rng.Float64()*0.004
		}
		g.t += g.gauss(0.045, 0.003, 0.010)
		g.emit(false, FlagPSH+"|"+FlagACK, 20+g.rng.Intn(60))
		if i%2 == 1 { // delayed ACK every other segment
			g.emitAt(g.t+0.0005, true, FlagACK, 0)
		}
	}
}

func (g *gen) humanExchanges(n int) {
	for i := 0; i < n; i++ {
		think := g.rng.ExpFloat64() / 0.5
		if think > 15.0 {
			think = 15.0
		}
		g.t += think
		g.emit(true, FlagPSH+"|"+FlagACK, 10+g.rng.Intn(200))
		g.t += 0.05 + g.rng.Float64()*1.95
		g.emit(false, FlagPSH+"|"+FlagACK, 50+g.rng.Intn(1400))
		g.emitAt(g.t+0.0005, true, FlagACK, 0)
	}
}

func (g *gen) beacons(n int, periodS, jitterFrac float64) {
	for i := 0; i < n; i++ {
		g.t += periodS * (1 + jitterFrac*(2*g.rng.Float64()-1))
		g.emit(true, FlagPSH+"|"+FlagACK, 100+g.rng.Intn(60))
		g.t += g.gauss(0.050, 0.005, 0.010)
		g.emit(false, FlagPSH+"|"+FlagACK, 60+g.rng.Intn(40))
		g.emitAt(g.t+0.0005, true, FlagACK, 0)
	}
}
