package store

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/events"
)

const t0 = 1714557600.0

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPairConnsPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aegis.db")
	s := open(t, path)
	err := s.AddPairConns([]engine.PairConn{
		{Src: "10.0.0.1", Dst: "cb.example", DstIP: "198.51.100.1", Port: 443, Proto: "tcp", TS: t0, Bytes: 100},
		{Src: "10.0.0.1", Dst: "cb.example", DstIP: "198.51.100.1", Port: 443, Proto: "tcp", TS: t0 + 60, Bytes: 110},
		{Src: "10.0.0.1", Dst: "other.example", TS: t0},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The same connection seen again replaces the record.
	s.AddPairConns([]engine.PairConn{{Src: "10.0.0.1", Dst: "cb.example", DstIP: "198.51.100.1", Port: 443, Proto: "tcp", TS: t0 + 60, Bytes: 999}})
	s.Close()

	s = open(t, path)
	defer s.Close()
	h, err := s.PairHistory("10.0.0.1", "cb.example", 0)
	if err != nil || len(h) != 2 || h[1].Bytes != 999 || h[0].DstIP != "198.51.100.1" {
		t.Fatalf("history after reopen = %+v %v", h, err)
	}
	if h, _ := s.PairHistory("10.0.0.1", "cb.example", t0+1); len(h) != 1 {
		t.Errorf("since filter: %+v", h)
	}
	if h, _ := s.PairHistory("10.0.0.2", "cb.example", 0); len(h) != 0 {
		t.Errorf("unrelated pair: %+v", h)
	}
	if err := s.AddPairConns(nil); err != nil {
		t.Error(err)
	}
}

func finding(host, sev string, ts float64) engine.Finding {
	return engine.FinalizeFinding(engine.Finding{Detector: engine.DetBeacon, Class: engine.ClassBeacon, Host: host, Peer: "198.51.100.1", Severity: sev, FirstSeen: ts, LastSeen: ts + 10, Title: "t"})
}

func TestFindingsFreshAndEscalation(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "a.db"))
	defer s.Close()
	fresh, err := s.SaveFindings([]engine.Finding{finding("10.0.0.1", "low", t0)})
	if err != nil || len(fresh) != 1 {
		t.Fatalf("first save: %v %v", fresh, err)
	}
	if fresh, _ := s.SaveFindings([]engine.Finding{finding("10.0.0.1", "low", t0+100)}); len(fresh) != 0 {
		t.Errorf("repeat should not be fresh: %v", fresh)
	}
	if fresh, _ := s.SaveFindings([]engine.Finding{finding("10.0.0.1", "high", t0+200)}); len(fresh) != 1 {
		t.Errorf("escalation should be fresh: %v", fresh)
	}
	got, _ := s.HostFindings("10.0.0.1", 0)
	if len(got) != 1 || got[0].FirstSeen != t0 || got[0].Severity != "high" {
		t.Errorf("stored finding should keep first_seen and take the new severity: %+v", got)
	}
	s.SaveFindings([]engine.Finding{finding("10.0.0.2", "medium", t0+500)})
	all, _ := s.Findings(0, 0)
	if len(all) != 2 || all[0].Severity != "high" {
		t.Errorf("Findings should list most severe first: %+v", all)
	}
	if one, _ := s.Findings(0, 1); len(one) != 1 {
		t.Error("limit ignored")
	}
	if none, _ := s.HostFindings("10.0.0.1", t0+10000); len(none) != 0 {
		t.Error("since filter ignored")
	}
	n, err := s.Prune(t0 + 400)
	if err != nil || n != 1 {
		t.Errorf("prune removed %d (%v)", n, err)
	}
	if all, _ := s.Findings(0, 0); len(all) != 1 || all[0].Host != "10.0.0.2" {
		t.Errorf("after prune: %+v", all)
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing-dir", "x.db")); err == nil {
		t.Error("opening in a missing directory should fail")
	}
}

// TestEngineAcrossRestarts runs the engine three times with a SQLite store
// that is closed and reopened between runs (as separate `aegis analyze
// --store` invocations would): the beacon is found from accumulated
// history, and LLM egress seen on day 1 correlates with the beacon later.
func TestEngineAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aegis.db")
	day := func(i int) *events.Set {
		s := &events.Set{}
		for k := 0; k < 8; k++ {
			ts := t0 + float64(i)*86400 + float64(k)*900
			uid := fmt.Sprintf("C%d-%d", i, k)
			s.Conns = append(s.Conns, events.Conn{TS: ts, UID: uid, OrigH: "10.0.0.7", RespH: "198.51.100.9", RespP: 443, Proto: "tcp", Service: "ssl", Duration: 1, OrigBytes: 300, RespBytes: 800})
			s.TLS = append(s.TLS, events.TLS{TS: ts, UID: uid, OrigH: "10.0.0.7", RespH: "198.51.100.9", RespP: 443, SNI: "sync.cb-example.net"})
		}
		if i == 0 {
			s.Conns = append(s.Conns, events.Conn{TS: t0 + 5, UID: "LLM", OrigH: "10.0.0.7", RespH: "192.0.2.10", RespP: 443, Proto: "tcp", Service: "ssl", Duration: 3, OrigBytes: 3000, RespBytes: 40000})
			s.TLS = append(s.TLS, events.TLS{TS: t0 + 5, UID: "LLM", OrigH: "10.0.0.7", RespH: "192.0.2.10", RespP: 443, SNI: "api.anthropic.com"})
		}
		return s
	}
	var last *engine.Report
	for i := 0; i < 3; i++ {
		st := open(t, path)
		e, err := engine.New(config.DefaultDetectConfig(), st)
		if err != nil {
			t.Fatal(err)
		}
		last, err = e.Run(day(i))
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
		if i == 0 {
			for _, f := range last.Findings {
				if f.Detector == engine.DetBeacon || f.Detector == engine.DetCorrelation {
					t.Fatalf("day 1 has 8 connections; nothing periodic yet: %+v", f)
				}
			}
		}
	}
	var beacon, corr bool
	for _, f := range last.Findings {
		beacon = beacon || f.Detector == engine.DetBeacon
		corr = corr || (f.Detector == engine.DetCorrelation && f.Severity == "high")
	}
	if !beacon || !corr {
		t.Errorf("after 3 days: beacon=%v correlation=%v: %+v", beacon, corr, last.Findings)
	}
}

// TestErrorsSurface checks that database failures reach the caller instead
// of being dropped: a closed store and a corrupt stored finding.
func TestErrorsSurface(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	f := engine.Finding{Detector: engine.DetBeacon, Host: "10.0.0.1", Peer: "203.0.113.1", Day: "2026-01-01", Severity: "high", FirstSeen: 1, LastSeen: 2}
	if _, err := s.SaveFindings([]engine.Finding{f}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE findings SET body = '{not json'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.HostFindings("10.0.0.1", 0); err == nil {
		t.Error("corrupt finding body not reported by HostFindings")
	}
	if _, err := s.Findings(0, 0); err == nil {
		t.Error("corrupt finding body not reported by Findings")
	}
	if err := s.AddPairConns(nil); err != nil {
		t.Errorf("empty AddPairConns: %v", err)
	}
	s.Close()
	pc := []engine.PairConn{{Src: "a", Dst: "b", TS: 1}}
	if err := s.AddPairConns(pc); err == nil {
		t.Error("AddPairConns on a closed store succeeded")
	}
	if _, err := s.PairHistory("a", "b", 0); err == nil {
		t.Error("PairHistory on a closed store succeeded")
	}
	if _, err := s.SaveFindings([]engine.Finding{f}); err == nil {
		t.Error("SaveFindings on a closed store succeeded")
	}
	if _, err := s.HostFindings("x", 0); err == nil {
		t.Error("HostFindings on a closed store succeeded")
	}
	if _, err := s.Findings(0, 5); err == nil {
		t.Error("Findings on a closed store succeeded")
	}
	if _, err := s.Prune(10); err == nil {
		t.Error("Prune on a closed store succeeded")
	}
}

// TestSchemaConflicts: a table with the wrong shape makes writes fail with
// an error, not a panic.
func TestSchemaConflicts(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(`DROP TABLE pair_conns; CREATE TABLE pair_conns(x INTEGER); DROP TABLE findings; CREATE TABLE findings(key TEXT PRIMARY KEY, severity_rank INTEGER, first_seen REAL)`); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPairConns([]engine.PairConn{{Src: "a", Dst: "b", TS: 1}}); err == nil {
		t.Error("insert into a broken pair_conns succeeded")
	}
	if _, err := s.SaveFindings([]engine.Finding{{Detector: "beacon", Host: "h", Severity: "low"}}); err == nil {
		t.Error("insert into a broken findings table succeeded")
	}
	if _, err := s.db.Exec(`INSERT INTO findings(key, severity_rank, first_seen) VALUES ('k', 'not-a-number', 'x')`); err == nil {
		if _, err := s.SaveFindings([]engine.Finding{{Detector: "beacon", Host: "h", Severity: "low"}}); err == nil {
			t.Error("save over a broken findings table succeeded")
		}
	}
}
