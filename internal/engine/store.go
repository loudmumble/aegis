package engine

import (
	"sort"
	"sync"
)

// Store keeps connection history and findings across runs, so beaconing
// can be scored across days and signals can be correlated across days.
type Store interface {
	// AddPairConns records beacon-candidate connections (duplicates ignored).
	AddPairConns(conns []PairConn) error
	// PairHistory returns stored connections of src→dst at or after since.
	PairHistory(src, dst string, since float64) ([]PairConn, error)
	// SaveFindings upserts findings by Key and returns the keys that are new
	// or more severe than before.
	SaveFindings(fs []Finding) ([]string, error)
	// HostFindings returns stored findings for host last seen at or after since.
	HostFindings(host string, since float64) ([]Finding, error)
	Close() error
}

// MemStore is an in-memory Store (state lives for one process).
type MemStore struct {
	mu       sync.Mutex
	pairs    map[string][]PairConn
	seen     map[string]bool
	findings map[string]Finding
}

// NewMemStore creates an empty in-memory store.
func NewMemStore() *MemStore {
	return &MemStore{pairs: map[string][]PairConn{}, seen: map[string]bool{}, findings: map[string]Finding{}}
}

func pcKey(c PairConn) string {
	return pairKey(c.Src, c.Dst) + "\x00" + formatTS(c.TS)
}

// AddPairConns implements Store.
func (m *MemStore) AddPairConns(conns []PairConn) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range conns {
		k := pcKey(c)
		if m.seen[k] {
			continue
		}
		m.seen[k] = true
		pk := pairKey(c.Src, c.Dst)
		m.pairs[pk] = append(m.pairs[pk], c)
	}
	return nil
}

// PairHistory implements Store.
func (m *MemStore) PairHistory(src, dst string, since float64) ([]PairConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []PairConn
	for _, c := range m.pairs[pairKey(src, dst)] {
		if c.TS >= since {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}

// SaveFindings implements Store.
func (m *MemStore) SaveFindings(fs []Finding) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var fresh []string
	for _, f := range fs {
		k := f.Key()
		old, ok := m.findings[k]
		if !ok || SeverityRank(f.Severity) < SeverityRank(old.Severity) {
			fresh = append(fresh, k)
		}
		if ok && old.FirstSeen < f.FirstSeen {
			f.FirstSeen = old.FirstSeen
		}
		m.findings[k] = f
	}
	return fresh, nil
}

// HostFindings implements Store.
func (m *MemStore) HostFindings(host string, since float64) ([]Finding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Finding
	for _, f := range m.findings {
		if f.Host == host && f.LastSeen >= since {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out, nil
}

// Close implements Store.
func (m *MemStore) Close() error { return nil }
