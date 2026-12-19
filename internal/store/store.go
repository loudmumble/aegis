// Package store is the SQLite-backed engine.Store. It keeps beacon
// candidate connections and findings across runs, so beaconing is scored
// across days and signals on one host are correlated across days. It uses
// a pure-Go SQLite driver, so builds stay CGO-free.
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/loudmumble/aegis/internal/engine"
	_ "modernc.org/sqlite" // SQLite driver
)

const schema = `
CREATE TABLE IF NOT EXISTS pair_conns (
	src TEXT NOT NULL, dst TEXT NOT NULL, dst_ip TEXT, port INTEGER, proto TEXT,
	ts REAL NOT NULL, bytes INTEGER,
	PRIMARY KEY (src, dst, ts)
);
CREATE INDEX IF NOT EXISTS pair_conns_ts ON pair_conns(ts);
CREATE TABLE IF NOT EXISTS findings (
	key TEXT PRIMARY KEY, id TEXT, detector TEXT, class TEXT, host TEXT, peer TEXT, day TEXT,
	severity TEXT, severity_rank INTEGER, first_seen REAL, last_seen REAL, body TEXT
);
CREATE INDEX IF NOT EXISTS findings_host ON findings(host, last_seen);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
INSERT OR IGNORE INTO meta(k, v) VALUES ('schema_version', '1');
`

// Store is a SQLite engine.Store.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the store at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close implements engine.Store.
func (s *Store) Close() error { return s.db.Close() }

// AddPairConns implements engine.Store. A connection seen again (same
// source, destination and start time) replaces the earlier record.
func (s *Store) AddPairConns(conns []engine.PairConn) error {
	if len(conns) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT OR REPLACE INTO pair_conns(src, dst, dst_ip, port, proto, ts, bytes) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer st.Close()
	for _, c := range conns {
		if _, err := st.Exec(c.Src, c.Dst, c.DstIP, c.Port, c.Proto, c.TS, c.Bytes); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// PairHistory implements engine.Store.
func (s *Store) PairHistory(src, dst string, since float64) ([]engine.PairConn, error) {
	rows, err := s.db.Query(`SELECT src, dst, dst_ip, port, proto, ts, bytes FROM pair_conns WHERE src = ? AND dst = ? AND ts >= ? ORDER BY ts`, src, dst, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []engine.PairConn
	for rows.Next() {
		var c engine.PairConn
		if err := rows.Scan(&c.Src, &c.Dst, &c.DstIP, &c.Port, &c.Proto, &c.TS, &c.Bytes); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SaveFindings implements engine.Store.
func (s *Store) SaveFindings(fs []engine.Finding) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	var fresh []string
	for _, f := range fs {
		k := f.Key()
		var oldRank int
		var oldFirst float64
		err := tx.QueryRow(`SELECT severity_rank, first_seen FROM findings WHERE key = ?`, k).Scan(&oldRank, &oldFirst)
		switch {
		case err == sql.ErrNoRows:
			fresh = append(fresh, k)
		case err != nil:
			tx.Rollback()
			return nil, err
		default:
			if engine.SeverityRank(f.Severity) < oldRank {
				fresh = append(fresh, k)
			}
			if oldFirst > 0 && oldFirst < f.FirstSeen {
				f.FirstSeen = oldFirst
			}
		}
		body, err := json.Marshal(f)
		if err != nil {
			tx.Rollback()
			return nil, err
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO findings(key, id, detector, class, host, peer, day, severity, severity_rank, first_seen, last_seen, body)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, k, f.ID, f.Detector, f.Class, f.Host, f.Peer, f.Day, f.Severity,
			engine.SeverityRank(f.Severity), f.FirstSeen, f.LastSeen, string(body)); err != nil {
			tx.Rollback()
			return nil, err
		}
	}
	return fresh, tx.Commit()
}

// HostFindings implements engine.Store.
func (s *Store) HostFindings(host string, since float64) ([]engine.Finding, error) {
	rows, err := s.db.Query(`SELECT body FROM findings WHERE host = ? AND last_seen >= ? ORDER BY key`, host, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []engine.Finding
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var f engine.Finding
		if err := json.Unmarshal([]byte(body), &f); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// Findings returns stored findings last seen at or after since, most severe first.
func (s *Store) Findings(since float64, limit int) ([]engine.Finding, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := s.db.Query(`SELECT body FROM findings WHERE last_seen >= ? ORDER BY severity_rank, last_seen DESC LIMIT ?`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []engine.Finding
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var f engine.Finding
		if err := json.Unmarshal([]byte(body), &f); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// Prune deletes connections and findings older than before.
func (s *Store) Prune(before float64) (int64, error) {
	r1, err := s.db.Exec(`DELETE FROM pair_conns WHERE ts < ?`, before)
	if err != nil {
		return 0, err
	}
	r2, err := s.db.Exec(`DELETE FROM findings WHERE last_seen < ?`, before)
	if err != nil {
		return 0, err
	}
	a, _ := r1.RowsAffected()
	b, _ := r2.RowsAffected()
	return a + b, nil
}
