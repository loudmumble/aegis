// Package api provides the read-only REST API and web dashboard for Aegis.
//
// The dashboard shows alerts and analysis records written by `aegis analyze`
// and `aegis monitor` to their JSONL logs; it does not capture or analyze
// traffic itself.
package api

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/version"
)

// Version is the current Aegis version.
var Version = version.Version

// maxRecords caps how many trailing records are read from each log file.
const maxRecords = 5000

// Store holds dashboard state. When AlertsPath/AnalysesPath are set, records
// are re-read from those JSONL files on each request, so the dashboard
// reflects what other aegis processes have written.
type Store struct {
	mu           sync.RWMutex
	alerts       []map[string]interface{}
	rules        []map[string]interface{}
	analyses     []map[string]interface{}
	AlertsPath   string
	AnalysesPath string
}

// GlobalStore is the shared store for the web API.
var GlobalStore = &Store{}

// PushAlert adds an alert to the in-memory store.
func (s *Store) PushAlert(alert map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, alert)
}

// PushAnalysis adds an analysis result to the in-memory store.
func (s *Store) PushAnalysis(analysis map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.analyses = append(s.analyses, analysis)
}

// LoadRules replaces rules in the store.
func (s *Store) LoadRules(rules []map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = rules
}

// RulesToMaps converts rules for the API.
func RulesToMaps(rules []detection.Rule) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(rules))
	for _, r := range rules {
		out = append(out, map[string]interface{}{
			"id":          r.ID,
			"name":        r.Name,
			"description": r.Description,
			"severity":    r.Severity,
			"tags":        r.Tags,
			"conditions":  r.Conditions,
			"enabled":     r.Enabled,
			"source":      r.Source,
		})
	}
	return out
}

// readJSONL reads up to the last maxRecords JSON objects from path.
// A missing file yields no records.
func readJSONL(path string) ([]map[string]interface{}, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []map[string]interface{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 16<<20)
	for sc.Scan() {
		var rec map[string]interface{}
		if json.Unmarshal(sc.Bytes(), &rec) == nil {
			out = append(out, rec)
			if len(out) > maxRecords {
				out = out[1:]
			}
		}
	}
	return out, sc.Err()
}

func (s *Store) refresh() {
	if s.AlertsPath != "" {
		if recs, err := readJSONL(s.AlertsPath); err == nil {
			s.mu.Lock()
			s.alerts = recs
			s.mu.Unlock()
		}
	}
	if s.AnalysesPath != "" {
		if recs, err := readJSONL(s.AnalysesPath); err == nil {
			s.mu.Lock()
			s.analyses = recs
			s.mu.Unlock()
		}
	}
}

// GetAlerts returns the most recent `limit` alerts (oldest first).
func (s *Store) GetAlerts(limit int) []map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.alerts) {
		limit = len(s.alerts)
	}
	start := len(s.alerts) - limit
	result := make([]map[string]interface{}, limit)
	copy(result, s.alerts[start:])
	return result
}

// AlertCount returns the number of alerts held.
func (s *Store) AlertCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.alerts)
}

// GetRules returns all rules, defaulting to the built-ins when none were loaded.
func (s *Store) GetRules() []map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rules) == 0 {
		s.rules = RulesToMaps(detection.BuiltinRules())
	}
	result := make([]map[string]interface{}, len(s.rules))
	copy(result, s.rules)
	return result
}

// GetAnalyses returns all analyses.
func (s *Store) GetAnalyses() []map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]map[string]interface{}, len(s.analyses))
	copy(result, s.analyses)
	return result
}

// GetStats returns dashboard statistics.
func (s *Store) GetStats() map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()

	bySeverity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	byType := map[string]int{}
	for _, a := range s.alerts {
		if sev, ok := a["severity"].(string); ok {
			if _, exists := bySeverity[sev]; exists {
				bySeverity[sev]++
			}
		}
		if atype, ok := a["type"].(string); ok && atype != "" {
			byType[atype]++
		} else {
			byType["unknown"]++
		}
	}
	return map[string]interface{}{
		"total_alerts":   len(s.alerts),
		"by_severity":    bySeverity,
		"by_type":        byType,
		"total_analyses": len(s.analyses),
	}
}

// NewRouter creates the API router. All endpoints are read-only (GET/HEAD).
// No CORS headers are sent: the dashboard is same-origin, and allowing any
// origin would let arbitrary web pages read alert data from a local server.
func NewRouter(store *Store) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(DashboardHTML))
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]interface{}{"status": "ok", "service": "aegis", "version": Version})
	})

	mux.HandleFunc("/api/alerts", func(w http.ResponseWriter, r *http.Request) {
		store.refresh()
		limit := 50
		if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
			limit = l
		}
		writeJSON(w, map[string]interface{}{"alerts": store.GetAlerts(limit), "count": store.AlertCount()})
	})

	mux.HandleFunc("/api/rules", func(w http.ResponseWriter, r *http.Request) {
		rules := store.GetRules()
		writeJSON(w, map[string]interface{}{"rules": rules, "count": len(rules)})
	})

	mux.HandleFunc("/api/analyses", func(w http.ResponseWriter, r *http.Request) {
		store.refresh()
		analyses := store.GetAnalyses()
		writeJSON(w, map[string]interface{}{"analyses": analyses, "count": len(analyses)})
	})

	mux.HandleFunc("/api/stats", func(w http.ResponseWriter, r *http.Request) {
		store.refresh()
		writeJSON(w, store.GetStats())
	})

	return readOnly(mux)
}

func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data) // client went away; nothing to report
}

func readOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// StartServer starts the web dashboard server.
func StartServer(addr string, store *Store) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           NewRouter(store),
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Fprintf(os.Stderr, "Aegis web dashboard: http://%s\n", addr)
	return srv.ListenAndServe()
}
