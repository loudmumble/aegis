// Package api provides the REST API and web dashboard for Aegis.
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"

	"github.com/loudmumble/aegis/internal/detection"
)

// Version is the current Aegis version.
const Version = "0.3.0b1"

// Store holds in-memory state for the web dashboard.
type Store struct {
	mu       sync.RWMutex
	alerts   []map[string]interface{}
	rules    []map[string]interface{}
	analyses []map[string]interface{}
}

// GlobalStore is the shared store for the web API.
var GlobalStore = &Store{}

// PushAlert adds an alert to the store.
func (s *Store) PushAlert(alert map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, alert)
}

// PushAnalysis adds an analysis result to the store.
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

// GetAlerts returns recent alerts.
func (s *Store) GetAlerts(limit int) []map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.alerts) {
		limit = len(s.alerts)
	}
	start := len(s.alerts) - limit
	if start < 0 {
		start = 0
	}
	result := make([]map[string]interface{}, len(s.alerts[start:]))
	copy(result, s.alerts[start:])
	return result
}

// GetRules returns all rules, lazily loading builtins.
func (s *Store) GetRules() []map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rules) == 0 {
		// Load builtins
		for _, r := range detection.BuiltinRules() {
			s.rules = append(s.rules, map[string]interface{}{
				"id":          r.ID,
				"name":        r.Name,
				"description": r.Description,
				"severity":    r.Severity,
				"tags":        r.Tags,
				"enabled":     r.Enabled,
			})
		}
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
		if atype, ok := a["type"].(string); ok {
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

// NewRouter creates the API router.
func NewRouter(store *Store) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(DashboardHTML))
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]interface{}{
			"status":  "ok",
			"service": "aegis",
			"version": Version,
		})
	})

	mux.HandleFunc("/api/alerts", func(w http.ResponseWriter, r *http.Request) {
		limitStr := r.URL.Query().Get("limit")
		limit := 50
		if limitStr != "" {
			if l, err := strconv.Atoi(limitStr); err == nil {
				limit = l
			}
		}
		alerts := store.GetAlerts(limit)
		writeJSON(w, map[string]interface{}{
			"alerts": alerts,
			"count":  len(store.alerts),
		})
	})

	mux.HandleFunc("/api/rules", func(w http.ResponseWriter, r *http.Request) {
		rules := store.GetRules()
		writeJSON(w, map[string]interface{}{
			"rules": rules,
			"count": len(rules),
		})
	})

	mux.HandleFunc("/api/analyses", func(w http.ResponseWriter, r *http.Request) {
		analyses := store.GetAnalyses()
		writeJSON(w, map[string]interface{}{
			"analyses": analyses,
			"count":    len(analyses),
		})
	})

	mux.HandleFunc("/api/stats", func(w http.ResponseWriter, r *http.Request) {
		stats := store.GetStats()
		writeJSON(w, stats)
	})

	// CORS middleware
	return corsMiddleware(mux)
}

func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// StartServer starts the web dashboard server.
func StartServer(addr string, store *Store) error {
	router := NewRouter(store)
	fmt.Printf("Aegis web dashboard: http://%s\n", addr)
	return http.ListenAndServe(addr, router)
}
