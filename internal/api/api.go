// Package api provides the REST API and web dashboard for Aegis.
package api

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/aegis/internal/detection"
)

// Version is the current Aegis version.
const Version = "0.3.0"

const (
	maxStoredAlerts   = 10000
	maxStoredAnalyses = 5000
)

// Store holds in-memory state for the web dashboard and SSE subscribers.
type Store struct {
	mu          sync.RWMutex
	alerts      []map[string]interface{}
	rules       []map[string]interface{}
	analyses    []map[string]interface{}
	startTime   time.Time
	subMu       sync.Mutex
	subscribers map[chan map[string]interface{}]struct{}
}

// GlobalStore is the shared store for the web API.
var GlobalStore = &Store{startTime: time.Now()}

// PushAlert adds an alert to the store, evicting oldest entries beyond maxStoredAlerts,
// and broadcasts to active SSE subscribers.
func (s *Store) PushAlert(alert map[string]interface{}) {
	s.mu.Lock()
	if s.startTime.IsZero() {
		s.startTime = time.Now()
	}
	s.alerts = append(s.alerts, alert)
	if len(s.alerts) > maxStoredAlerts {
		s.alerts = s.alerts[len(s.alerts)-maxStoredAlerts:]
	}
	s.mu.Unlock()

	s.subMu.Lock()
	for ch := range s.subscribers {
		select {
		case ch <- alert:
		default:
		}
	}
	s.subMu.Unlock()
}

// Subscribe registers an SSE alert subscriber and returns its channel and unsubscribe func.
func (s *Store) Subscribe() (chan map[string]interface{}, func()) {
	ch := make(chan map[string]interface{}, 32)
	s.subMu.Lock()
	if s.subscribers == nil {
		s.subscribers = make(map[chan map[string]interface{}]struct{})
	}
	s.subscribers[ch] = struct{}{}
	s.subMu.Unlock()

	unsub := func() {
		s.subMu.Lock()
		delete(s.subscribers, ch)
		s.subMu.Unlock()
	}
	return ch, unsub
}

func splitCEFFields(line string) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && i+1 < len(line) && (line[i+1] == '|' || line[i+1] == '\\') {
			escaped = true
			continue
		}
		if ch == '|' && len(parts) < 7 {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	parts = append(parts, cur.String())
	return parts
}

// normalizeAlertLine parses a JSONL, ECS 8.11 JSON, or CEF line into the unified dashboard alert schema.
func normalizeAlertLine(line string) (map[string]interface{}, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, false
	}
	if strings.HasPrefix(line, "CEF:") {
		parts := splitCEFFields(line)
		if len(parts) < 8 {
			return nil, false
		}
		sevMap := map[string]string{"10": "critical", "9": "critical", "8": "high", "7": "high", "6": "medium", "5": "medium", "4": "low", "3": "low"}
		sev := sevMap[strings.TrimSpace(parts[6])]
		if sev == "" {
			sev = "low"
		}
		title := parts[5]
		return map[string]interface{}{
			"alert_id":    parts[4],
			"title":       title,
			"type":        title,
			"severity":    sev,
			"description": parts[7],
			"timestamp":   time.Now().UTC().Format(time.RFC3339),
		}, true
	}

	var item map[string]interface{}
	if err := json.Unmarshal([]byte(line), &item); err != nil {
		return nil, false
	}
	// Normalize ECS 8.11 format if "@timestamp" and "ecs" are present
	if _, isECS := item["ecs"]; isECS {
		if ts, ok := item["@timestamp"].(string); ok && item["timestamp"] == nil {
			item["timestamp"] = ts
		}
		if ruleObj, ok := item["rule"].(map[string]interface{}); ok {
			if name, ok := ruleObj["name"].(string); ok && name != "" {
				item["title"] = name
				item["type"] = name
			}
			if desc, ok := ruleObj["description"].(string); ok && desc != "" {
				item["description"] = desc
			}
		}
		if netObj, ok := item["network"].(map[string]interface{}); ok {
			if fl, ok := netObj["flow"].(string); ok && fl != "" {
				item["flow"] = fl
			}
		}
		if aegisObj, ok := item["aegis"].(map[string]interface{}); ok {
			if sev, ok := aegisObj["severity"].(string); ok && sev != "" {
				item["severity"] = sev
			}
			if ev, ok := aegisObj["evidence"]; ok {
				item["evidence"] = ev
			}
		}
	}
	if _, hasType := item["type"]; !hasType {
		if title, ok := item["title"].(string); ok && title != "" {
			item["type"] = title
		}
	}
	return item, true
}

// StartJSONLTailer incrementally tails path for newly appended alert lines (JSONL/ECS/CEF) until ctx is cancelled.
func (s *Store) StartJSONLTailer(ctx context.Context, path string, interval time.Duration) {
	if path == "" {
		return
	}
	if interval <= 0 {
		interval = time.Second
	}
	var offset int64
	if info, err := os.Stat(path); err == nil {
		offset = info.Size()
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				info, err := os.Stat(path)
				if err != nil {
					continue
				}
				if info.Size() < offset {
					offset = 0 // file rotated or truncated
				}
				if info.Size() == offset {
					continue
				}
				f, err := os.Open(path)
				if err != nil {
					continue
				}
				if _, err := f.Seek(offset, io.SeekStart); err == nil {
					scanner := bufio.NewScanner(f)
					scanner.Buffer(make([]byte, 0, 256*1024), 1024*1024)
					for scanner.Scan() {
						if item, ok := normalizeAlertLine(scanner.Text()); ok {
							s.PushAlert(item)
						}
					}
					if newPos, err := f.Seek(0, io.SeekCurrent); err == nil {
						offset = newPos
					}
				}
				_ = f.Close()
			}
		}
	}()
}

// LoadAnalysesFromJSONL reads persisted analysis summaries from analyses.jsonl into the store.
func (s *Store) LoadAnalysesFromJSONL(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 256*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item map[string]interface{}
		if err := json.Unmarshal([]byte(line), &item); err == nil {
			s.PushAnalysis(item)
		}
	}
	return scanner.Err()
}

// StartAnalysesTailer incrementally tails analyses.jsonl for new analysis summaries.
func (s *Store) StartAnalysesTailer(ctx context.Context, path string, interval time.Duration) {
	if path == "" {
		return
	}
	if interval <= 0 {
		interval = time.Second
	}
	var offset int64
	if info, err := os.Stat(path); err == nil {
		offset = info.Size()
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				info, err := os.Stat(path)
				if err != nil {
					continue
				}
				if info.Size() < offset {
					offset = 0
				}
				if info.Size() == offset {
					continue
				}
				f, err := os.Open(path)
				if err != nil {
					continue
				}
				if _, err := f.Seek(offset, io.SeekStart); err == nil {
					scanner := bufio.NewScanner(f)
					scanner.Buffer(make([]byte, 0, 256*1024), 1024*1024)
					for scanner.Scan() {
						line := strings.TrimSpace(scanner.Text())
						if line == "" {
							continue
						}
						var item map[string]interface{}
						if err := json.Unmarshal([]byte(line), &item); err == nil {
							s.PushAnalysis(item)
						}
					}
					if newPos, err := f.Seek(0, io.SeekCurrent); err == nil {
						offset = newPos
					}
				}
				_ = f.Close()
			}
		}
	}()
}

// PushAnalysis adds an analysis result to the store, evicting oldest entries beyond maxStoredAnalyses.
func (s *Store) PushAnalysis(analysis map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.analyses = append(s.analyses, analysis)
	if len(s.analyses) > maxStoredAnalyses {
		s.analyses = s.analyses[len(s.analyses)-maxStoredAnalyses:]
	}
}

// AlertCount returns the total number of stored alerts safely.
func (s *Store) AlertCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.alerts)
}

// LoadRules replaces rules in the store.
func (s *Store) LoadRules(rules []map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = rules
}

// LoadRulesFromEngine populates the store from a RuleEngine (built-in + custom).
func (s *Store) LoadRulesFromEngine(rulesDir string, builtinEnabled bool) {
	engine := detection.NewRuleEngine(rulesDir, builtinEnabled)
	loaded := make([]map[string]interface{}, 0, len(engine.Rules))
	for _, r := range engine.Rules {
		loaded = append(loaded, map[string]interface{}{
			"id":          r.ID,
			"name":        r.Name,
			"description": r.Description,
			"severity":    r.Severity,
			"tags":        r.Tags,
			"enabled":     r.Enabled,
		})
	}
	s.LoadRules(loaded)
}

// LoadAlertsFromJSONL reads persisted alerts from an alerts.jsonl file into the store.
func (s *Store) LoadAlertsFromJSONL(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 256*1024), 1024*1024)
	for scanner.Scan() {
		if item, ok := normalizeAlertLine(scanner.Text()); ok {
			s.PushAlert(item)
		}
	}
	return scanner.Err()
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
		if atype, ok := a["type"].(string); ok && atype != "" {
			byType[atype]++
		} else if title, ok := a["title"].(string); ok && title != "" {
			byType[title]++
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

// NewRouter creates the API router with security headers, strict local CORS,
// method enforcement, and optional AEGIS_API_TOKEN bearer authentication.
func NewRouter(store *Store) http.Handler {
	mux := http.NewServeMux()
	apiToken := os.Getenv("AEGIS_API_TOKEN")

	requireAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if apiToken == "" {
			return true
		}
		auth := r.Header.Get("Authorization")
		expected := "Bearer " + apiToken
		if subtle.ConstantTimeCompare([]byte(auth), []byte(expected)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(DashboardHTML))
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, map[string]interface{}{
			"status":  "ok",
			"service": "aegis",
			"version": Version,
		})
	})

	mux.HandleFunc("/api/alerts", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r) {
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			var payload map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
				return
			}
			store.PushAlert(payload)
			w.WriteHeader(http.StatusCreated)
			writeJSON(w, map[string]interface{}{"status": "accepted"})
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		limitStr := r.URL.Query().Get("limit")
		limit := 50
		if limitStr != "" {
			if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
				limit = l
			}
		}
		alerts := store.GetAlerts(limit)
		count := store.AlertCount()
		writeJSON(w, map[string]interface{}{
			"alerts": alerts,
			"count":  count,
		})
	})

	mux.HandleFunc("/api/rules", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rules := store.GetRules()
		writeJSON(w, map[string]interface{}{
			"rules": rules,
			"count": len(rules),
		})
	})

	mux.HandleFunc("/api/analyses", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r) {
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			var payload map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
				return
			}
			store.PushAnalysis(payload)
			w.WriteHeader(http.StatusCreated)
			writeJSON(w, map[string]interface{}{"status": "accepted"})
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		analyses := store.GetAnalyses()
		writeJSON(w, map[string]interface{}{
			"analyses": analyses,
			"count":    len(analyses),
		})
	})

	mux.HandleFunc("/api/stats", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		stats := store.GetStats()
		writeJSON(w, stats)
	})

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		stats := store.GetStats()
		bySev, _ := stats["by_severity"].(map[string]int)
		rulesCount := len(store.GetRules())
		store.mu.RLock()
		start := store.startTime
		store.mu.RUnlock()
		if start.IsZero() {
			start = time.Now()
		}
		uptime := time.Since(start).Seconds()

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintf(w, "# HELP aegis_alerts_total Total alerts by severity.\n")
		fmt.Fprintf(w, "# TYPE aegis_alerts_total counter\n")
		for _, sev := range []string{"critical", "high", "medium", "low"} {
			fmt.Fprintf(w, "aegis_alerts_total{severity=%q} %d\n", sev, bySev[sev])
		}
		fmt.Fprintf(w, "# HELP aegis_analyses_total Total analyses recorded.\n")
		fmt.Fprintf(w, "# TYPE aegis_analyses_total counter\n")
		fmt.Fprintf(w, "aegis_analyses_total %d\n", stats["total_analyses"])
		fmt.Fprintf(w, "# HELP aegis_rules_loaded Number of loaded detection rules.\n")
		fmt.Fprintf(w, "# TYPE aegis_rules_loaded gauge\n")
		fmt.Fprintf(w, "aegis_rules_loaded %d\n", rulesCount)
		fmt.Fprintf(w, "# HELP aegis_uptime_seconds Web dashboard uptime in seconds.\n")
		fmt.Fprintf(w, "# TYPE aegis_uptime_seconds gauge\n")
		fmt.Fprintf(w, "aegis_uptime_seconds %.2f\n", uptime)
	})

	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch, unsub := store.Subscribe()
		defer unsub()

		_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"service\":\"aegis\",\"version\":%q}\n\n", Version)
		flusher.Flush()

		keepalive := time.NewTicker(15 * time.Second)
		defer keepalive.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case alert := <-ch:
				payload, err := json.Marshal(alert)
				if err == nil {
					_, _ = fmt.Fprintf(w, "event: alert\ndata: %s\n\n", payload)
					flusher.Flush()
				}
			case <-keepalive.C:
				_, _ = fmt.Fprint(w, ": keepalive\n\n")
				flusher.Flush()
			}
		}
	})

	return securityMiddleware(mux)
}

func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}

func isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	for _, prefix := range []string{
		"http://127.0.0.1",
		"http://localhost",
		"https://127.0.0.1",
		"https://localhost",
	} {
		if origin == prefix || strings.HasPrefix(origin, prefix+":") {
			return true
		}
	}
	return false
}

func securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'")

		origin := r.Header.Get("Origin")
		if isAllowedOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !isAllowedOrigin(origin) {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// StartServer starts the web dashboard server with explicit HTTP timeouts.
func StartServer(addr string, store *Store) error {
	router := NewRouter(store)
	srv := &http.Server{
		Addr:              addr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv.ListenAndServe()
}
