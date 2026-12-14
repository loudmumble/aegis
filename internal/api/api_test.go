package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/version"
)

func newTestStore() *Store {
	return &Store{}
}

func TestStoreInit(t *testing.T) {
	store := newTestStore()
	if len(store.alerts) != 0 {
		t.Error("expected 0 alerts initially")
	}
}

func TestPushAlert(t *testing.T) {
	store := newTestStore()
	store.PushAlert(map[string]interface{}{"severity": "high", "type": "test"})
	if len(store.alerts) != 1 {
		t.Errorf("expected 1 alert, got %d", len(store.alerts))
	}
}

func TestPushAnalysis(t *testing.T) {
	store := newTestStore()
	store.PushAnalysis(map[string]interface{}{"target": "test"})
	if len(store.analyses) != 1 {
		t.Errorf("expected 1 analysis, got %d", len(store.analyses))
	}
}

func TestLoadRules(t *testing.T) {
	store := newTestStore()
	rules := []map[string]interface{}{
		{"id": "TEST-001", "name": "Test Rule"},
	}
	store.LoadRules(rules)
	if len(store.rules) != 1 {
		t.Errorf("expected 1 rule, got %d", len(store.rules))
	}
}

func TestGetAlertsLimit(t *testing.T) {
	store := newTestStore()
	for i := 0; i < 10; i++ {
		store.PushAlert(map[string]interface{}{"severity": "low"})
	}
	alerts := store.GetAlerts(5)
	if len(alerts) != 5 {
		t.Errorf("expected 5 alerts, got %d", len(alerts))
	}
}

func TestGetAlertsNoLimit(t *testing.T) {
	store := newTestStore()
	for i := 0; i < 3; i++ {
		store.PushAlert(map[string]interface{}{"severity": "low"})
	}
	alerts := store.GetAlerts(0)
	if len(alerts) != 3 {
		t.Errorf("expected 3 alerts, got %d", len(alerts))
	}
}

func TestGetRulesLazyLoad(t *testing.T) {
	store := newTestStore()
	rules := store.GetRules()
	if len(rules) != 9 {
		t.Errorf("expected 9 builtin rules, got %d", len(rules))
	}
}

func TestGetAnalyses(t *testing.T) {
	store := newTestStore()
	store.PushAnalysis(map[string]interface{}{"target": "test"})
	analyses := store.GetAnalyses()
	if len(analyses) != 1 {
		t.Errorf("expected 1 analysis, got %d", len(analyses))
	}
}

func TestGetStats(t *testing.T) {
	store := newTestStore()
	store.PushAlert(map[string]interface{}{"severity": "high", "type": "test"})
	store.PushAlert(map[string]interface{}{"severity": "critical"})

	stats := store.GetStats()
	if stats["total_alerts"] != 2 {
		t.Errorf("expected 2 total alerts, got %v", stats["total_alerts"])
	}
	bySev := stats["by_severity"].(map[string]int)
	if bySev["high"] != 1 {
		t.Errorf("expected 1 high alert, got %d", bySev["high"])
	}
	if bySev["critical"] != 1 {
		t.Errorf("expected 1 critical alert, got %d", bySev["critical"])
	}
}

func TestGetStatsEmpty(t *testing.T) {
	store := newTestStore()
	stats := store.GetStats()
	if stats["total_alerts"] != 0 {
		t.Errorf("expected 0 total alerts, got %v", stats["total_alerts"])
	}
}

func TestHealthEndpoint(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)
	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("expected 200, got %d", w.Code)
	}
	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	if body["status"] != "ok" {
		t.Error("expected status ok")
	}
	if body["service"] != "aegis" {
		t.Error("expected service aegis")
	}
}

func TestAlertsEndpoint(t *testing.T) {
	store := newTestStore()
	store.PushAlert(map[string]interface{}{"severity": "high"})

	router := NewRouter(store)
	req := httptest.NewRequest("GET", "/api/alerts", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("expected 200, got %d", w.Code)
	}
	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	alerts := body["alerts"].([]interface{})
	if len(alerts) != 1 {
		t.Errorf("expected 1 alert, got %d", len(alerts))
	}
}

func TestAlertsEndpointLimit(t *testing.T) {
	store := newTestStore()
	for i := 0; i < 10; i++ {
		store.PushAlert(map[string]interface{}{"severity": "low"})
	}

	router := NewRouter(store)
	req := httptest.NewRequest("GET", "/api/alerts?limit=3", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	alerts := body["alerts"].([]interface{})
	if len(alerts) != 3 {
		t.Errorf("expected 3 alerts with limit, got %d", len(alerts))
	}
}

func TestRulesEndpoint(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)
	req := httptest.NewRequest("GET", "/api/rules", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("expected 200, got %d", w.Code)
	}
	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	rules := body["rules"].([]interface{})
	if len(rules) != 9 {
		t.Errorf("expected 9 rules, got %d", len(rules))
	}
}

func TestAnalysesEndpoint(t *testing.T) {
	store := newTestStore()
	store.PushAnalysis(map[string]interface{}{"target": "test"})

	router := NewRouter(store)
	req := httptest.NewRequest("GET", "/api/analyses", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	analyses := body["analyses"].([]interface{})
	if len(analyses) != 1 {
		t.Errorf("expected 1 analysis, got %d", len(analyses))
	}
}

func TestStatsEndpoint(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)
	req := httptest.NewRequest("GET", "/api/stats", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	var body map[string]interface{}
	json.NewDecoder(w.Body).Decode(&body)
	if body["total_alerts"].(float64) != 0 {
		t.Error("expected 0 total alerts")
	}
}

func TestDashboardEndpoint(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)
	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("expected HTML content type, got %s", ct)
	}
}

func TestNoWildcardCORS(t *testing.T) {
	router := NewRouter(newTestStore())
	req := httptest.NewRequest("GET", "/api/alerts", nil)
	req.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("API must not grant cross-origin read access to alert data")
	}
}

func Test404(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)
	req := httptest.NewRequest("GET", "/nonexistent", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != 404 {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

func TestVersion(t *testing.T) {
	if Version != version.Version {
		t.Errorf("API version %s differs from release version %s", Version, version.Version)
	}
}

func TestDashboardHTMLNotEmpty(t *testing.T) {
	if len(DashboardHTML) < 100 {
		t.Error("expected non-trivial dashboard HTML")
	}
}

func TestMultipleStoreOperations(t *testing.T) {
	store := newTestStore()
	store.PushAlert(map[string]interface{}{"severity": "high"})
	store.PushAlert(map[string]interface{}{"severity": "critical"})
	store.PushAnalysis(map[string]interface{}{"target": "t1"})

	if len(store.GetAlerts(10)) != 2 {
		t.Error("expected 2 alerts")
	}
	if len(store.GetAnalyses()) != 1 {
		t.Error("expected 1 analysis")
	}
	stats := store.GetStats()
	if stats["total_alerts"] != 2 {
		t.Error("expected 2 total in stats")
	}
}

func TestStoreByType(t *testing.T) {
	store := newTestStore()
	store.PushAlert(map[string]interface{}{"severity": "high", "type": "cadence"})
	store.PushAlert(map[string]interface{}{"severity": "medium", "type": "cadence"})
	store.PushAlert(map[string]interface{}{"severity": "low", "type": "rule"})

	stats := store.GetStats()
	byType := stats["by_type"].(map[string]int)
	if byType["cadence"] != 2 {
		t.Errorf("expected 2 cadence alerts, got %d", byType["cadence"])
	}
	if byType["rule"] != 1 {
		t.Errorf("expected 1 rule alert, got %d", byType["rule"])
	}
}

func TestReadOnlyMethods(t *testing.T) {
	router := NewRouter(newTestStore())
	for _, m := range []string{"POST", "PUT", "DELETE", "OPTIONS"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(m, "/api/alerts", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: expected 405, got %d", m, w.Code)
		}
	}
}

func TestStoreReadsJSONLFiles(t *testing.T) {
	dir := t.TempDir()
	alerts := filepath.Join(dir, "alerts.jsonl")
	analyses := filepath.Join(dir, "analyses.jsonl")
	os.WriteFile(alerts, []byte(`{"severity":"high","type":"agent","title":"a"}
not json
{"severity":"critical","type":"mixed","title":"b"}
`), 0o644)
	os.WriteFile(analyses, []byte(`{"source":"x.pcap","alerts_generated":2}
`), 0o644)
	store := &Store{AlertsPath: alerts, AnalysesPath: analyses}
	router := NewRouter(store)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("GET", "/api/stats", nil))
	var stats map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &stats)
	if stats["total_alerts"].(float64) != 2 || stats["total_analyses"].(float64) != 1 {
		t.Fatalf("unexpected stats: %v", stats)
	}
	bt := stats["by_type"].(map[string]interface{})
	if bt["agent"].(float64) != 1 || bt["mixed"].(float64) != 1 {
		t.Errorf("by_type should use the alert type field: %v", bt)
	}

	// New lines appended by another process show up on the next request.
	f, _ := os.OpenFile(alerts, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`{"severity":"low","type":"agent","title":"c"}` + "\n")
	f.Close()
	w = httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("GET", "/api/alerts?limit=1", nil))
	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	list := resp["alerts"].([]interface{})
	if resp["count"].(float64) != 3 || len(list) != 1 || list[0].(map[string]interface{})["title"] != "c" {
		t.Errorf("expected the newest alert, got %v", resp)
	}
}

func TestStoreMissingFilesAreEmpty(t *testing.T) {
	store := &Store{AlertsPath: filepath.Join(t.TempDir(), "none.jsonl")}
	store.refresh()
	if store.AlertCount() != 0 {
		t.Error("expected no alerts")
	}
}

func TestDashboardEscapesHTML(t *testing.T) {
	if !strings.Contains(DashboardHTML, "function esc(") {
		t.Error("dashboard must escape values before inserting them as HTML")
	}
}
