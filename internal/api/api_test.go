package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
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
	if len(rules) != 10 {
		t.Errorf("expected 10 builtin rules, got %d", len(rules))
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
	if len(rules) != 10 {
		t.Errorf("expected 10 rules, got %d", len(rules))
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

func TestCORSHeaders(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)

	// Allowed localhost origin is reflected (never wildcard "*")
	req := httptest.NewRequest("GET", "/health", nil)
	req.Header.Set("Origin", "http://localhost:8080")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:8080" {
		t.Errorf("expected allowed localhost CORS header, got %q", got)
	}
	if w.Header().Get("Content-Security-Policy") == "" {
		t.Error("expected Content-Security-Policy header")
	}

	// Untrusted origin must NOT receive CORS header
	reqEvil := httptest.NewRequest("GET", "/health", nil)
	reqEvil.Header.Set("Origin", "https://evil.example")
	wEvil := httptest.NewRecorder()
	router.ServeHTTP(wEvil, reqEvil)
	if got := wEvil.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("expected empty CORS header for untrusted origin, got %q", got)
	}
}

func TestCORSPreflight(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)
	req := httptest.NewRequest("OPTIONS", "/api/alerts", nil)
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("expected 200 for allowed OPTIONS, got %d", w.Code)
	}

	reqEvil := httptest.NewRequest("OPTIONS", "/api/alerts", nil)
	reqEvil.Header.Set("Origin", "https://evil.example")
	wEvil := httptest.NewRecorder()
	router.ServeHTTP(wEvil, reqEvil)
	if wEvil.Code != 403 {
		t.Errorf("expected 403 for untrusted OPTIONS, got %d", wEvil.Code)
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
	if Version != "0.3.0" {
		t.Errorf("expected version 0.3.0, got %s", Version)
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

func TestHTTPMethods(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)

	req := httptest.NewRequest("POST", "/health", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != 405 {
		t.Errorf("expected 405 for POST /health, got %d", w.Code)
	}
}
