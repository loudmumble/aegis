package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrometheusMetricsEndpoint(t *testing.T) {
	store := newTestStore()
	store.PushAlert(map[string]interface{}{"severity": "critical", "title": "Exfil"})
	store.PushAlert(map[string]interface{}{"severity": "high", "title": "C2"})
	store.PushAnalysis(map[string]interface{}{"target": "test.pcap"})

	router := NewRouter(store)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`aegis_alerts_total{severity="critical"} 1`,
		`aegis_alerts_total{severity="high"} 1`,
		`aegis_analyses_total 1`,
		`aegis_rules_loaded 10`,
		`aegis_uptime_seconds`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected %q in /metrics output, got:\n%s", want, body)
		}
	}
}

func TestJSONLTailerAndSSEBroadcast(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "alerts.jsonl")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	store := newTestStore()
	ch, unsub := store.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store.StartJSONLTailer(ctx, logPath, 25*time.Millisecond)

	// Append a new alert line after tailer starts
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"alert_id":"AEGIS-TAIL-1","title":"Live Tail Alert","severity":"high"}` + "\n")
	_ = f.Close()

	select {
	case alert := <-ch:
		if alert["title"] != "Live Tail Alert" {
			t.Errorf("unexpected tailed alert: %v", alert)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for JSONL tailer to broadcast alert")
	}

	if store.AlertCount() != 1 {
		t.Errorf("expected store AlertCount=1, got %d", store.AlertCount())
	}
}
