package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeECSAndCEFAlertLines(t *testing.T) {
	ecsLine := `{"@timestamp":"2026-12-05T00:00:00Z","ecs":{"version":"8.11.0"},"rule":{"name":"ECS Agent Rule","description":"desc"},"network":{"flow":"10.0.0.1:1->10.0.0.2:443"},"aegis":{"severity":"critical","evidence":["ev1"]}}`
	item, ok := normalizeAlertLine(ecsLine)
	if !ok {
		t.Fatal("expected ECS line to parse")
	}
	if item["title"] != "ECS Agent Rule" || item["severity"] != "critical" || item["flow"] != "10.0.0.1:1->10.0.0.2:443" {
		t.Errorf("unexpected normalized ECS alert: %#v", item)
	}

	cefLine := `CEF:0|Aegis|BehavioralIDS|0.3.0|AEGIS-1|CEF\|Title|8|externalId=AEGIS-1 msg=detected`
	cefItem, ok := normalizeAlertLine(cefLine)
	if !ok {
		t.Fatal("expected CEF line to parse")
	}
	if cefItem["title"] != "CEF|Title" || cefItem["severity"] != "high" {
		t.Errorf("unexpected normalized CEF alert: %#v", cefItem)
	}
}

func TestPostAndLoadAnalyses(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)

	body := bytes.NewBufferString(`{"target":"capture.pcap","status":"completed","flows_extracted":3,"total_packets":420,"alerts_generated":1}`)
	req := httptest.NewRequest(http.MethodPost, "/api/analyses", body)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /api/analyses, got %d", w.Code)
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/api/analyses", nil)
	wGet := httptest.NewRecorder()
	router.ServeHTTP(wGet, reqGet)
	var resp map[string]interface{}
	_ = json.NewDecoder(wGet.Body).Decode(&resp)
	if resp["count"].(float64) != 1 {
		t.Errorf("expected count=1, got %v", resp["count"])
	}

	// Verify LoadAnalysesFromJSONL
	dir := t.TempDir()
	aPath := filepath.Join(dir, "analyses.jsonl")
	_ = os.WriteFile(aPath, []byte(`{"target":"file.pcap","status":"completed","flows_extracted":1}`+"\n"), 0o600)
	store2 := newTestStore()
	if err := store2.LoadAnalysesFromJSONL(aPath); err != nil {
		t.Fatalf("LoadAnalysesFromJSONL failed: %v", err)
	}
	if len(store2.GetAnalyses()) != 1 {
		t.Errorf("expected 1 loaded analysis, got %d", len(store2.GetAnalyses()))
	}
}

func TestDashboardInteractiveControlsPresent(t *testing.T) {
	for _, want := range []string{"authBar", "saveTokenBtn", "alertSearch", "ruleSearch", "exportJsonBtn", "connStatus", "connectSSE"} {
		if !strings.Contains(DashboardHTML, want) {
			t.Errorf("expected %q in DashboardHTML", want)
		}
	}
}
