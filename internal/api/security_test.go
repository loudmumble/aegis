package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestDashboardUsesEscaping(t *testing.T) {
	if !strings.Contains(DashboardHTML, "function esc(") {
		t.Error("expected DashboardHTML to define HTML escaping helper esc()")
	}
	if !strings.Contains(DashboardHTML, "esc(a.description") {
		t.Error("expected alert description to be escaped before innerHTML insertion")
	}
}

func TestSecurityHeaders(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing X-Content-Type-Options: nosniff")
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("missing X-Frame-Options: DENY")
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("missing CSP header")
	}
}

func TestBearerTokenAuth(t *testing.T) {
	t.Setenv("AEGIS_API_TOKEN", "super-secret-token")
	store := newTestStore()
	router := NewRouter(store)

	// /health remains accessible
	reqHealth := httptest.NewRequest(http.MethodGet, "/health", nil)
	wHealth := httptest.NewRecorder()
	router.ServeHTTP(wHealth, reqHealth)
	if wHealth.Code != http.StatusOK {
		t.Errorf("expected /health 200, got %d", wHealth.Code)
	}

	// /api/alerts without token -> 401
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/alerts", nil)
	wUnauth := httptest.NewRecorder()
	router.ServeHTTP(wUnauth, reqUnauth)
	if wUnauth.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 without token, got %d", wUnauth.Code)
	}

	// /api/alerts with wrong token -> 401
	reqBad := httptest.NewRequest(http.MethodGet, "/api/alerts", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong")
	wBad := httptest.NewRecorder()
	router.ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 with wrong token, got %d", wBad.Code)
	}

	// /api/alerts with valid token -> 200
	reqOK := httptest.NewRequest(http.MethodGet, "/api/alerts", nil)
	reqOK.Header.Set("Authorization", "Bearer super-secret-token")
	wOK := httptest.NewRecorder()
	router.ServeHTTP(wOK, reqOK)
	if wOK.Code != http.StatusOK {
		t.Errorf("expected 200 with valid token, got %d", wOK.Code)
	}
}

func TestConcurrentAlertsAPIRaceFree(t *testing.T) {
	store := newTestStore()
	router := NewRouter(store)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			store.PushAlert(map[string]interface{}{"severity": "high", "title": "test"})
		}()
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/alerts?limit=10", nil)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Errorf("unexpected status %d", w.Code)
			}
		}()
	}
	wg.Wait()
}
