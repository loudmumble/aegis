package fleet

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/loudmumble/mtls-core/certgen"
	"github.com/loudmumble/mtls-core/mtls"
)

func newMTLSServer(t *testing.T, handler http.Handler, tlsCfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestWorkerDarkwardenEnrollMTLSRegisterHeartbeatAndPolicyEval(t *testing.T) {
	t.Setenv("AEGIS_TLS_CERT", "")
	t.Setenv("AEGIS_TLS_KEY", "")
	t.Setenv("AEGIS_TLS_CA", "")
	t.Setenv("FLEET_TLS_CERT", "")
	t.Setenv("FLEET_TLS_KEY", "")
	t.Setenv("FLEET_TLS_CA", "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	ca, err := certgen.NewCA("fleet-test-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}

	dwCertPEM, dwKeyPEM, err := ca.Issue("darkwarden", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dwPair, err := tls.X509KeyPair(dwCertPEM, dwKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	spiffe, _ := url.Parse("spiffe://fleet.local/agent/aegis")
	cliCertPEM, cliKeyPEM, err := ca.IssueURI("aegis", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, []*url.URL{spiffe}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dwSrv := newMTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/enroll" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			JoinToken string `json:"join_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.JoinToken != "join-aegis-1" {
			http.Error(w, "invalid join token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(svidResponse{
			Name: "aegis",
			URI:  spiffe.String(),
			Cert: string(cliCertPEM),
			Key:  string(cliKeyPEM),
			CA:   string(caPEM),
		})
	}), &tls.Config{
		Certificates: []tls.Certificate{dwPair},
		MinVersion:   tls.VersionTLS13,
	})

	srvCertPEM, srvKeyPEM, err := ca.Issue("marshald", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvTLS, err := mtls.ServerConfig(srvCertPEM, srvKeyPEM, ca.Pool())
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu              sync.Mutex
		registered      bool
		registeredName  string
		registeredCaps  []map[string]string
		heartbeats      int
		completedOutput string
		failedReason    string
		pendingTasks    = []Task{
			{
				TaskID: "task-aegis-policy-ok",
				Title:  "policy-evaluation",
				Status: "submitted",
				InputData: `{
					"engagement_id": "eng-99",
					"action": "policy-evaluation",
					"target": "10.20.0.15",
					"scope": {
						"enforced": true,
						"allowed_targets": ["10.20.0.0/24"],
						"allow_private_ips": true
					},
					"cadence": {
						"flow": "10.20.0.15:443",
						"classification": "agent",
						"confidence": 0.92,
						"mean_iat_ms": 38.0,
						"cv": 0.15,
						"regularity_score": 0.95,
						"best_model_match": "claude-3.5-sonnet"
					}
				}`,
			},
			{
				TaskID: "task-aegis-out-of-scope",
				Title:  "policy-evaluation",
				Status: "submitted",
				InputData: `{
					"engagement_id": "eng-99",
					"action": "policy-evaluation",
					"target": "192.168.99.9",
					"scope": {
						"enforced": true,
						"allowed_targets": ["10.20.0.0/24"]
					}
				}`,
			},
		}
	)
	doneCh := make(chan struct{}, 1)
	checkDone := func() {
		if completedOutput != "" && failedReason != "" && heartbeats > 0 {
			select {
			case doneCh <- struct{}{}:
			default:
			}
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /agents", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		isReg := registered
		mu.Unlock()
		if isReg {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agents": []map[string]string{{"agent_id": "agent-aegis-1", "name": "aegis"}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"agents": []any{}})
	})
	mux.HandleFunc("POST /agents", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "expected TLS 1.3", http.StatusForbidden)
			return
		}
		if r.Header.Get("Authorization") != "Bearer aegis-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		id, err := mtls.PeerIdentity(r.TLS)
		if err != nil || id.Name != "aegis" {
			http.Error(w, "bad peer identity", http.StatusForbidden)
			return
		}
		var body struct {
			Name         string              `json:"name"`
			Capabilities []map[string]string `json:"capabilities"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		registered = true
		registeredName = body.Name
		registeredCaps = body.Capabilities
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"agent": map[string]string{"agent_id": "agent-aegis-1"}})
	})
	mux.HandleFunc("POST /agents/{id}/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer aegis-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		heartbeats++
		checkDone()
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /tasks", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		out := append([]Task(nil), pendingTasks...)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"tasks": out})
	})
	mux.HandleFunc("POST /tasks/{id}/accept", func(w http.ResponseWriter, r *http.Request) {
		tid := r.PathValue("id")
		mu.Lock()
		rem := pendingTasks[:0]
		for _, t := range pendingTasks {
			if t.TaskID != tid {
				rem = append(rem, t)
			}
		}
		pendingTasks = rem
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /tasks/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			OutputData string `json:"output_data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		completedOutput = req.OutputData
		checkDone()
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /tasks/{id}/fail", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			OutputData string `json:"output_data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		failedReason = req.OutputData
		checkDone()
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	marshaldSrv := newMTLSServer(t, mux, srvTLS)

	dataDir := t.TempDir()
	w := NewWorker(Config{
		MarshaldURL:   marshaldSrv.URL,
		DarkwardenURL: dwSrv.URL,
		JoinToken:     "join-aegis-1",
		TrustCA:       caPEM,
		DataDir:       dataDir,
		APIToken:      "aegis-token",
		PollInterval:  20 * time.Millisecond,
		RequireScope:  true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- w.Run(ctx)
	}()

	select {
	case <-doneCh:
		cancel()
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for aegis fleet worker")
	}
	<-errCh

	mu.Lock()
	defer mu.Unlock()
	if registeredName != "aegis" || len(registeredCaps) < 2 {
		t.Fatalf("unexpected registration: name=%q caps=%+v", registeredName, registeredCaps)
	}
	if heartbeats == 0 {
		t.Fatal("expected heartbeat")
	}

	var parsed struct {
		Unit           string           `json:"unit"`
		RulesEvaluated int              `json:"rules_evaluated"`
		MatchCount     int              `json:"match_count"`
		Findings       []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(completedOutput), &parsed); err != nil {
		t.Fatalf("decode completedOutput: %v", err)
	}
	if parsed.Unit != "aegis" || parsed.RulesEvaluated < 9 || parsed.MatchCount == 0 || len(parsed.Findings) == 0 {
		t.Fatalf("expected real rule matches from Aegis engine, got %+v", parsed)
	}
	if !strings.Contains(failedReason, "outside allowed scope") {
		t.Fatalf("expected out-of-scope rejection reason, got %q", failedReason)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "svid", "cert.pem")); err != nil {
		t.Fatalf("expected persisted SVID: %v", err)
	}
}

func TestWorkerGuardrailVerificationAndScopeChecks(t *testing.T) {
	w := NewWorker(Config{
		MarshaldURL:  "https://marshald.local",
		DataDir:      t.TempDir(),
		RequireScope: true,
	})

	// Positive guardrail verification with in-scope target.
	out, err := w.ProcessTask(context.Background(), Task{
		TaskID: "t-guard-1",
		Title:  "guardrail-verification",
		InputData: `{
			"action": "guardrail-verification",
			"target": "api.internal.test",
			"scope": {"enforced": true, "allowed_targets": ["*.internal.test"]},
			"allowlist": {"domains": ["api.internal.test"]}
		}`,
	})
	if err != nil {
		t.Fatalf("expected guardrail verification to succeed: %v", err)
	}
	var res struct {
		GuardrailStatus   string `json:"guardrail_status"`
		TargetAllowlisted bool   `json:"target_allowlisted"`
		BuiltinRules      int    `json:"builtin_rules"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if res.GuardrailStatus != "verified" || !res.TargetAllowlisted || res.BuiltinRules < 9 {
		t.Fatalf("unexpected guardrail output: %+v", res)
	}

	// Negative: out-of-scope, missing scope, blocked target, metadata IP.
	negInputs := []string{
		`{"target":"10.0.0.5"}`,
		`{"target":"10.0.0.5","scope":{"enforced":true}}`,
		`{"target":"10.0.0.5","scope":{"enforced":true,"allowed_targets":["10.0.0.0/24"],"blocked_targets":["10.0.0.5"]}}`,
		`{"target":"169.254.169.254","scope":{"enforced":true,"allowed_targets":["169.254.0.0/16"]}}`,
	}
	for _, inp := range negInputs {
		if _, err := w.ProcessTask(context.Background(), Task{TaskID: "t-neg", InputData: inp}); err == nil {
			t.Fatalf("expected fail-closed rejection for %s", inp)
		}
	}
}

func TestWorkerTLSAndAuthFailures(t *testing.T) {
	t.Setenv("AEGIS_TLS_CERT", "")
	t.Setenv("AEGIS_TLS_KEY", "")
	t.Setenv("AEGIS_TLS_CA", "")
	t.Setenv("FLEET_TLS_CERT", "")
	t.Setenv("FLEET_TLS_KEY", "")
	t.Setenv("FLEET_TLS_CA", "")

	goodCA, err := certgen.NewCA("good-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rogueCA, err := certgen.NewCA("rogue-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	goodCAPEM, _, _ := goodCA.PEM()
	spiffe, _ := url.Parse("spiffe://fleet.local/agent/aegis")
	cliCert, cliKey, err := goodCA.IssueURI("aegis", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, []*url.URL{spiffe}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := (&SVID{Name: "aegis", URI: spiffe.String(), CertPEM: cliCert, KeyPEM: cliKey, CAPEM: goodCAPEM}).Save(filepath.Join(dir, "svid")); err != nil {
		t.Fatal(err)
	}

	// Rogue CA server rejected by client.
	rCert, rKey, _ := rogueCA.Issue("marshald", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	rTLS, _ := mtls.ServerConfig(rCert, rKey, goodCA.Pool())
	rogueSrv := newMTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }), rTLS)

	wRogue := NewWorker(Config{MarshaldURL: rogueSrv.URL, DataDir: dir})
	wRogue.agentID = "agent-aegis-1"
	if err := wRogue.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected rogue CA server to be rejected")
	}

	// Partial TLS config fails closed without sending traffic.
	var hits atomic.Int32
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()

	wBadTLS := NewWorker(Config{MarshaldURL: plainSrv.URL, DataDir: t.TempDir(), TLSCertPath: "/missing/cert.pem"})
	wBadTLS.agentID = "agent-aegis-1"
	if err := wBadTLS.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected partial TLS config to fail closed")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 requests, got %d", hits.Load())
	}

	// Bearer token refused over cleartext HTTP.
	wBearer := NewWorker(Config{MarshaldURL: plainSrv.URL, DataDir: t.TempDir(), APIToken: "secret"})
	wBearer.agentID = "agent-aegis-1"
	if err := wBearer.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected cleartext bearer request to fail")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 requests, got %d", hits.Load())
	}
}
