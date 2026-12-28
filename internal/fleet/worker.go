// Package fleet implements the Aegis Marshald fleet worker with Darkwarden
// SVID enrollment, dynamic mTLS via mtls-core, periodic heartbeats, task
// polling, and fail-closed engagement scope verification.
package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/mtls-core/mtls"
)

const (
	unitName          = "aegis"
	maxPendingReports = 64
	defaultPollPeriod = 5 * time.Second
)

// Config configures the Aegis fleet worker.
type Config struct {
	MarshaldURL   string
	DarkwardenURL string
	JoinToken     string
	TrustCA       []byte
	DataDir       string
	PublicURL     string
	APIToken      string
	PollInterval  time.Duration
	RequireScope  bool
	TLSCertPath   string
	TLSKeyPath    string
	TLSCAPath     string
	Handler       TaskHandler
}

// Task represents a task dispatched by Marshald to Aegis.
type Task struct {
	TaskID      string `json:"task_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	InputData   string `json:"input_data"`
	Status      string `json:"status"`
}

// TaskHandler executes a validated task and returns JSON output_data.
type TaskHandler func(ctx context.Context, task Task) (string, error)

// SVID holds a Darkwarden-issued SPIFFE Verifiable Identity Document.
type SVID struct {
	Name    string
	URI     string
	CertPEM []byte
	KeyPEM  []byte
	CAPEM   []byte
}

type svidResponse struct {
	Name string `json:"name"`
	URI  string `json:"uri"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
	CA   string `json:"ca"`
}

// EnrollDarkwarden exchanges a single-use join token for a fleet SVID over
// server-authenticated TLS 1.3.
func EnrollDarkwarden(ctx context.Context, serverURL, joinToken string, trustCA []byte) (*SVID, error) {
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if serverURL == "" {
		return nil, errors.New("darkwarden: server URL is required")
	}
	if strings.TrimSpace(joinToken) == "" {
		return nil, errors.New("darkwarden: join token is required")
	}
	pool, err := mtls.LoadCertPool(trustCA)
	if err != nil {
		return nil, fmt.Errorf("darkwarden: invalid trust CA PEM: %w", err)
	}
	hc := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS13,
			},
		},
	}
	body, err := json.Marshal(map[string]string{"join_token": joinToken})
	if err != nil {
		return nil, err
	}
	return postSVID(ctx, hc, serverURL+"/enroll", body)
}

// RenewDarkwarden presents the current SVID over mTLS 1.3 and returns a fresh SVID.
func RenewDarkwarden(ctx context.Context, serverURL string, cur *SVID) (*SVID, error) {
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if serverURL == "" || cur == nil {
		return nil, errors.New("darkwarden: server URL and current SVID are required")
	}
	cert, err := tls.X509KeyPair(cur.CertPEM, cur.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("darkwarden: invalid SVID keypair: %w", err)
	}
	pool, err := mtls.LoadCertPool(cur.CAPEM)
	if err != nil {
		return nil, fmt.Errorf("darkwarden: invalid CA PEM: %w", err)
	}
	hc := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				RootCAs:      pool,
				MinVersion:   tls.VersionTLS13,
			},
		},
	}
	return postSVID(ctx, hc, serverURL+"/renew", nil)
}

func postSVID(ctx context.Context, hc *http.Client, endpoint string, body []byte) (*SVID, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("darkwarden %s: %s: %s", endpoint, resp.Status, strings.TrimSpace(string(data)))
	}
	var sr svidResponse
	if err := json.Unmarshal(data, &sr); err != nil {
		return nil, fmt.Errorf("darkwarden decode response: %w", err)
	}
	if sr.Cert == "" || sr.Key == "" || sr.CA == "" {
		return nil, errors.New("darkwarden: incomplete SVID response")
	}
	return &SVID{
		Name:    sr.Name,
		URI:     sr.URI,
		CertPEM: []byte(sr.Cert),
		KeyPEM:  []byte(sr.Key),
		CAPEM:   []byte(sr.CA),
	}, nil
}

// Save writes the SVID files into dir (cert.pem, key.pem, ca.pem).
func (s *SVID) Save(dir string) error {
	if s == nil {
		return errors.New("darkwarden: nil SVID")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), s.CertPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), s.KeyPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ca.pem"), s.CAPEM, 0o644)
}

// LoadSVID loads a persisted SVID from dir.
func LoadSVID(dir string) (*SVID, error) {
	cert, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	s := &SVID{CertPEM: cert, KeyPEM: key, CAPEM: ca}
	leaf, err := s.leaf()
	if err != nil {
		return nil, err
	}
	s.Name = leaf.Subject.CommonName
	if len(leaf.URIs) > 0 {
		s.URI = leaf.URIs[0].String()
	}
	return s, nil
}

func (s *SVID) leaf() (*x509.Certificate, error) {
	blk, _ := pem.Decode(s.CertPEM)
	if blk == nil {
		return nil, errors.New("darkwarden: invalid certificate PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// NotAfter returns the SVID certificate expiration timestamp.
func (s *SVID) NotAfter() (time.Time, error) {
	x, err := s.leaf()
	if err != nil {
		return time.Time{}, err
	}
	return x.NotAfter, nil
}

// EnsureSVID loads an existing SVID from svidDir, or enrolls with Darkwarden
// and saves it when missing.
func EnsureSVID(ctx context.Context, darkwardenURL, svidDir, joinToken string, trustCA []byte) (*SVID, error) {
	if svid, err := LoadSVID(svidDir); err == nil {
		return svid, nil
	}
	if strings.TrimSpace(darkwardenURL) == "" || strings.TrimSpace(joinToken) == "" {
		return nil, errors.New("darkwarden: no persisted SVID and enrollment parameters not provided")
	}
	svid, err := EnrollDarkwarden(ctx, darkwardenURL, joinToken, trustCA)
	if err != nil {
		return nil, err
	}
	if err := svid.Save(svidDir); err != nil {
		return nil, fmt.Errorf("darkwarden: save SVID: %w", err)
	}
	return svid, nil
}

// AutoRenewSVID renews the SVID at ~50% of its remaining lifetime until ctx is done.
func AutoRenewSVID(ctx context.Context, serverURL, svidDir string, svid *SVID, retryAfter time.Duration, onRenew func(*SVID)) error {
	if retryAfter <= 0 {
		retryAfter = 30 * time.Second
	}
	for {
		na, err := svid.NotAfter()
		if err != nil {
			return err
		}
		wait := time.Until(na) / 2
		if wait < 0 {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		fresh, err := RenewDarkwarden(ctx, serverURL, svid)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(retryAfter):
			}
			continue
		}
		if err := fresh.Save(svidDir); err != nil {
			return err
		}
		svid = fresh
		if onRenew != nil {
			onRenew(fresh)
		}
	}
}

// ScopePolicy defines the engagement target scope envelope inside input_data.
type ScopePolicy struct {
	Enforced        bool     `json:"enforced"`
	AllowedTargets  []string `json:"allowed_targets,omitempty"`
	BlockedTargets  []string `json:"blocked_targets,omitempty"`
	WindowStart     int64    `json:"window_start,omitempty"`
	WindowEnd       int64    `json:"window_end,omitempty"`
	AllowPrivateIPs bool     `json:"allow_private_ips,omitempty"`
	AllowMetadata   bool     `json:"allow_metadata,omitempty"`
}

// ScopeDecision is the structured outcome of scope validation.
type ScopeDecision struct {
	Allowed bool     `json:"allowed"`
	Reason  string   `json:"reason"`
	Targets []string `json:"targets,omitempty"`
}

type parsedRule struct {
	raw        string
	prefix     netip.Prefix
	isPrefix   bool
	host       string
	port       string
	scheme     string
	pathPrefix string
}

var (
	awsMetaV4 = netip.MustParseAddr("169.254.169.254")
	awsMetaV6 = netip.MustParseAddr("fd00:ec2::254")
)

func isPrivateOrReserved(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast()
}

// ValidateTaskScope performs fail-closed target scope validation on the
// engagement scope envelope inside input_data before executing target-bearing tasks.
func ValidateTaskScope(inputData string, requireScope bool, now time.Time) ScopeDecision {
	if now.IsZero() {
		now = time.Now()
	}
	raw := strings.TrimSpace(inputData)
	if raw == "" {
		return ScopeDecision{Allowed: true, Reason: "no target payload"}
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		if requireScope {
			return ScopeDecision{Allowed: false, Reason: fmt.Sprintf("fail-closed: invalid task input_data JSON: %v", err)}
		}
		return ScopeDecision{Allowed: true, Reason: "non-JSON input_data with no targets"}
	}

	targets := extractTargetsFromJSON(root)

	rawScope, hasScope := root["scope"]
	if hasScope && string(bytes.TrimSpace(rawScope)) == "null" {
		hasScope = false
	}

	if !hasScope {
		for _, t := range targets {
			if pr, err := parseTarget(t); err == nil && pr.isPrefix &&
				(pr.prefix.Contains(awsMetaV4) || pr.prefix.Contains(awsMetaV6)) {
				return ScopeDecision{
					Allowed: false,
					Reason:  fmt.Sprintf("target %q overlaps cloud metadata endpoint", t),
					Targets: targets,
				}
			}
		}
		if len(targets) > 0 && requireScope {
			return ScopeDecision{
				Allowed: false,
				Reason:  "fail-closed: target-bearing task missing engagement scope envelope",
				Targets: targets,
			}
		}
		if _, hasEng := root["engagement_id"]; hasEng && len(targets) > 0 {
			return ScopeDecision{
				Allowed: false,
				Reason:  "fail-closed: engagement task missing scope envelope",
				Targets: targets,
			}
		}
		return ScopeDecision{Allowed: true, Reason: "no scope restrictions", Targets: targets}
	}

	var policy ScopePolicy
	if err := json.Unmarshal(rawScope, &policy); err != nil {
		return ScopeDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("fail-closed: malformed scope envelope: %v", err),
			Targets: targets,
		}
	}

	if policy.WindowStart > 0 && policy.WindowEnd > 0 && policy.WindowEnd < policy.WindowStart {
		return ScopeDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("fail-closed: scope window_end (%d) precedes window_start (%d)", policy.WindowEnd, policy.WindowStart),
			Targets: targets,
		}
	}
	nowUnix := now.Unix()
	if policy.WindowStart > 0 && nowUnix < policy.WindowStart {
		return ScopeDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("outside engagement window: starts at %s", time.Unix(policy.WindowStart, 0).UTC().Format(time.RFC3339)),
			Targets: targets,
		}
	}
	if policy.WindowEnd > 0 && nowUnix > policy.WindowEnd {
		return ScopeDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("outside engagement window: ended at %s", time.Unix(policy.WindowEnd, 0).UTC().Format(time.RFC3339)),
			Targets: targets,
		}
	}

	allowedRules := make([]parsedRule, 0, len(policy.AllowedTargets))
	for _, r := range policy.AllowedTargets {
		pr, err := parseRule(r)
		if err != nil {
			return ScopeDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("fail-closed: invalid allowed target %q: %v", r, err),
				Targets: targets,
			}
		}
		allowedRules = append(allowedRules, pr)
	}
	blockedRules := make([]parsedRule, 0, len(policy.BlockedTargets))
	for _, r := range policy.BlockedTargets {
		pr, err := parseRule(r)
		if err != nil {
			return ScopeDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("fail-closed: invalid blocked target %q: %v", r, err),
				Targets: targets,
			}
		}
		blockedRules = append(blockedRules, pr)
	}

	strict := policy.Enforced || len(allowedRules) > 0
	if len(targets) == 0 {
		return ScopeDecision{Allowed: true, Reason: "no target supplied (non-target task)"}
	}

	for _, t := range targets {
		pt, err := parseTarget(t)
		if err != nil {
			return ScopeDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("invalid target %q: %v", t, err),
				Targets: targets,
			}
		}
		if pt.isPrefix && !policy.AllowMetadata && (pt.prefix.Contains(awsMetaV4) || pt.prefix.Contains(awsMetaV6)) {
			return ScopeDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("target %q overlaps cloud metadata endpoint", t),
				Targets: targets,
			}
		}
		for _, br := range blockedRules {
			if ruleMatchesTarget(br, pt) {
				return ScopeDecision{
					Allowed: false,
					Reason:  fmt.Sprintf("target %q matched blocked rule %q", t, br.raw),
					Targets: targets,
				}
			}
		}
		if !strict {
			continue
		}
		if len(allowedRules) == 0 {
			return ScopeDecision{
				Allowed: false,
				Reason:  "scope enforced with empty allowed_targets (fail-closed)",
				Targets: targets,
			}
		}
		matched := false
		for _, ar := range allowedRules {
			if ruleMatchesTarget(ar, pt) {
				if !ar.isPrefix && pt.isPrefix && !policy.AllowPrivateIPs && isPrivateOrReserved(pt.prefix.Addr()) {
					return ScopeDecision{
						Allowed: false,
						Reason:  fmt.Sprintf("private/reserved target %q denied (allow_private_ips=false)", t),
						Targets: targets,
					}
				}
				matched = true
				break
			}
		}
		if !matched {
			return ScopeDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("target %q is outside allowed scope", t),
				Targets: targets,
			}
		}
	}
	return ScopeDecision{
		Allowed: true,
		Reason:  fmt.Sprintf("all %d target(s) in scope", len(targets)),
		Targets: targets,
	}
}

var targetKeys = map[string]bool{
	"target":   true,
	"targets":  true,
	"host":     true,
	"hosts":    true,
	"hostname": true,
	"ip":       true,
	"ips":      true,
	"url":      true,
	"urls":     true,
	"endpoint": true,
	"cidr":     true,
	"domain":   true,
	"domains":  true,
}

func extractTargetsFromJSON(root map[string]json.RawMessage) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	for k, rawVal := range root {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "scope" {
			continue
		}
		var val any
		if err := json.Unmarshal(rawVal, &val); err != nil {
			continue
		}
		if targetKeys[lk] {
			collectStringOrSlice(val, add)
		} else {
			extractFromAny(val, add)
		}
	}
	return out
}

func collectStringOrSlice(val any, add func(string)) {
	switch tv := val.(type) {
	case string:
		add(tv)
	case []any:
		for _, elem := range tv {
			if s, ok := elem.(string); ok {
				add(s)
			}
		}
	}
}

func extractFromAny(v any, add func(string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "scope" {
				continue
			}
			if targetKeys[lk] {
				collectStringOrSlice(val, add)
			} else {
				extractFromAny(val, add)
			}
		}
	case []any:
		for _, elem := range x {
			extractFromAny(elem, add)
		}
	}
}

func parseRule(raw string) (parsedRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedRule{}, errors.New("empty rule")
	}
	r := parsedRule{raw: s}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return parsedRule{}, errors.New("malformed URL rule")
		}
		r.scheme = strings.ToLower(u.Scheme)
		r.port = u.Port()
		r.pathPrefix = u.Path
		host := u.Hostname()
		if addr, err := netip.ParseAddr(host); err == nil {
			addr = addr.Unmap()
			r.prefix = netip.PrefixFrom(addr, addr.BitLen())
			r.isPrefix = true
		} else {
			r.host = normalizeHost(host)
		}
		return r, nil
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return parsedRule{}, fmt.Errorf("malformed CIDR: %w", err)
		}
		r.prefix = pfx.Masked()
		r.isPrefix = true
		return r, nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		addr = addr.Unmap()
		r.prefix = netip.PrefixFrom(addr, addr.BitLen())
		r.isPrefix = true
		return r, nil
	}
	if h, p, err := net.SplitHostPort(s); err == nil && h != "" && p != "" {
		r.port = p
		if addr, err := netip.ParseAddr(h); err == nil {
			addr = addr.Unmap()
			r.prefix = netip.PrefixFrom(addr, addr.BitLen())
			r.isPrefix = true
		} else {
			r.host = normalizeHost(h)
		}
		return r, nil
	}
	h := normalizeHost(s)
	if h == "" || strings.ContainsAny(h, " \t\r\n") {
		return parsedRule{}, errors.New("invalid hostname")
	}
	if strings.Contains(h, "*") && !strings.HasPrefix(h, "*.") {
		return parsedRule{}, errors.New("wildcard only supported as leading '*.'")
	}
	r.host = h
	return r, nil
}

func parseTarget(raw string) (parsedRule, error) {
	r, err := parseRule(raw)
	if err != nil {
		return parsedRule{}, err
	}
	if strings.HasPrefix(r.host, "*.") {
		return parsedRule{}, fmt.Errorf("wildcard target %q cannot be dispatched directly", raw)
	}
	return r, nil
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func ruleMatchesTarget(rule, target parsedRule) bool {
	if rule.scheme != "" && target.scheme != "" && rule.scheme != target.scheme {
		return false
	}
	if rule.port != "" && target.port != "" && rule.port != target.port {
		return false
	}
	if rule.pathPrefix != "" && rule.pathPrefix != "/" {
		if target.pathPrefix == "" || !strings.HasPrefix(target.pathPrefix, rule.pathPrefix) {
			return false
		}
	}
	if rule.isPrefix && target.isPrefix {
		return target.prefix.Bits() >= rule.prefix.Bits() && rule.prefix.Contains(target.prefix.Addr())
	}
	if !rule.isPrefix && !target.isPrefix && rule.host != "" && target.host != "" {
		if strings.HasPrefix(rule.host, "*.") {
			suffix := rule.host[1:]
			return strings.HasSuffix(target.host, suffix) && len(target.host) > len(suffix)
		}
		return rule.host == target.host
	}
	return false
}

type certWatcher struct {
	reloader *mtls.CertReloader
	certPath string
	keyPath  string

	mu       sync.Mutex
	certMod  time.Time
	certSize int64
	keyMod   time.Time
	keySize  int64
}

func newCertWatcher(reloader *mtls.CertReloader, certPath, keyPath string, certInfo, keyInfo os.FileInfo) *certWatcher {
	w := &certWatcher{
		reloader: reloader,
		certPath: certPath,
		keyPath:  keyPath,
	}
	if certInfo != nil {
		w.certMod, w.certSize = certInfo.ModTime(), certInfo.Size()
	}
	if keyInfo != nil {
		w.keyMod, w.keySize = keyInfo.ModTime(), keyInfo.Size()
	}
	return w
}

func (w *certWatcher) maybeReload() (bool, error) {
	if w == nil || w.reloader == nil {
		return false, nil
	}
	cs, err := os.Stat(w.certPath)
	if err != nil {
		return false, err
	}
	ks, err := os.Stat(w.keyPath)
	if err != nil {
		return false, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if cs.ModTime().Equal(w.certMod) && cs.Size() == w.certSize &&
		ks.ModTime().Equal(w.keyMod) && ks.Size() == w.keySize {
		return false, nil
	}
	if err := w.reloader.Reload(); err != nil {
		return false, err
	}
	w.certMod, w.certSize = cs.ModTime(), cs.Size()
	w.keyMod, w.keySize = ks.ModTime(), ks.Size()
	return true, nil
}

// Worker handles Darkwarden SVID enrollment, mTLS Marshald registration,
// periodic heartbeats, fail-closed scope enforcement, and defensive policy evaluation.
type Worker struct {
	cfg        Config
	mu         sync.RWMutex
	agentID    string
	httpClient *http.Client
	transport  *http.Transport
	reloader   *mtls.CertReloader
	watcher    *certWatcher
	tlsErr     error
	nowFunc    func() time.Time
}

func expandDir(dir string) string {
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(dir, "~"))
		}
	}
	return dir
}

func resolveEnvOr(val string, keys ...string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func buildMTLSConfig(cfg Config) (*tls.Config, *certWatcher, error) {
	certPath := resolveEnvOr(cfg.TLSCertPath, "AEGIS_TLS_CERT", "FLEET_TLS_CERT")
	keyPath := resolveEnvOr(cfg.TLSKeyPath, "AEGIS_TLS_KEY", "FLEET_TLS_KEY")
	caPath := resolveEnvOr(cfg.TLSCAPath, "AEGIS_TLS_CA", "FLEET_TLS_CA")

	explicit := certPath != "" || keyPath != "" || caPath != ""
	if explicit {
		if certPath == "" || keyPath == "" || caPath == "" {
			return nil, nil, errors.New("fleet: incomplete TLS config (AEGIS_TLS_CERT, AEGIS_TLS_KEY, and AEGIS_TLS_CA must all be set)")
		}
	} else if cfg.DataDir != "" {
		svidDir := filepath.Join(cfg.DataDir, "svid")
		c := filepath.Join(svidDir, "cert.pem")
		k := filepath.Join(svidDir, "key.pem")
		ca := filepath.Join(svidDir, "ca.pem")
		_, errC := os.Stat(c)
		_, errK := os.Stat(k)
		_, errCA := os.Stat(ca)
		if errors.Is(errC, os.ErrNotExist) && errors.Is(errK, os.ErrNotExist) && errors.Is(errCA, os.ErrNotExist) {
			return nil, nil, nil
		}
		if errC != nil || errK != nil || errCA != nil {
			return nil, nil, fmt.Errorf("fleet: incomplete SVID directory %s (cert=%v key=%v ca=%v)", svidDir, errC, errK, errCA)
		}
		certPath, keyPath, caPath = c, k, ca
	} else {
		return nil, nil, nil
	}

	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil, fmt.Errorf("fleet: read CA cert %s: %w", caPath, err)
	}
	pool, err := mtls.LoadCertPool(caPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("fleet: invalid CA cert pool %s: %w", caPath, err)
	}
	certInfo, _ := os.Stat(certPath)
	keyInfo, _ := os.Stat(keyPath)
	reloader, err := mtls.NewCertReloader(certPath, keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("fleet: load client cert/key (%s, %s): %w", certPath, keyPath, err)
	}
	tlsCfg, err := mtls.DynamicClientConfig(reloader, pool, "")
	if err != nil {
		return nil, nil, fmt.Errorf("fleet: build dynamic mTLS client config: %w", err)
	}
	watcher := newCertWatcher(reloader, certPath, keyPath, certInfo, keyInfo)
	origGetClientCert := tlsCfg.GetClientCertificate
	tlsCfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if _, err := watcher.maybeReload(); err != nil {
			slog.Warn("fleet: client cert reload failed; keeping active cert", "unit", unitName, "err", err)
		}
		return origGetClientCert(cri)
	}
	return tlsCfg, watcher, nil
}

func checkRedirect(token string) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if token != "" && (req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https")) {
			return errors.New("fleet: refusing redirect to non-HTTPS URL with bearer token")
		}
		if len(via) > 0 && via[0].URL != nil && strings.EqualFold(via[0].URL.Scheme, "https") &&
			(req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https")) {
			return errors.New("fleet: refusing HTTPS-to-HTTP redirect")
		}
		return nil
	}
}

// NewWorker creates a new Aegis Marshald fleet worker. Returns nil if MarshaldURL is empty.
func NewWorker(cfg Config) *Worker {
	cfg.MarshaldURL = strings.TrimRight(resolveEnvOr(cfg.MarshaldURL, "MARSHALD_URL"), "/")
	if cfg.MarshaldURL == "" {
		return nil
	}
	cfg.DarkwardenURL = strings.TrimRight(resolveEnvOr(cfg.DarkwardenURL, "DARKWARDEN_URL"), "/")
	cfg.JoinToken = resolveEnvOr(cfg.JoinToken, "DARKWARDEN_JOIN_TOKEN")
	cfg.APIToken = resolveEnvOr(cfg.APIToken, "MARSHALD_API_TOKEN")
	cfg.PublicURL = resolveEnvOr(cfg.PublicURL, "AEGIS_PUBLIC_URL")
	cfg.DataDir = expandDir(cfg.DataDir)
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollPeriod
	}

	w := &Worker{
		cfg:     cfg,
		nowFunc: time.Now,
	}
	if w.cfg.Handler == nil {
		w.cfg.Handler = w.defaultTaskHandler
	}
	w.initHTTPClient()
	return w
}

func (w *Worker) initHTTPClient() {
	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}
	tlsCfg, watcher, tlsErr := buildMTLSConfig(w.cfg)
	if tlsErr != nil {
		slog.Error("fleet: mTLS configuration error; worker will fail closed", "unit", unitName, "err", tlsErr)
	} else if tlsCfg != nil {
		transport.TLSClientConfig = tlsCfg
	}
	var reloader *mtls.CertReloader
	if watcher != nil {
		reloader = watcher.reloader
	}
	hc := &http.Client{
		Timeout:       15 * time.Second,
		Transport:     transport,
		CheckRedirect: checkRedirect(w.cfg.APIToken),
	}
	w.mu.Lock()
	w.transport = transport
	w.httpClient = hc
	w.reloader = reloader
	w.watcher = watcher
	w.tlsErr = tlsErr
	w.mu.Unlock()
}

// EnrollAndConfigureMTLS ensures a Darkwarden SVID exists in {DataDir}/svid
// and reconfigures the worker's dynamic mTLS HTTP client.
func (w *Worker) EnrollAndConfigureMTLS(ctx context.Context) (*SVID, error) {
	if w == nil {
		return nil, errors.New("fleet: nil worker")
	}
	if w.cfg.DataDir == "" {
		return nil, errors.New("fleet: data dir is required for SVID storage")
	}
	svidDir := filepath.Join(w.cfg.DataDir, "svid")
	svid, err := EnsureSVID(ctx, w.cfg.DarkwardenURL, svidDir, w.cfg.JoinToken, w.cfg.TrustCA)
	if err != nil {
		return nil, err
	}
	w.initHTTPClient()
	w.mu.RLock()
	tlsErr := w.tlsErr
	w.mu.RUnlock()
	if tlsErr != nil {
		return nil, tlsErr
	}
	return svid, nil
}

// ReloadCert reloads the dynamic mTLS client certificate and key from disk.
func (w *Worker) ReloadCert() error {
	if w == nil {
		return errors.New("fleet: nil worker")
	}
	w.mu.RLock()
	tlsErr := w.tlsErr
	reloader := w.reloader
	transport := w.transport
	w.mu.RUnlock()
	if tlsErr != nil {
		return tlsErr
	}
	if reloader == nil {
		return nil
	}
	if err := reloader.Reload(); err != nil {
		return err
	}
	if transport != nil {
		transport.CloseIdleConnections()
	}
	return nil
}

// AgentID returns the registered Marshald agent ID.
func (w *Worker) AgentID() string {
	if w == nil {
		return ""
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.agentID
}

func (w *Worker) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	if w == nil {
		return nil, errors.New("fleet: nil worker")
	}
	w.mu.RLock()
	tlsErr := w.tlsErr
	watcher := w.watcher
	transport := w.transport
	hc := w.httpClient
	token := w.cfg.APIToken
	baseURL := w.cfg.MarshaldURL
	w.mu.RUnlock()

	if tlsErr != nil {
		return nil, tlsErr
	}
	if watcher != nil {
		if reloaded, err := watcher.maybeReload(); err != nil {
			slog.Warn("fleet: client cert reload failed; keeping active cert", "unit", unitName, "err", err)
		} else if reloaded && transport != nil {
			transport.CloseIdleConnections()
		}
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
			return nil, errors.New("fleet: refusing to send bearer token over non-HTTPS URL")
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return hc.Do(req)
}

// Register registers aegis in Marshald (or recovers an existing registration).
func (w *Worker) Register(ctx context.Context) error {
	if w == nil {
		return errors.New("fleet: nil worker")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	w.mu.RLock()
	tlsErr := w.tlsErr
	w.mu.RUnlock()
	if tlsErr != nil {
		return tlsErr
	}

	if id, ok := w.lookupAgentID(ctx); ok && id != "" {
		w.mu.Lock()
		w.agentID = id
		w.mu.Unlock()
		slog.Info("aegis already registered in marshald", "agent_id", id)
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	pubHex, privHex, err := w.loadOrCreateKeyPair()
	if err != nil {
		return fmt.Errorf("fleet register keypair: %w", err)
	}
	endpoint := w.cfg.PublicURL
	if endpoint == "" {
		endpoint = "https://localhost:9211"
	}
	owner := "system"
	msg := fmt.Sprintf("%s|%s|%s", unitName, endpoint, owner)
	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		return fmt.Errorf("fleet register bad private key: %w", err)
	}
	sigHex := hex.EncodeToString(ed25519.Sign(ed25519.PrivateKey(privBytes), []byte(msg)))

	body := map[string]any{
		"name":        unitName,
		"description": "Defensive policy evaluation, guardrail verification, and agentic intrusion detection unit",
		"capabilities": []map[string]string{
			{"name": "policy-evaluation", "description": "Defensive detection rule and policy evaluation against telemetry and flows"},
			{"name": "guardrail-verification", "description": "Verification of defensive guardrails, allowlists, and egress detection policies"},
			{"name": "agentic-ids", "description": "Agentic intrusion, LLM egress, and C2 beaconing detection"},
		},
		"skills":       []string{"defensive-policy", "guardrail-verification", "ids", "detection-rules", "egress-analysis"},
		"endpoint":     endpoint,
		"protocols":    []string{"rest"},
		"owner":        owner,
		"input_modes":  []string{"application/json", "text/plain"},
		"output_modes": []string{"application/json"},
		"public_key":   pubHex,
		"signature":    sigHex,
	}
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return err
	}

	resp, err := w.do(ctx, http.MethodPost, "/agents", jsonBody)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fleet register: status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}

	var id string
	if readErr == nil {
		var out struct {
			AgentID string `json:"agent_id"`
			ID      string `json:"id"`
			Agent   struct {
				AgentID string `json:"agent_id"`
				ID      string `json:"id"`
			} `json:"agent"`
		}
		if json.Unmarshal(data, &out) == nil {
			for _, candidate := range []string{out.Agent.AgentID, out.AgentID, out.Agent.ID, out.ID} {
				if candidate != "" {
					id = candidate
					break
				}
			}
		}
	}
	if id == "" {
		if recovered, ok := w.lookupAgentID(ctx); ok && recovered != "" {
			id = recovered
		}
	}
	if id == "" {
		return errors.New("fleet register: response missing agent_id")
	}
	w.mu.Lock()
	w.agentID = id
	w.mu.Unlock()
	slog.Info("aegis registered in marshald", "agent_id", id)
	return nil
}

func (w *Worker) lookupAgentID(ctx context.Context) (string, bool) {
	resp, err := w.do(ctx, http.MethodGet, "/agents", nil)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", false
	}
	var agentList struct {
		Agents []struct {
			AgentID string `json:"agent_id"`
			ID      string `json:"id"`
			Name    string `json:"name"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(data, &agentList); err != nil {
		return "", false
	}
	for _, a := range agentList.Agents {
		if a.Name == unitName {
			id := a.AgentID
			if id == "" {
				id = a.ID
			}
			if id != "" {
				return id, true
			}
		}
	}
	return "", false
}

// Heartbeat reports liveness to Marshald.
func (w *Worker) Heartbeat(ctx context.Context) error {
	id := w.AgentID()
	if id == "" {
		return errors.New("fleet: agent not registered")
	}
	resp, err := w.do(ctx, http.MethodPost, "/agents/"+url.PathEscape(id)+"/heartbeat", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("fleet heartbeat: status %d", resp.StatusCode)
	}
	return nil
}

// PollPendingTasks fetches tasks currently submitted to this worker.
func (w *Worker) PollPendingTasks(ctx context.Context) ([]Task, error) {
	id := w.AgentID()
	if id == "" {
		return nil, errors.New("fleet: agent not registered")
	}
	resp, err := w.do(ctx, http.MethodGet, fmt.Sprintf("/tasks?agent_id=%s&status=submitted", url.QueryEscape(id)), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fleet poll tasks: status %d", resp.StatusCode)
	}
	var out struct {
		Tasks []Task `json:"tasks"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Tasks, nil
}

// AcceptTask transitions a submitted task to working.
func (w *Worker) AcceptTask(ctx context.Context, taskID string) error {
	if taskID == "" {
		return errors.New("fleet: taskID is required")
	}
	resp, err := w.do(ctx, http.MethodPost, fmt.Sprintf("/tasks/%s/accept", url.PathEscape(taskID)), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("fleet accept %s: status %d", taskID, resp.StatusCode)
	}
	return nil
}

// CompleteTask marks a task completed with structured output_data.
func (w *Worker) CompleteTask(ctx context.Context, taskID, output string) error {
	if taskID == "" {
		return errors.New("fleet: taskID is required")
	}
	payload, err := json.Marshal(map[string]string{"output_data": output})
	if err != nil {
		return err
	}
	resp, err := w.do(ctx, http.MethodPost, fmt.Sprintf("/tasks/%s/complete", url.PathEscape(taskID)), payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("fleet complete %s: status %d", taskID, resp.StatusCode)
	}
	return nil
}

// FailTask marks a task failed with reason as output_data.
func (w *Worker) FailTask(ctx context.Context, taskID, reason string) error {
	if taskID == "" {
		return errors.New("fleet: taskID is required")
	}
	payload, err := json.Marshal(map[string]string{"output_data": reason})
	if err != nil {
		return err
	}
	resp, err := w.do(ctx, http.MethodPost, fmt.Sprintf("/tasks/%s/fail", url.PathEscape(taskID)), payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("fleet fail %s: status %d", taskID, resp.StatusCode)
	}
	return nil
}

// ProcessTask enforces fail-closed target scope validation before invoking
// the Aegis defensive policy evaluation handler.
func (w *Worker) ProcessTask(ctx context.Context, task Task) (string, error) {
	decision := ValidateTaskScope(task.InputData, w.cfg.RequireScope, w.nowFunc())
	if !decision.Allowed {
		return "", fmt.Errorf("scope check failed: %s", decision.Reason)
	}
	return w.cfg.Handler(ctx, task)
}

type pendingReport struct {
	taskID    string
	isFail    bool
	payload   string
	nextRetry time.Time
	backoff   time.Duration
}

// Run enrolls with Darkwarden if configured, registers with Marshald, and runs
// the periodic heartbeat and task-polling worker loop until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	if w == nil {
		return errors.New("fleet: nil worker")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if w.cfg.DarkwardenURL != "" && w.cfg.DataDir != "" {
		svid, err := w.EnrollAndConfigureMTLS(ctx)
		if err != nil {
			return fmt.Errorf("fleet darkwarden setup: %w", err)
		}
		svidDir := filepath.Join(w.cfg.DataDir, "svid")
		go func() {
			_ = AutoRenewSVID(ctx, w.cfg.DarkwardenURL, svidDir, svid, 30*time.Second, func(_ *SVID) {
				if err := w.ReloadCert(); err != nil {
					slog.Warn("fleet: failed to reload renewed SVID", "unit", unitName, "err", err)
				}
			})
		}()
	}

	interval := w.cfg.PollInterval
	if interval <= 0 {
		interval = defaultPollPeriod
	}
	maxBackoff := 30 * time.Second
	if interval*16 < maxBackoff {
		maxBackoff = interval * 16
	}

	var pending []pendingReport

	sendReport := func(r pendingReport) error {
		if r.isFail {
			return w.FailTask(ctx, r.taskID, r.payload)
		}
		return w.CompleteTask(ctx, r.taskID, r.payload)
	}

	flushPending := func() {
		if len(pending) == 0 {
			return
		}
		now := time.Now()
		remaining := pending[:0]
		for _, r := range pending {
			if ctx.Err() != nil {
				remaining = append(remaining, r)
				continue
			}
			if now.Before(r.nextRetry) {
				remaining = append(remaining, r)
				continue
			}
			if err := sendReport(r); err != nil {
				if ctx.Err() == nil {
					slog.Warn("fleet worker terminal report retry failed", "unit", unitName, "task_id", r.taskID, "is_fail", r.isFail, "err", err)
				}
				r.backoff *= 2
				if r.backoff > maxBackoff {
					r.backoff = maxBackoff
				}
				r.nextRetry = time.Now().Add(r.backoff)
				remaining = append(remaining, r)
			}
		}
		clear(pending[len(remaining):])
		pending = remaining
	}

	step := func() {
		if w.AgentID() == "" {
			if err := w.Register(ctx); err != nil {
				if ctx.Err() == nil {
					slog.Warn("fleet registration failed", "unit", unitName, "err", err)
				}
				return
			}
		}
		flushPending()
		if err := w.Heartbeat(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("fleet heartbeat failed", "unit", unitName, "err", err)
		}
		if len(pending) >= maxPendingReports {
			slog.Warn("fleet pending report backlog full; pausing task polling", "unit", unitName, "pending", len(pending))
			return
		}
		tasks, err := w.PollPendingTasks(ctx)
		if err != nil {
			return
		}
		for _, t := range tasks {
			if ctx.Err() != nil {
				return
			}
			if len(pending) >= maxPendingReports {
				break
			}
			if err := w.AcceptTask(ctx, t.TaskID); err != nil {
				continue
			}
			out, execErr := w.ProcessTask(ctx, t)
			report := pendingReport{
				taskID:  t.TaskID,
				isFail:  execErr != nil,
				payload: out,
				backoff: interval,
			}
			if execErr != nil {
				report.payload = execErr.Error()
			}
			if repErr := sendReport(report); repErr != nil {
				if ctx.Err() == nil {
					slog.Warn("fleet terminal report failed; queuing retry", "unit", unitName, "task_id", t.TaskID, "is_fail", report.isFail, "err", repErr)
				}
				report.nextRetry = time.Now().Add(report.backoff)
				pending = append(pending, report)
			}
		}
	}

	step()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			step()
		}
	}
}

func (w *Worker) loadOrCreateKeyPair() (pubHex, privHex string, err error) {
	if w.cfg.DataDir != "" {
		if err := os.MkdirAll(w.cfg.DataDir, 0o700); err != nil {
			slog.Warn("fleet: could not create data directory", "unit", unitName, "err", err)
		}
	}
	keyFile := filepath.Join(w.cfg.DataDir, "marshald_key.json")
	if data, err := os.ReadFile(keyFile); err == nil {
		var kp struct {
			PublicKey  string `json:"public_key"`
			PrivateKey string `json:"private_key"`
		}
		if json.Unmarshal(data, &kp) == nil && kp.PublicKey != "" && kp.PrivateKey != "" {
			return kp.PublicKey, kp.PrivateKey, nil
		}
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", fmt.Errorf("generate keypair: %w", err)
	}
	pubHex = hex.EncodeToString(pub)
	privHex = hex.EncodeToString(priv)
	if w.cfg.DataDir != "" {
		kpJSON, _ := json.Marshal(map[string]string{
			"public_key":  pubHex,
			"private_key": privHex,
		})
		if writeErr := os.WriteFile(keyFile, kpJSON, 0o600); writeErr != nil {
			slog.Warn("fleet: could not persist keypair", "unit", unitName, "err", writeErr)
		}
	}
	return pubHex, privHex, nil
}

type aegisTaskInput struct {
	EngagementID string                   `json:"engagement_id"`
	Action       string                   `json:"action"`
	Target       string                   `json:"target"`
	Cadence      *detection.CadenceResult `json:"cadence,omitempty"`
	Rules        []detection.Rule         `json:"rules,omitempty"`
	Allowlist    *config.AllowlistConfig  `json:"allowlist,omitempty"`
	Args         map[string]any           `json:"args,omitempty"`
}

// defaultTaskHandler executes real Aegis defensive policy evaluation and
// guardrail verification tasks using internal/detection, internal/config, and internal/engine.
func (w *Worker) defaultTaskHandler(_ context.Context, task Task) (string, error) {
	var in aegisTaskInput
	if strings.TrimSpace(task.InputData) != "" {
		_ = json.Unmarshal([]byte(task.InputData), &in)
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		action = strings.ToLower(strings.TrimSpace(task.Title))
	}

	ruleEng := detection.NewRuleEngine("", true)
	var ruleErrors []string
	for _, custom := range in.Rules {
		if err := detection.ValidateRule(custom); err != nil {
			ruleErrors = append(ruleErrors, fmt.Sprintf("%s: %v", custom.ID, err))
			continue
		}
		ruleEng.Rules = append(ruleEng.Rules, custom)
	}

	detectCfg := config.DefaultDetectConfig()
	if in.Allowlist != nil {
		detectCfg.Allowlist = *in.Allowlist
	}
	eng, err := engine.New(detectCfg, nil)
	if err != nil {
		return "", fmt.Errorf("aegis guardrail policy validation failed: %w", err)
	}

	switch {
	case strings.Contains(action, "list-rule") || action == "rules":
		out := map[string]any{
			"unit":       unitName,
			"action":     "list-rules",
			"summary":    fmt.Sprintf("Loaded %d active defensive detection rules", len(ruleEng.Rules)),
			"rule_count": len(ruleEng.Rules),
			"rules":      ruleEng.Rules,
		}
		b, err := json.Marshal(out)
		return string(b), err

	case strings.Contains(action, "guardrail"):
		allowlisted := false
		if in.Target != "" {
			allowlisted = eng.Allow.Domain(in.Target) || eng.Allow.Host(in.Target)
		}
		status := "verified"
		if len(ruleErrors) > 0 {
			status = "degraded"
		}
		findings := []map[string]any{}
		for _, re := range ruleErrors {
			findings = append(findings, map[string]any{
				"title":       "Invalid Defensive Rule Rejected",
				"severity":    "medium",
				"target":      in.Target,
				"source_unit": unitName,
				"description": re,
				"remediation": "Fix detection rule schema and condition types before deployment.",
			})
		}
		out := map[string]any{
			"unit":               unitName,
			"action":             "guardrail-verification",
			"engagement_id":      in.EngagementID,
			"target":             in.Target,
			"guardrail_status":   status,
			"builtin_rules":      len(detection.BuiltinRules()),
			"active_rules":       len(ruleEng.Rules),
			"target_allowlisted": allowlisted,
			"rule_errors":        ruleErrors,
			"summary":            fmt.Sprintf("Guardrail verification %s (%d active rules, %d errors)", status, len(ruleEng.Rules), len(ruleErrors)),
			"findings":           findings,
		}
		b, err := json.Marshal(out)
		return string(b), err

	default:
		var matches []detection.RuleMatch
		if in.Cadence != nil {
			if in.Cadence.FlowKeyStr == "" && in.Target != "" {
				in.Cadence.FlowKeyStr = in.Target
			}
			matches = ruleEng.Evaluate(in.Cadence, nil)
		}
		matchDicts := make([]map[string]any, 0, len(matches))
		findings := make([]map[string]any, 0, len(matches))
		for i := range matches {
			matchDicts = append(matchDicts, matches[i].ToDict())
			findings = append(findings, map[string]any{
				"title":       fmt.Sprintf("[%s] %s", matches[i].Rule.ID, matches[i].Rule.Name),
				"severity":    matches[i].Severity,
				"target":      in.Target,
				"source_unit": unitName,
				"description": matches[i].Details,
				"remediation": "Inspect matched flow telemetry and enforce egress/agentic guardrail policy.",
			})
		}
		out := map[string]any{
			"unit":            unitName,
			"action":          "policy-evaluation",
			"engagement_id":   in.EngagementID,
			"target":          in.Target,
			"rules_evaluated": len(ruleEng.Rules),
			"matches":         matchDicts,
			"match_count":     len(matches),
			"rule_errors":     ruleErrors,
			"summary":         fmt.Sprintf("Evaluated %d defensive rules against target %s: %d rule match(es)", len(ruleEng.Rules), in.Target, len(matches)),
			"findings":        findings,
		}
		b, err := json.Marshal(out)
		return string(b), err
	}
}
