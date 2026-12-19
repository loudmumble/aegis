package engine

import (
	"fmt"
	"os"
	"strings"

	"github.com/loudmumble/aegis/internal/config"
	"gopkg.in/yaml.v3"
)

// Allowlist suppresses findings for known-good hosts, domains, ports and
// JA4 fingerprints.
type Allowlist struct {
	hosts   *netSet
	domains []string
	ports   map[string]bool // "443/tcp", "443/" (any proto)
	ja4     map[string]bool
}

// NewAllowlist builds an allowlist from config, merging cfg.File if set.
func NewAllowlist(cfg config.AllowlistConfig) (*Allowlist, error) {
	if cfg.File != "" {
		data, err := os.ReadFile(cfg.File)
		if err != nil {
			return nil, fmt.Errorf("allowlist file: %w", err)
		}
		var extra config.AllowlistConfig
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(&extra); err != nil {
			return nil, fmt.Errorf("allowlist file %s: %w", cfg.File, err)
		}
		cfg.Hosts = append(cfg.Hosts, extra.Hosts...)
		cfg.Domains = append(cfg.Domains, extra.Domains...)
		cfg.Ports = append(cfg.Ports, extra.Ports...)
		cfg.JA4 = append(cfg.JA4, extra.JA4...)
	}
	hs, err := newNetSet(cfg.Hosts)
	if err != nil {
		return nil, fmt.Errorf("allowlist hosts: %w", err)
	}
	a := &Allowlist{hosts: hs, ports: map[string]bool{}, ja4: map[string]bool{}}
	for _, d := range cfg.Domains {
		if d = strings.TrimSpace(d); d != "" {
			a.domains = append(a.domains, d)
		}
	}
	for _, p := range cfg.Ports {
		n, proto, err := config.ParsePortSpec(p)
		if err != nil {
			return nil, fmt.Errorf("allowlist ports: %w", err)
		}
		a.ports[fmt.Sprintf("%d/%s", n, proto)] = true
	}
	for _, j := range cfg.JA4 {
		a.ja4[strings.TrimSpace(j)] = true
	}
	return a, nil
}

// Host reports whether ip is allowlisted.
func (a *Allowlist) Host(ip string) bool { return a != nil && a.hosts.contains(ip) }

// Domain reports whether name is allowlisted.
func (a *Allowlist) Domain(name string) bool {
	if a == nil || name == "" {
		return false
	}
	for _, d := range a.domains {
		if domainMatch(name, d) {
			return true
		}
	}
	return false
}

// Port reports whether a destination port/protocol is allowlisted.
func (a *Allowlist) Port(port int, proto string) bool {
	if a == nil {
		return false
	}
	return a.ports[fmt.Sprintf("%d/%s", port, strings.ToLower(proto))] || a.ports[fmt.Sprintf("%d/", port)]
}

// JA4 reports whether a fingerprint is allowlisted.
func (a *Allowlist) JA4(fp string) bool { return a != nil && fp != "" && a.ja4[fp] }

// Why returns the reason a connection is allowlisted, or "".
func (a *Allowlist) Why(src, dst string, port int, proto, name, ja4 string) string {
	switch {
	case a.Host(src):
		return "host " + src
	case a.Host(dst):
		return "host " + dst
	case a.Port(port, proto):
		return fmt.Sprintf("port %d/%s", port, proto)
	case a.Domain(name):
		return "domain " + name
	case a.JA4(ja4):
		return "ja4 " + ja4
	}
	return ""
}
