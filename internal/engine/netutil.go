package engine

import (
	"net"
	"strings"
)

// netSet is a list of CIDRs with a fast membership test.
type netSet struct {
	nets []*net.IPNet
}

func newNetSet(specs []string) (*netSet, error) {
	ns := &netSet{}
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s); ip != nil {
				if ip.To4() != nil {
					s += "/32"
				} else {
					s += "/128"
				}
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, err
		}
		ns.nets = append(ns.nets, n)
	}
	return ns, nil
}

func (ns *netSet) contains(ip string) bool {
	if ns == nil || len(ns.nets) == 0 {
		return false
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range ns.nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// domainMatch reports whether name equals pattern or is a subdomain of it.
// A leading "*." in pattern means subdomains only.
func domainMatch(name, pattern string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	if name == "" || pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(name, pattern[1:])
	}
	if strings.Contains(pattern, "*") {
		return globMatch(pattern, name)
	}
	return name == pattern || strings.HasSuffix(name, "."+pattern)
}

// globMatch matches '*' wildcards (each matches one or more characters
// other than nothing) in a domain pattern such as bedrock-runtime.*.amazonaws.com.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts); i++ {
		p := parts[i]
		if i == len(parts)-1 {
			return len(s) > len(p) && strings.HasSuffix(s, p)
		}
		idx := strings.Index(s[1:], p)
		if idx < 0 {
			return false
		}
		s = s[1+idx+len(p):]
	}
	return true
}
