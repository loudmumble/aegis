package capture

import (
	"strconv"
	"strings"
)

// PacketFilter evaluates common BPF-style filter expressions in pure Go
// (e.g., "tcp", "udp", "tcp and port 443", "not port 22", "host 10.0.0.1").
type PacketFilter struct {
	raw     string
	clauses [][]filterTerm // OR of AND clauses
}

type filterTerm struct {
	negate bool
	kind   string // "proto", "port", "host"
	value  string
	port   int
}

// ParsePacketFilter compiles a simple BPF-style expression into a PacketFilter.
func ParsePacketFilter(expr string) *PacketFilter {
	trimmed := strings.TrimSpace(strings.ToLower(expr))
	if trimmed == "" || trimmed == "ip" || trimmed == "ip6" {
		return &PacketFilter{raw: expr}
	}

	orParts := strings.Split(trimmed, " or ")
	clauses := make([][]filterTerm, 0, len(orParts))
	for _, part := range orParts {
		tokens := strings.Fields(strings.ReplaceAll(strings.ReplaceAll(part, "(", " "), ")", " "))
		var terms []filterTerm
		neg := false
		for i := 0; i < len(tokens); i++ {
			tok := tokens[i]
			switch tok {
			case "and", "&&":
				continue
			case "not", "!":
				neg = !neg
			case "tcp", "udp":
				terms = append(terms, filterTerm{negate: neg, kind: "proto", value: tok})
				neg = false
			case "port", "src", "dst":
				if tok == "src" || tok == "dst" {
					continue
				}
				if i+1 < len(tokens) {
					if p, err := strconv.Atoi(tokens[i+1]); err == nil {
						terms = append(terms, filterTerm{negate: neg, kind: "port", port: p})
						i++
					}
				}
				neg = false
			case "host":
				if i+1 < len(tokens) {
					terms = append(terms, filterTerm{negate: neg, kind: "host", value: tokens[i+1]})
					i++
				}
				neg = false
			}
		}
		if len(terms) > 0 {
			clauses = append(clauses, terms)
		}
	}
	return &PacketFilter{raw: expr, clauses: clauses}
}

// Match returns true if the packet tuple satisfies the filter.
func (f *PacketFilter) Match(proto, srcIP string, srcPort int, dstIP string, dstPort int) bool {
	if f == nil || len(f.clauses) == 0 {
		return true
	}
	for _, andClause := range f.clauses {
		clauseOK := true
		for _, term := range andClause {
			var matched bool
			switch term.kind {
			case "proto":
				matched = strings.EqualFold(proto, term.value)
			case "port":
				matched = srcPort == term.port || dstPort == term.port
			case "host":
				matched = strings.EqualFold(srcIP, term.value) || strings.EqualFold(dstIP, term.value)
			default:
				matched = true
			}
			if term.negate {
				matched = !matched
			}
			if !matched {
				clauseOK = false
				break
			}
		}
		if clauseOK {
			return true
		}
	}
	return false
}
