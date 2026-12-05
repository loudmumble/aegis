package detection

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// PhantomFinding represents a vulnerability or adversary finding exported by Phantom.
type PhantomFinding struct {
	ID             string    `json:"id"`
	Title          string    `json:"title"`
	Description    string    `json:"description"`
	Severity       string    `json:"severity"`
	Tags           []string  `json:"tags"`
	Classification string    `json:"classification"`
	MinConfidence  float64   `json:"min_confidence"`
	MeanIATRange   []float64 `json:"mean_iat_range"`
	CVMax          float64   `json:"cv_max"`
	RegularityMin  float64   `json:"regularity_min"`
	MinBytes       float64   `json:"min_bytes"`
}

// PhantomReport is the top-level JSON document produced by Phantom.
type PhantomReport struct {
	Findings []PhantomFinding `json:"findings"`
}

var safeIDRe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

func sanitizeRuleID(raw string, idx int) string {
	cleaned := safeIDRe.ReplaceAllString(strings.ToUpper(strings.TrimSpace(raw)), "-")
	cleaned = strings.Trim(cleaned, "-")
	if cleaned == "" {
		return fmt.Sprintf("PHANTOM-%03d", idx+1)
	}
	if !strings.HasPrefix(cleaned, "PHANTOM-") {
		cleaned = "PHANTOM-" + cleaned
	}
	return cleaned
}

func normalizeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(sev))
	default:
		return "medium"
	}
}

// IngestPhantomFindings parses a Phantom findings JSON file and converts each
// finding into an Aegis Rule. When dryRun is false, writes YAML rule files to rulesDir.
func IngestPhantomFindings(findingsPath, rulesDir string, dryRun bool) ([]Rule, []string, error) {
	data, err := os.ReadFile(findingsPath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading Phantom findings: %w", err)
	}

	var report PhantomReport
	if err := json.Unmarshal(data, &report); err != nil {
		// Also support a bare JSON array of findings
		var bare []PhantomFinding
		if err2 := json.Unmarshal(data, &bare); err2 != nil {
			return nil, nil, fmt.Errorf("parsing Phantom findings JSON: %w", err)
		}
		report.Findings = bare
	}
	if len(report.Findings) == 0 {
		return nil, nil, fmt.Errorf("no findings present in %s", findingsPath)
	}

	if !dryRun {
		if err := os.MkdirAll(rulesDir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("creating rules dir: %w", err)
		}
	}

	var rules []Rule
	var written []string

	for i, f := range report.Findings {
		ruleID := sanitizeRuleID(f.ID, i)
		name := strings.TrimSpace(f.Title)
		if name == "" {
			name = "Phantom Finding " + ruleID
		}
		desc := strings.TrimSpace(f.Description)
		if desc == "" {
			desc = "Auto-generated from Phantom finding " + ruleID
		}
		sev := normalizeSeverity(f.Severity)
		tags := append([]string{"phantom"}, f.Tags...)

		cond := make(map[string]interface{})
		if f.Classification != "" {
			cond["classification"] = strings.ToLower(f.Classification)
		} else {
			cond["classification"] = "agent"
		}
		if f.MinConfidence > 0 {
			cond["min_confidence"] = f.MinConfidence
		} else {
			cond["min_confidence"] = 0.6
		}
		if len(f.MeanIATRange) == 2 {
			cond["mean_iat_range"] = f.MeanIATRange
		}
		if f.CVMax > 0 {
			cond["cv_max"] = f.CVMax
		}
		if f.RegularityMin > 0 {
			cond["regularity_min"] = f.RegularityMin
		}
		if f.MinBytes > 0 {
			cond["min_bytes"] = f.MinBytes
		}

		rule := Rule{
			ID:          ruleID,
			Name:        name,
			Description: desc,
			Severity:    sev,
			Tags:        tags,
			Enabled:     true,
			Conditions:  cond,
		}
		rules = append(rules, rule)

		if !dryRun {
			outPath := filepath.Join(rulesDir, strings.ToLower(ruleID)+".yaml")
			yamlContent := formatRuleYAML(rule)
			if err := os.WriteFile(outPath, []byte(yamlContent), 0o600); err != nil {
				return nil, nil, fmt.Errorf("writing rule %s: %w", outPath, err)
			}
			written = append(written, outPath)
		}
	}

	return rules, written, nil
}

func formatRuleYAML(r Rule) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("id: %q\n", r.ID))
	sb.WriteString(fmt.Sprintf("name: %q\n", r.Name))
	sb.WriteString(fmt.Sprintf("description: %q\n", r.Description))
	sb.WriteString(fmt.Sprintf("severity: %q\n", r.Severity))
	sb.WriteString("enabled: true\n")
	sb.WriteString("tags:\n")
	for _, t := range r.Tags {
		sb.WriteString(fmt.Sprintf("  - %q\n", t))
	}
	sb.WriteString("conditions:\n")
	for k, v := range r.Conditions {
		switch val := v.(type) {
		case string:
			sb.WriteString(fmt.Sprintf("  %s: %q\n", k, val))
		case []float64:
			sb.WriteString(fmt.Sprintf("  %s: [%g, %g]\n", k, val[0], val[1]))
		default:
			sb.WriteString(fmt.Sprintf("  %s: %v\n", k, val))
		}
	}
	return sb.String()
}
