package output

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/engine"
	"gopkg.in/yaml.v3"
)

func sample() engine.Finding {
	f := engine.Finding{RuleID: "AEGIS-E01", Detector: engine.DetLLMEgress, Class: engine.ClassUnapprovedAPI, Severity: "low",
		Score: 0.95, Confidence: 0.93, Host: "10.0.0.5", Peer: "192.0.2.10", PeerName: "api.openai.com",
		FirstSeen: 1714557600, LastSeen: 1714557660.5, Title: "Unapproved host talks to LLM service openai (api)",
		Summary: "10.0.0.5 reached api.openai.com", Evidence: []string{"signals: sni×2"}, MITRE: []string{"T1071.001"},
		Tags: []string{"llm"}, Process: "python3 (pid 1)",
		Triage: engine.Triage{Why: "why", NextSteps: []string{"step"}, Suppress: "add to inventory"}}
	return engine.FinalizeFinding(f)
}

func get(m map[string]interface{}, path string) interface{} {
	var cur interface{} = m
	for _, k := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func TestECS(t *testing.T) {
	doc := ECS(sample())
	want := map[string]interface{}{
		"ecs.version": ECSVersion, "event.kind": "alert", "event.severity": 2, "rule.id": "AEGIS-E01",
		"source.ip": "10.0.0.5", "destination.ip": "192.0.2.10", "destination.domain": "api.openai.com",
		"aegis.detector": "llm_egress", "process.name": "python3 (pid 1)", "event.reason": "why",
	}
	for path, v := range want {
		if got := get(doc, path); got != v {
			t.Errorf("%s = %v, want %v", path, got, v)
		}
	}
	if ts := doc["@timestamp"].(string); !strings.HasPrefix(ts, "2024-05-01T10:01:00.5") {
		t.Errorf("@timestamp = %s", ts)
	}
	if _, err := json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	f := sample()
	f.Host, f.Peer, f.PeerName, f.Process, f.MITRE = "web01", "", "", "", nil
	doc = ECS(f)
	if get(doc, "source.address") != "web01" || doc["destination"] != nil || doc["process"] != nil || doc["threat"] != nil {
		t.Errorf("non-IP host / missing peer handled wrong: %v", doc)
	}
}

func TestOCSF(t *testing.T) {
	doc := OCSF(sample())
	if doc["class_uid"] != 2004 || doc["type_uid"] != 200401 || doc["severity_id"] != 2 || doc["severity"] != "Low" {
		t.Errorf("class/severity = %v %v %v %v", doc["class_uid"], doc["type_uid"], doc["severity_id"], doc["severity"])
	}
	if doc["confidence_score"] != 93 || doc["time"] != int64(1714557660500) {
		t.Errorf("confidence/time = %v %v", doc["confidence_score"], doc["time"])
	}
	if get(doc, "finding_info.analytic.uid") != "AEGIS-E01" || get(doc, "metadata.version") != OCSFVersion {
		t.Error("finding_info/metadata missing")
	}
	ev := doc["evidences"].([]map[string]interface{})[0]
	if ev["dst_endpoint"].(map[string]interface{})["hostname"] != "api.openai.com" {
		t.Errorf("evidence = %v", ev)
	}
	for _, sev := range []string{"info", "medium", "high", "critical"} {
		f := sample()
		f.Severity = sev
		if OCSF(f)["severity_id"].(int) < 1 {
			t.Errorf("severity %s not mapped", sev)
		}
	}
}

func TestConvert(t *testing.T) {
	for _, f := range Formats {
		if _, err := Convert(sample(), f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
		if !ValidFormat(f) {
			t.Errorf("%s should be valid", f)
		}
	}
	if v, _ := Convert(sample(), ""); v.(engine.Finding).RuleID != "AEGIS-E01" {
		t.Error("empty format should be native")
	}
	if _, err := Convert(sample(), "cef"); err == nil || ValidFormat("cef") {
		t.Error("unknown format should fail")
	}
}

func TestSigmaRulesParse(t *testing.T) {
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	levels := map[string]bool{"informational": true, "low": true, "medium": true, "high": true, "critical": true}
	for _, r := range SigmaRules {
		var doc map[string]interface{}
		if err := yaml.Unmarshal([]byte(r.Sigma()), &doc); err != nil {
			t.Fatalf("%s: invalid YAML: %v\n%s", r.RuleID, err, r.Sigma())
		}
		for _, k := range []string{"title", "id", "status", "description", "logsource", "detection", "level", "tags", "falsepositives"} {
			if doc[k] == nil {
				t.Errorf("%s: missing %s", r.RuleID, k)
			}
		}
		id := doc["id"].(string)
		if !uuid.MatchString(id) || seen[id] {
			t.Errorf("%s: bad or duplicate id %s", r.RuleID, id)
		}
		seen[id] = true
		if !levels[doc["level"].(string)] {
			t.Errorf("%s: level %v", r.RuleID, doc["level"])
		}
		sel := doc["detection"].(map[string]interface{})["selection"].(map[string]interface{})
		if sel["rule.id"] != r.RuleID {
			t.Errorf("%s: selection %v", r.RuleID, sel)
		}
		if again := r.Sigma(); again != r.Sigma() || sigmaUUID(r.RuleID) != id {
			t.Error("sigma output must be deterministic")
		}
	}
	// A title with a quote must still parse.
	r := SigmaRules[0]
	r.Title = "it's: tricky"
	var doc map[string]interface{}
	if err := yaml.Unmarshal([]byte(r.Sigma()), &doc); err != nil || doc["title"] != "it's: tricky" {
		t.Errorf("quoting: %v %v", err, doc["title"])
	}
}
