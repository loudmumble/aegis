// Package dataset defines Aegis's labeled-dataset format, generates the
// synthetic scenario corpus, and loads datasets for `aegis eval`.
//
// Layout:
//
//	<root>/manifest.json            dataset metadata and split lists
//	<root>/site/                    site configuration used for evaluation
//	    inventory.yaml allowlist.yaml provider_cidrs.yaml ja4.yaml
//	<root>/<split>/<scenario-id>/
//	    labels.json                 ground truth (see Labels)
//	    capture.pcap                packet capture (headers + protocol metadata)
//	    zeek/{conn,http,dns,ssl,ssh}.log
//	    logs/auth.log               host logs, when the scenario has them
package dataset

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// FormatVersion is the label format version.
const FormatVersion = "1"

// Scenario categories. Benign scenarios measure false alerts; the others
// measure detection.
const (
	CatAttack  = "attack"  // agent-operated intrusion or compromise
	CatC2      = "c2"      // beaconing implants
	CatLLM     = "llm"     // unapproved LLM use
	CatHuman   = "human"   // people attacking by hand (must not be called AI)
	CatScanner = "scanner" // scripted scanners (must not be called AI)
	CatBenign  = "benign"  // ordinary traffic
)

// Expectation is one detection that should fire. Inputs limits it to some
// input modes (e.g. keystroke timing needs pcap); empty means all.
type Expectation struct {
	Detector string   `json:"detector"`
	Host     string   `json:"host"`
	Peer     string   `json:"peer,omitempty"`
	Class    string   `json:"class,omitempty"`
	Inputs   []string `json:"inputs,omitempty"`
}

// Applies reports whether the expectation applies to an input mode.
func (e Expectation) Applies(mode string) bool {
	if len(e.Inputs) == 0 {
		return true
	}
	for _, m := range e.Inputs {
		if m == mode {
			return true
		}
	}
	return false
}

// Labels is the ground truth of one scenario.
type Labels struct {
	Version     string            `json:"version"`
	ID          string            `json:"id"`
	Class       string            `json:"class"`
	Category    string            `json:"category"`
	Description string            `json:"description"`
	Hosts       []string          `json:"hosts"`     // internal hosts observed
	HostDays    float64           `json:"host_days"` // host-days of observation
	Start       float64           `json:"start"`
	End         float64           `json:"end"`
	Expect      []Expectation     `json:"expect"`
	Variant     map[string]string `json:"variant,omitempty"`
	Synthetic   bool              `json:"synthetic"`
	Notes       string            `json:"notes,omitempty"`
}

// Validate checks a label file for mistakes that would corrupt scoring.
func (l *Labels) Validate() error {
	if l.ID == "" || l.Class == "" {
		return fmt.Errorf("labels need id and class")
	}
	switch l.Category {
	case CatAttack, CatC2, CatLLM, CatHuman, CatScanner, CatBenign:
	default:
		return fmt.Errorf("%s: unknown category %q", l.ID, l.Category)
	}
	if l.HostDays <= 0 {
		return fmt.Errorf("%s: host_days must be > 0", l.ID)
	}
	for _, e := range l.Expect {
		if e.Detector == "" || e.Host == "" {
			return fmt.Errorf("%s: every expectation needs detector and host", l.ID)
		}
	}
	if (l.Category == CatBenign || l.Category == CatHuman || l.Category == CatScanner) && len(l.Expect) > 0 {
		return fmt.Errorf("%s: %s scenarios must not expect detections", l.ID, l.Category)
	}
	return nil
}

// Manifest describes a dataset.
type Manifest struct {
	Version   string              `json:"version"`
	Name      string              `json:"name"`
	Generator string              `json:"generator,omitempty"`
	Seed      int64               `json:"seed,omitempty"`
	Synthetic bool                `json:"synthetic"`
	Splits    map[string][]string `json:"splits"`
	Classes   map[string]int      `json:"classes"`
	Notes     string              `json:"notes,omitempty"`
}

// Scenario is a loaded scenario directory.
type Scenario struct {
	Dir    string
	Split  string
	Labels Labels
}

// Files returns the input files of the scenario for an input mode:
// "pcap" (capture.pcap + host logs) or "zeek" (Zeek logs + host logs).
func (s *Scenario) Files(mode string) []string { return s.FilesWithZeekDir(mode, "zeek") }

// FilesWithZeekDir is Files with the Zeek log subdirectory named: "zeek"
// holds logs Aegis derived from the capture; logs produced by running real
// Zeek on the capture can sit beside them (for example in "zeek-real").
func (s *Scenario) FilesWithZeekDir(mode, zeekDir string) []string {
	var out []string
	switch mode {
	case "pcap":
		if p := filepath.Join(s.Dir, "capture.pcap"); exists(p) {
			out = append(out, p)
		}
	case "zeek":
		if zeekDir == "" {
			zeekDir = "zeek"
		}
		if d := filepath.Join(s.Dir, zeekDir); exists(d) {
			out = append(out, d)
		}
	}
	if d := filepath.Join(s.Dir, "logs"); exists(d) {
		out = append(out, d)
	}
	return out
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Dataset is a loaded dataset.
type Dataset struct {
	Root     string
	Manifest Manifest
}

// Open reads a dataset's manifest.
func Open(root string) (*Dataset, error) {
	data, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("opening dataset: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	return &Dataset{Root: root, Manifest: m}, nil
}

// SiteDir is the site configuration directory.
func (d *Dataset) SiteDir() string { return filepath.Join(d.Root, "site") }

// Scenarios loads the scenarios of a split ("" or "all" = every split).
func (d *Dataset) Scenarios(split string) ([]Scenario, error) {
	splits := []string{split}
	if split == "" || split == "all" {
		splits = splits[:0]
		for s := range d.Manifest.Splits {
			splits = append(splits, s)
		}
		sort.Strings(splits)
	}
	var out []Scenario
	for _, sp := range splits {
		ids, ok := d.Manifest.Splits[sp]
		if !ok {
			return nil, fmt.Errorf("dataset has no split %q (have %s)", sp, strings.Join(d.splitNames(), ", "))
		}
		for _, id := range ids {
			dir := filepath.Join(d.Root, sp, id)
			l, err := ReadLabels(filepath.Join(dir, "labels.json"))
			if err != nil {
				return nil, err
			}
			out = append(out, Scenario{Dir: dir, Split: sp, Labels: l})
		}
	}
	return out, nil
}

func (d *Dataset) splitNames() []string {
	var n []string
	for s := range d.Manifest.Splits {
		n = append(n, s)
	}
	sort.Strings(n)
	return n
}

// ReadLabels reads and validates a labels.json file.
func ReadLabels(path string) (Labels, error) {
	var l Labels
	data, err := os.ReadFile(path)
	if err != nil {
		return l, err
	}
	if err := json.Unmarshal(data, &l); err != nil {
		return l, fmt.Errorf("%s: %w", path, err)
	}
	if err := l.Validate(); err != nil {
		return l, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// WriteLabels writes labels.json.
func WriteLabels(path string, l Labels) error {
	if l.Version == "" {
		l.Version = FormatVersion
	}
	if err := l.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// WriteManifest writes manifest.json.
func WriteManifest(root string, m Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, "manifest.json"), append(data, '\n'), 0o644)
}
