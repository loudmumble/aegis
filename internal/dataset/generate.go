package dataset

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/events"
	"github.com/loudmumble/aegis/internal/ingest"
	"gopkg.in/yaml.v3"
)

// GenOptions controls synthetic dataset generation.
type GenOptions struct {
	Seed     int64
	PerClass int      // scenarios per class per split
	Splits   []string // default: train, test
	Classes  []string // default: all
	Workers  int
	// FullPayload writes untruncated captures (zero-filled payloads) so
	// that tools which reassemble streams, such as Zeek, can parse every
	// message. Captures are several times larger.
	FullPayload bool
}

// Generate writes a synthetic labeled dataset to root. Splits get disjoint
// random seeds, so the test split is held out from anything tuned on train.
func Generate(root string, o GenOptions) (*Manifest, error) {
	if o.PerClass <= 0 {
		o.PerClass = 8
	}
	if len(o.Splits) == 0 {
		o.Splits = []string{"train", "test"}
	}
	if o.Workers <= 0 {
		o.Workers = runtime.NumCPU()
	}
	classes := Classes
	if len(o.Classes) > 0 {
		classes = nil
		for _, name := range o.Classes {
			found := false
			for _, c := range Classes {
				if c.Name == name {
					classes = append(classes, c)
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("unknown scenario class %q", name)
			}
		}
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	if err := WriteSite(filepath.Join(root, "site")); err != nil {
		return nil, err
	}
	m := &Manifest{Version: FormatVersion, Name: "aegis-synthetic", Generator: "aegis dataset generate", Seed: o.Seed, Synthetic: true,
		Splits: map[string][]string{}, Classes: map[string]int{},
		Notes: "Synthetic traffic from Aegis's scenario generators. Zeek logs are derived from the pcap by Aegis's own converter, not by Zeek. " +
			"Each scenario stands for one host-day containing that activity (host_days in labels.json). Validate on real lab captures before trusting rates."}
	type job struct {
		split string
		spec  ClassSpec
		idx   int
	}
	var jobs []job
	for _, sp := range o.Splits {
		for _, c := range classes {
			for i := 0; i < o.PerClass; i++ {
				jobs = append(jobs, job{sp, c, i})
			}
		}
	}
	errs := make([]error, len(jobs))
	ids := make([]string, len(jobs))
	var wg sync.WaitGroup
	ch := make(chan int)
	for w := 0; w < o.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				j := jobs[i]
				id := fmt.Sprintf("%s-%03d", j.spec.Name, j.idx+1)
				ids[i] = id
				errs[i] = generateScenario(filepath.Join(root, j.split, id), id, j.spec, scenarioSeed(o.Seed, j.split, j.spec.Name, j.idx), o.FullPayload)
			}
		}()
	}
	for i := range jobs {
		ch <- i
	}
	close(ch)
	wg.Wait()
	for i, j := range jobs {
		if errs[i] != nil {
			return nil, fmt.Errorf("%s/%s: %w", j.split, ids[i], errs[i])
		}
		m.Splits[j.split] = append(m.Splits[j.split], ids[i])
		if j.split == o.Splits[0] {
			m.Classes[j.spec.Name]++
		}
	}
	for _, s := range m.Splits {
		sort.Strings(s)
	}
	return m, WriteManifest(root, *m)
}

func scenarioSeed(seed int64, split, class string, idx int) int64 {
	h := fnv.New64a()
	fmt.Fprintf(h, "%d/%s/%s/%d", seed, split, class, idx)
	return int64(h.Sum64() & 0x7fffffffffffffff)
}

func generateScenario(dir, id string, spec ClassSpec, seed int64, fullPayload bool) error {
	start := baseTime + float64(seed%(28*86400))
	b := newBuilder(seed, start)
	l := Labels{Version: FormatVersion, ID: id, Class: spec.Name, Category: spec.Category, Description: spec.Description,
		Variant: map[string]string{}, Synthetic: true}
	spec.gen(b, &l)
	b.sortPackets()
	if err := os.MkdirAll(filepath.Join(dir, "zeek"), 0o755); err != nil {
		return err
	}
	pcapPath := filepath.Join(dir, "capture.pcap")
	write := capture.WritePcapFileTruncated
	if fullPayload {
		write = capture.WritePcapFile
	}
	if err := write(pcapPath, b.pkts); err != nil {
		return err
	}
	pr, err := ingest.ReadPcapFile(pcapPath, 30)
	if err != nil {
		return err
	}
	set := pr.Events
	set.SSH = append(set.SSH, b.ssh...)
	for i := range set.SSH {
		if set.SSH[i].UID == "" {
			set.SSH[i].UID = fmt.Sprintf("G%06d", i+1)
		}
	}
	for _, kind := range ingest.ZeekKinds {
		if ingest.KindCount(set, kind) == 0 {
			continue
		}
		f, err := os.Create(filepath.Join(dir, "zeek", kind+".log"))
		if err != nil {
			return err
		}
		if err := ingest.WriteZeek(f, kind, set); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if len(b.auth) > 0 {
		if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
			return err
		}
		if err := writeAuthLog(filepath.Join(dir, "logs", "auth.log"), b.auth); err != nil {
			return err
		}
	}
	lo, hi := set.TimeRange()
	if lo == 0 {
		lo, hi = b.start, b.end
	}
	l.Start, l.End = lo, hi
	l.Hosts = b.internalHosts()
	days := math.Max(1, math.Ceil((hi-lo)/86400))
	l.HostDays = float64(len(l.Hosts)) * days
	if l.HostDays == 0 {
		l.HostDays = days
	}
	if len(l.Variant) == 0 {
		l.Variant = nil
	}
	return WriteLabels(filepath.Join(dir, "labels.json"), l)
}

func writeAuthLog(path string, auth []events.Auth) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	sort.SliceStable(auth, func(i, j int) bool { return auth[i].TS < auth[j].TS })
	for i, a := range auth {
		ts := time.Unix(0, int64(a.TS*1e9)).UTC().Format("2006-01-02T15:04:05.000000-07:00")
		if a.Success {
			fmt.Fprintf(w, "%s %s sshd[%d]: Accepted %s for %s from %s port %d ssh2\n", ts, a.Host, 2000+i, a.Method, a.User, a.SrcIP, 40000+i%20000)
		} else {
			fmt.Fprintf(w, "%s %s sshd[%d]: Failed %s for %s from %s port %d ssh2\n", ts, a.Host, 2000+i, a.Method, a.User, a.SrcIP, 40000+i%20000)
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// WriteSite writes the site configuration that evaluation uses: the
// approved LLM inventory, allowlist, provider IP ranges and JA4 list.
func WriteSite(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := map[string]interface{}{
		"inventory.yaml": map[string]interface{}{"approved": []map[string]interface{}{
			{"host": devSubnet, "note": "developer workstations (approved for LLM APIs and Copilot)"},
		}},
		"allowlist.yaml": config.AllowlistConfig{
			Hosts:   []string{pbxIP, monitorIP},
			Domains: []string{"update.osvendor.example", "update.distro.example", "metrics-saas.example", "apm-vendor.example"},
		},
		"provider_cidrs.yaml": map[string][]string{"openai": {providerCIDR}},
		"ja4.yaml": map[string]interface{}{"fingerprints": map[string]string{
			ClientJA4("x.example", []string{"h2", "http/1.1"}, "python-httpx"): "python-httpx (common in agent frameworks)",
			ClientJA4("", []string{"h2", "http/1.1"}, "python-httpx"):          "python-httpx (common in agent frameworks)",
		}},
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		data, err := yaml.Marshal(files[n])
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, n), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// SiteDetectConfig returns detector settings that use a site directory's
// files. Missing files are skipped.
func SiteDetectConfig(siteDir string, base config.DetectConfig) config.DetectConfig {
	d := base
	set := func(name string, dst *string) {
		p := filepath.Join(siteDir, name)
		if _, err := os.Stat(p); err == nil {
			*dst = p
		}
	}
	set("inventory.yaml", &d.Egress.InventoryFile)
	set("allowlist.yaml", &d.Allowlist.File)
	set("provider_cidrs.yaml", &d.Egress.ProviderCIDRsFile)
	set("ja4.yaml", &d.Egress.JA4File)
	return d
}
