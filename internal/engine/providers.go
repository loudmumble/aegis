package engine

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Provider categories.
const (
	CatAPI       = "api"       // model APIs used by programs and agents
	CatProxy     = "proxy"     // LLM routers and gateways (OpenRouter, ...)
	CatCoding    = "coding"    // coding assistants' backends (Copilot, Cursor, ...)
	CatChat      = "chat"      // consumer chat sites used by people in a browser
	CatInference = "inference" // self-hosted inference servers (Ollama, vLLM, ...)
)

// Provider is one LLM service and the domains it is reached on.
type Provider struct {
	Name     string   `yaml:"name" json:"name"`
	Category string   `yaml:"category" json:"category"`
	Domains  []string `yaml:"domains" json:"domains"`
}

// BuiltinProviders is the maintained list of LLM provider, proxy and chat
// domains. Patterns: "example.com" matches it and its subdomains,
// "*.example.com" matches subdomains only, and "a.*.b.com" matches one or
// more labels in place of "*". Add or override entries with
// detect.egress.providers_file.
var BuiltinProviders = []Provider{
	{"openai", CatAPI, []string{"api.openai.com"}},
	{"anthropic", CatAPI, []string{"api.anthropic.com"}},
	{"google-gemini", CatAPI, []string{"generativelanguage.googleapis.com"}},
	{"google-vertex", CatAPI, []string{"*-aiplatform.googleapis.com", "aiplatform.googleapis.com"}},
	{"azure-openai", CatAPI, []string{"*.openai.azure.com", "*.services.ai.azure.com", "*.cognitiveservices.azure.com"}},
	{"aws-bedrock", CatAPI, []string{"bedrock-runtime.*.amazonaws.com"}},
	{"mistral", CatAPI, []string{"api.mistral.ai", "codestral.mistral.ai"}},
	{"cohere", CatAPI, []string{"api.cohere.ai", "api.cohere.com"}},
	{"groq", CatAPI, []string{"api.groq.com"}},
	{"together", CatAPI, []string{"api.together.xyz", "api.together.ai"}},
	{"deepseek", CatAPI, []string{"api.deepseek.com"}},
	{"xai", CatAPI, []string{"api.x.ai"}},
	{"perplexity-api", CatAPI, []string{"api.perplexity.ai"}},
	{"fireworks", CatAPI, []string{"api.fireworks.ai"}},
	{"replicate", CatAPI, []string{"api.replicate.com"}},
	{"huggingface", CatAPI, []string{"api-inference.huggingface.co", "router.huggingface.co"}},
	{"cerebras", CatAPI, []string{"api.cerebras.ai"}},
	{"sambanova", CatAPI, []string{"api.sambanova.ai"}},
	{"moonshot", CatAPI, []string{"api.moonshot.ai", "api.moonshot.cn"}},
	{"alibaba-dashscope", CatAPI, []string{"dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com"}},
	{"ai21", CatAPI, []string{"api.ai21.com"}},
	{"openrouter", CatProxy, []string{"openrouter.ai"}},
	{"cloudflare-ai-gateway", CatProxy, []string{"gateway.ai.cloudflare.com"}},
	{"portkey", CatProxy, []string{"api.portkey.ai"}},
	{"helicone", CatProxy, []string{"oai.helicone.ai", "anthropic.helicone.ai", "gateway.helicone.ai"}},
	{"github-copilot", CatCoding, []string{"api.githubcopilot.com", "*.githubcopilot.com", "copilot-proxy.githubusercontent.com"}},
	{"cursor", CatCoding, []string{"api2.cursor.sh", "api3.cursor.sh", "repo42.cursor.sh"}},
	{"codeium", CatCoding, []string{"server.codeium.com", "inference.codeium.com"}},
	{"chatgpt", CatChat, []string{"chatgpt.com", "chat.openai.com"}},
	{"claude-ai", CatChat, []string{"claude.ai"}},
	{"gemini-app", CatChat, []string{"gemini.google.com"}},
	{"mistral-chat", CatChat, []string{"chat.mistral.ai"}},
	{"deepseek-chat", CatChat, []string{"chat.deepseek.com"}},
	{"perplexity", CatChat, []string{"www.perplexity.ai", "perplexity.ai"}},
	{"copilot-microsoft", CatChat, []string{"copilot.microsoft.com"}},
	{"grok", CatChat, []string{"grok.com"}},
	{"poe", CatChat, []string{"poe.com"}},
}

// inferencePaths are HTTP request paths of LLM inference APIs, used to spot
// self-hosted servers and cleartext proxies.
var inferencePaths = regexp.MustCompile(`^/(v1/chat/completions|v1/completions|v1/messages|v1/responses|api/generate|api/chat|v1beta/models/[^/]+:(stream)?[gG]enerateContent|openai/deployments/[^/]+/chat/completions)(\?|$)`)

// inferencePorts are default ports of self-hosted inference servers.
var inferencePorts = map[int]string{11434: "ollama", 1234: "lm-studio"}

// ProviderCatalog matches domains to providers. The longest matching pattern wins.
type ProviderCatalog struct {
	entries []catalogEntry
	cidrs   map[string]*netSet
	names   []string
}

type catalogEntry struct {
	pattern  string
	provider Provider
}

// NewProviderCatalog builds the catalog from the built-in list, an optional
// providers file and an optional provider CIDR file.
func NewProviderCatalog(providersFile, cidrFile string) (*ProviderCatalog, error) {
	provs := append([]Provider(nil), BuiltinProviders...)
	if providersFile != "" {
		data, err := os.ReadFile(providersFile)
		if err != nil {
			return nil, fmt.Errorf("providers file: %w", err)
		}
		var extra struct {
			Providers []Provider `yaml:"providers"`
		}
		if err := yaml.Unmarshal(data, &extra); err != nil {
			return nil, fmt.Errorf("providers file %s: %w", providersFile, err)
		}
		byName := map[string]int{}
		for i, p := range provs {
			byName[p.Name] = i
		}
		for _, p := range extra.Providers {
			if p.Name == "" || len(p.Domains) == 0 {
				return nil, fmt.Errorf("providers file %s: every provider needs a name and domains", providersFile)
			}
			if !validCategory(p.Category) {
				return nil, fmt.Errorf("providers file %s: provider %s has unknown category %q", providersFile, p.Name, p.Category)
			}
			if i, ok := byName[p.Name]; ok {
				provs[i] = p
			} else {
				provs = append(provs, p)
			}
		}
	}
	pc := &ProviderCatalog{cidrs: map[string]*netSet{}}
	for _, p := range provs {
		pc.names = append(pc.names, p.Name)
		for _, d := range p.Domains {
			pc.entries = append(pc.entries, catalogEntry{pattern: strings.ToLower(d), provider: p})
		}
	}
	sort.SliceStable(pc.entries, func(i, j int) bool { return len(pc.entries[i].pattern) > len(pc.entries[j].pattern) })
	if cidrFile != "" {
		data, err := os.ReadFile(cidrFile)
		if err != nil {
			return nil, fmt.Errorf("provider CIDR file: %w", err)
		}
		var m map[string][]string
		if err := yaml.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("provider CIDR file %s: %w", cidrFile, err)
		}
		for name, specs := range m {
			ns, err := newNetSet(specs)
			if err != nil {
				return nil, fmt.Errorf("provider CIDR file %s: %s: %w", cidrFile, name, err)
			}
			pc.cidrs[name] = ns
		}
	}
	return pc, nil
}

func validCategory(c string) bool {
	switch c {
	case CatAPI, CatProxy, CatCoding, CatChat, CatInference:
		return true
	}
	return false
}

// Match returns the provider for a domain name.
func (pc *ProviderCatalog) Match(name string) (Provider, bool) {
	if name == "" {
		return Provider{}, false
	}
	for _, e := range pc.entries {
		if domainMatch(name, e.pattern) {
			return e.provider, true
		}
	}
	return Provider{}, false
}

// MatchIP returns the provider whose configured IP ranges contain ip.
func (pc *ProviderCatalog) MatchIP(ip string) (Provider, bool) {
	names := make([]string, 0, len(pc.cidrs))
	for n := range pc.cidrs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if pc.cidrs[n].contains(ip) {
			for _, e := range pc.entries {
				if e.provider.Name == n {
					return e.provider, true
				}
			}
			return Provider{Name: n, Category: CatAPI}, true
		}
	}
	return Provider{}, false
}

// Inventory lists hosts approved to use LLM services.
type Inventory struct {
	entries []inventoryEntry
}

type inventoryEntry struct {
	nets      *netSet
	providers map[string]bool // empty = any provider
	note      string
}

// inventoryFile is the on-disk format:
//
//	approved:
//	  - host: 10.1.2.3            # IP or CIDR
//	    providers: [openai]       # optional; omitted = any provider
//	    note: build server
//	  - host: 10.20.0.0/16
type inventoryFile struct {
	Approved []struct {
		Host      string   `yaml:"host"`
		Providers []string `yaml:"providers"`
		Note      string   `yaml:"note"`
	} `yaml:"approved"`
}

// LoadInventory reads an inventory file. An empty path gives an empty
// inventory (no host is approved).
func LoadInventory(path string) (*Inventory, error) {
	inv := &Inventory{}
	if path == "" {
		return inv, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	var f inventoryFile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("inventory %s: %w", path, err)
	}
	for i, a := range f.Approved {
		ns, err := newNetSet([]string{a.Host})
		if err != nil || a.Host == "" {
			return nil, fmt.Errorf("inventory %s: entry %d: host %q is not an IP or CIDR", path, i+1, a.Host)
		}
		e := inventoryEntry{nets: ns, providers: map[string]bool{}, note: a.Note}
		for _, p := range a.Providers {
			e.providers[p] = true
		}
		inv.entries = append(inv.entries, e)
	}
	return inv, nil
}

// Approved reports whether host may use provider, and the matching note.
func (inv *Inventory) Approved(host, provider string) (bool, string) {
	if inv == nil {
		return false, ""
	}
	for _, e := range inv.entries {
		if e.nets.contains(host) && (len(e.providers) == 0 || e.providers[provider]) {
			return true, e.note
		}
	}
	return false, ""
}

// Len returns the number of inventory entries.
func (inv *Inventory) Len() int {
	if inv == nil {
		return 0
	}
	return len(inv.entries)
}

// JA4List maps JA4 fingerprints to client labels (e.g. "python-httpx").
type JA4List map[string]string

// LoadJA4List reads a YAML map of fingerprint → label. Empty path = empty list.
func LoadJA4List(path string) (JA4List, error) {
	l := JA4List{}
	if path == "" {
		return l, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("ja4 file: %w", err)
	}
	var f struct {
		Fingerprints map[string]string `yaml:"fingerprints"`
	}
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("ja4 file %s: %w", path, err)
	}
	ja4re := regexp.MustCompile(`^[tqd][0-9s][0-9a-z][di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	for fp, label := range f.Fingerprints {
		if !ja4re.MatchString(fp) {
			return nil, fmt.Errorf("ja4 file %s: %q is not a JA4 fingerprint", path, fp)
		}
		l[fp] = label
	}
	return l, nil
}
