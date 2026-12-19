# Tuning

## Approved LLM hosts (inventory)

```yaml
# inventory.yaml  (detect.egress.inventory_file or --inventory)
approved:
  - host: 10.20.0.0/16          # IP or CIDR
    note: developer VLAN        # any provider
  - host: 10.1.2.3
    providers: [openai, anthropic]
    note: build server
```

Provider names are listed in `internal/engine/providers.go` (`openai`,
`anthropic`, `azure-openai`, `aws-bedrock`, `openrouter`, `github-copilot`,
...). Add your own (for example an internal gateway) with
`detect.egress.providers_file`:

```yaml
providers:
  - name: corp-llm-gateway
    category: proxy             # api, proxy, coding, chat, inference
    domains: [llm.corp.example]
```

Provider IP ranges (for traffic without SNI or DNS) go in
`detect.egress.provider_cidrs_file`:

```yaml
openai: [192.0.2.0/28]
```

## Allowlist

```yaml
# allowlist.yaml  (detect.allowlist.file or --allowlist)
hosts: [10.0.5.10, 10.0.6.0/24]            # monitoring, scanners you run
domains: ["*.update.vendor.example", metrics.saas.example]
ports: ["123/udp", "5353/udp"]
ja4: [t13d1516h2_8daaf6152771_e5627efa2ab1]
```

`domains` entries match the name and its subdomains; `*.x` matches
subdomains only. Each finding's triage text includes the exact line that
would suppress it.

## Severity

`detect.correlation.single_signal_severity` (default `low`) is the severity
of a finding with one signal. Correlated leads are `medium` (operator
behavior + beaconing), `high` (LLM egress + one of them) or `critical`
(all three).

## Research mode

`--research` (or `detect.research_mode: true`) also runs the original
token-cadence rules AEGIS-001…009. They are uncalibrated and noisy on
real traffic (on the synthetic benchmark: 3.6 false alerts per host-week
and every human attacker labeled as an AI agent), so they are off by
default and never feed correlation.
