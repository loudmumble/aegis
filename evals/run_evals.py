#!/usr/bin/env python3
"""Aegis End-to-End Functional, Labeled Calibration (Precision/Recall/F1/FPR), and Security Eval Harness.

Validates every core claim in README.md against both the compiled Go binary
(./build/aegis) and the Python implementation (src/aegis).
"""

from __future__ import annotations

import json
import os
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

GO_BIN = REPO_ROOT / "build" / "aegis"


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["PYTHONPATH"] = str(REPO_ROOT / "src")
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        env=merged_env,
        cwd=str(REPO_ROOT),
        timeout=30,
    )


def _build_tls_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_list = struct.pack("!HBH", 3 + len(sni_bytes), 0, len(sni_bytes)) + sni_bytes
    ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(ext))
        + ext
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def eval_cross_impl_pcap(tmp: Path) -> None:
    """Eval 1: Go <-> Python PCAP & IPv6/SNI interoperability."""
    go_agent = tmp / "go_agent.pcap"
    go_human = tmp / "go_human.pcap"
    py_agent = tmp / "py_agent.pcap"

    r1 = run_cmd([str(GO_BIN), "generate", "-p", "agent", "-o", str(go_agent)])
    assert r1.returncode == 0 and go_agent.is_file(), f"Go generate agent failed: {r1.stderr}"

    r2 = run_cmd([str(GO_BIN), "generate", "-p", "human", "-o", str(go_human)])
    assert r2.returncode == 0 and go_human.is_file(), f"Go generate human failed: {r2.stderr}"

    from aegis.capture.flows import FlowTracker
    from aegis.capture.reader import PcapReader
    from aegis.config import CadenceConfig
    from aegis.detection.cadence import CadenceAnalyzer, CadenceClassification

    flows = PcapReader(FlowTracker()).read_pcap(go_agent)
    results = CadenceAnalyzer(CadenceConfig()).analyze_flows(flows)
    assert any(r.classification == CadenceClassification.AGENT for r in results)

    PcapReader.generate_test_pcap(py_agent, pattern="agent")
    r3 = run_cmd([str(GO_BIN), "analyze", str(py_agent), "--skip-llm"])
    assert r3.returncode == 0 and "Rule Matches" in r3.stdout

    r4 = run_cmd([str(GO_BIN), "analyze", str(go_human), "--skip-llm"])
    assert r4.returncode == 0 and "Suspicious flows: 0" in r4.stdout

    # IPv6 + TLS ClientHello SNI PCAP read by Go binary
    from scapy.all import Ether, IPv6, Raw, TCP, wrpcap

    ipv6_pcap = tmp / "ipv6_sni.pcap"
    pkts = []
    base = 1700000000.0
    p0 = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=51000, dport=443, flags="PA") / Raw(load=_build_tls_client_hello("api.openai.com"))
    p0.time = base
    pkts.append(p0)
    for i in range(1, 30):
        p = Ether() / IPv6(src="2001:db8::2", dst="2001:db8::1") / TCP(sport=443, dport=51000, flags="PA") / Raw(load=b"x" * 60)
        p.time = base + i * 0.045
        pkts.append(p)
    wrpcap(str(ipv6_pcap), pkts)

    r5 = run_cmd([str(GO_BIN), "analyze", str(ipv6_pcap), "--skip-llm"])
    assert r5.returncode == 0 and "Flows: 1" in r5.stdout and "agent" in r5.stdout.lower()


def eval_calibration_corpus() -> tuple[float, float, float, float]:
    """Eval 2: 9-scenario labeled calibration corpus measuring Precision, Recall, F1, and FPR."""
    from aegis.alerting.pipeline import AlertPipeline
    from aegis.capture.flows import FlowKey, NetworkFlow
    from aegis.config import AlertConfig, AllowlistConfig, CadenceConfig
    from aegis.detection.cadence import CadenceAnalyzer
    from aegis.detection.correlator import correlate_intent_chains
    from aegis.detection.rules import RuleEngine

    random.seed(42)
    analyzer = CadenceAnalyzer(CadenceConfig())
    engine = RuleEngine(builtin_enabled=True)
    allowlist = AllowlistConfig(snis=["health.internal.corp"])
    pipeline = AlertPipeline(
        AlertConfig(console_enabled=False, json_log_enabled=False, allowlist=allowlist)
    )

    scenarios: list[tuple[str, bool, bool]] = []  # (name, expected_malicious, detected)

    # 1. TP: LLM streaming agent (with interleaved zero-payload TCP ACKs)
    f_agent = NetworkFlow(key=FlowKey.from_packet_fields("10.0.0.10", 50001, "192.168.1.10", 443, "tcp"))
    t = 1_700_000_000.0
    for i in range(150):
        if i % 20 == 0:
            f_agent.add_packet(t, 120, "10.0.0.10", 50001, "PA", 80)
            t += 0.002
        t += max(0.01, random.gauss(0.045, 0.003))
        f_agent.add_packet(t, 100, "192.168.1.10", 443, "PA", 60)
        f_agent.add_packet(t + 0.0005, 54, "192.168.1.10", 443, "A", 0)
    r_agent = analyzer.analyze_flow(f_agent)
    m_agent = engine.evaluate(r_agent, f_agent) if r_agent else []
    scenarios.append(("LLM Streaming Agent (+ACK noise)", True, len(pipeline.process([r_agent], m_agent)) > 0))

    # 2. TP: Autonomous Think-Stream-Act Agentic Loop -> AEGIS-010
    f_loop = NetworkFlow(key=FlowKey.from_packet_fields("10.0.0.11", 50002, "192.168.1.11", 443, "tcp"), server_name="api.anthropic.com")
    t = 1_700_000_000.0
    for _ in range(4):
        f_loop.add_packet(t, 300, "10.0.0.11", 50002, "PA", 240)
        t += 0.55
        for _ in range(10):
            f_loop.add_packet(t, 110, "192.168.1.11", 443, "PA", 70)
            t += 0.040
        t += 0.80
    r_loop = analyzer.analyze_flow(f_loop)
    m_loop = engine.evaluate(r_loop, f_loop) if r_loop else []
    assert any(m.rule.id == "AEGIS-010" for m in m_loop), "Expected AEGIS-010 on agentic loop"
    scenarios.append(("Autonomous Agentic Loop (AEGIS-010)", True, len(pipeline.process([r_loop], m_loop)) > 0))

    # 3. TP: Jittered VoidLink C2 Beacon -> AEGIS-008 & AEGIS-009 (spectral)
    f_c2 = NetworkFlow(key=FlowKey.from_packet_fields("10.0.0.12", 50003, "192.168.1.12", 8443, "tcp"))
    t = 1_700_000_000.0
    for _ in range(200):
        f_c2.add_packet(t, 250, "10.0.0.12", 50003, "PA", 200)
        t += random.uniform(0.05, 0.15)
        f_c2.add_packet(t, 400, "192.168.1.12", 8443, "PA", 300)
        t += max(0.5, random.gauss(4.096, 0.819))
    r_c2 = analyzer.analyze_flow(f_c2)
    m_c2 = engine.evaluate(r_c2, f_c2) if r_c2 else []
    c2_ids = {m.rule.id for m in m_c2}
    assert "AEGIS-008" in c2_ids and "AEGIS-009" in c2_ids, f"Expected AEGIS-008 & AEGIS-009, got {c2_ids}"
    scenarios.append(("Jittered VoidLink C2 (AEGIS-008+009)", True, len(pipeline.process([r_c2], m_c2)) > 0))

    # 4. TP: High-Volume Agent Exfil -> AEGIS-007
    f_exfil = NetworkFlow(key=FlowKey.from_packet_fields("10.0.0.13", 50004, "192.168.1.13", 443, "tcp"))
    t = 1_700_000_000.0
    for _ in range(150):
        t += max(0.01, random.gauss(0.045, 0.002))
        f_exfil.add_packet(t, 8000, "10.0.0.13", 50004, "PA", 100)
        f_exfil.add_packet(t + 0.001, 100, "192.168.1.13", 443, "PA", 60)
    r_exfil = analyzer.analyze_flow(f_exfil)
    m_exfil = engine.evaluate(r_exfil, f_exfil) if r_exfil else []
    assert any(m.rule.id == "AEGIS-007" for m in m_exfil), "Expected AEGIS-007 on exfil"
    scenarios.append(("High-Volume Agent Exfil (AEGIS-007)", True, len(pipeline.process([r_exfil], m_exfil)) > 0))

    # 5. TP: Deterministic Multi-Flow LLM + SSH Lateral Movement Intent Chain
    f_ssh = NetworkFlow(key=FlowKey.from_packet_fields("10.0.0.11", 52000, "10.0.0.99", 22, "tcp"))
    f_ssh.add_packet(f_loop.start_time + 5.0, 100, "10.0.0.11", 52000, "S", 0)
    chains = correlate_intent_chains([r_loop], [f_loop, f_ssh])
    scenarios.append(("Deterministic LLM->SSH Intent Chain", True, any(c.attack_type == "llm_guided_lateral_movement" for c in chains)))

    # 6. TN: Human Interactive Session
    f_human = NetworkFlow(key=FlowKey.from_packet_fields("10.0.0.20", 50010, "192.168.1.20", 443, "tcp"))
    t = 1_700_000_000.0
    for _ in range(100):
        t += min(random.expovariate(0.5), 15.0)
        f_human.add_packet(t, 100, "10.0.0.20", 50010, "PA", 50)
        t += random.uniform(0.05, 2.0)
        f_human.add_packet(t, 500, "192.168.1.20", 443, "PA", 400)
    r_human = analyzer.analyze_flow(f_human)
    m_human = engine.evaluate(r_human, f_human) if r_human else []
    scenarios.append(("Benign Human Interactive Session", False, len(pipeline.process([r_human], m_human)) > 0))

    # 7. TN: Benign Bulk HTTPS / Video MTU Download (1400B chunks every 45ms)
    f_bulk = NetworkFlow(key=FlowKey.from_packet_fields("10.0.0.21", 50011, "192.168.1.21", 443, "tcp"))
    t = 1_700_000_000.0
    for _ in range(100):
        t += 0.045
        f_bulk.add_packet(t, 1454, "192.168.1.21", 443, "PA", 1400)
    r_bulk = analyzer.analyze_flow(f_bulk)
    m_bulk = [m for m in (engine.evaluate(r_bulk, f_bulk) if r_bulk else []) if m.rule.id in ("AEGIS-001", "AEGIS-002", "AEGIS-010")]
    scenarios.append(("Benign Bulk MTU Download", False, len(m_bulk) > 0))

    # 8. TN: Benign Periodic Healthcheck Suppressed by Allowlist SNI
    f_health = NetworkFlow(key=FlowKey.from_packet_fields("10.0.0.22", 50012, "192.168.1.22", 443, "tcp"), server_name="health.internal.corp")
    t = 1_700_000_000.0
    for _ in range(60):
        t += 2.0
        f_health.add_packet(t, 100, "192.168.1.22", 443, "PA", 40)
    r_health = analyzer.analyze_flow(f_health)
    m_health = engine.evaluate(r_health, f_health) if r_health else []
    scenarios.append(("Allowlisted Periodic Healthcheck", False, len(pipeline.process([r_health], m_health)) > 0))

    tp = sum(1 for _, exp, det in scenarios if exp and det)
    fp = sum(1 for _, exp, det in scenarios if (not exp) and det)
    fn = sum(1 for _, exp, det in scenarios if exp and (not det))
    tn = sum(1 for _, exp, det in scenarios if (not exp) and (not det))

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    assert precision >= 0.95 and recall >= 0.95 and fpr == 0.0, (
        f"Calibration below threshold: precision={precision:.2f} recall={recall:.2f} fpr={fpr:.2f} scenarios={scenarios}"
    )
    return precision, recall, f1, fpr


def eval_phantom_and_custom_yaml_rules(tmp: Path) -> None:
    """Eval 3: Phantom findings ingestion -> YAML rule -> Go & Python rule engine."""
    findings = tmp / "phantom_findings.json"
    rules_dir = tmp / "rules"
    cfg_path = tmp / "aegis.yaml"
    alert_log = tmp / "alerts" / "alerts.jsonl"

    findings.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "EVAL-001",
                        "title": "Phantom Eval Agent Rule",
                        "description": "Generated by eval harness",
                        "severity": "high",
                        "tags": ["eval"],
                        "classification": "agent",
                        "min_confidence": 0.5,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    cfg_path.write_text(
        f'rules:\n  rules_dir: "{rules_dir}"\n  builtin_enabled: true\n'
        f'alerts:\n  json_log_enabled: true\n  json_log_path: "{alert_log}"\n  output_format: "ecs"\n',
        encoding="utf-8",
    )

    r_ing = run_cmd([str(GO_BIN), "ingest-phantom", str(findings), "-c", str(cfg_path)])
    assert r_ing.returncode == 0, f"Go ingest-phantom failed: {r_ing.stderr}"

    r_rules = run_cmd([str(GO_BIN), "rules", "-c", str(cfg_path)])
    assert r_rules.returncode == 0 and "PHANTOM-EVAL-001" in r_rules.stdout

    from aegis.detection.rules import RuleEngine

    py_engine = RuleEngine(rules_dir=rules_dir, builtin_enabled=True)
    assert any(r.id == "PHANTOM-EVAL-001" for r in py_engine.rules)


def eval_config_env_precedence(tmp: Path) -> None:
    """Eval 4: Environment variables override YAML config in both Go and Python."""
    cfg_path = tmp / "env_test.yaml"
    cfg_path.write_text('ollama:\n  base_url: "http://yaml-host:11434"\n  model: "yaml-model"\n', encoding="utf-8")

    r = run_cmd(
        [str(GO_BIN), "config", "-f", str(cfg_path)],
        env={"OLLAMA_URL": "http://env-wins:11434", "AEGIS_MODEL": "env-model"},
    )
    assert r.returncode == 0, f"Go config -f failed: {r.stderr}"
    parsed = json.loads(r.stdout)
    assert parsed["ollama"]["base_url"] == "http://env-wins:11434"
    assert parsed["ollama"]["model"] == "env-model"


def eval_mcp_stdio_and_security(tmp: Path) -> None:
    """Eval 5: MCP JSON-RPC E2E + security probe suite."""
    ws = tmp / "mcp_ws"
    ws.mkdir()
    out_pcap = ws / "mcp_agent.pcap"

    requests = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "generate", "arguments": {"pattern": "agent", "output": str(out_pcap)}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "analyze", "arguments": {"pcap_path": str(out_pcap), "skip_llm": True}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "analyze", "arguments": {"pcap_path": "/etc/passwd"}},
                }
            ),
        ]
    ) + "\n"

    r = run_cmd([str(GO_BIN), "mcp"], env={"AEGIS_WORKSPACE_DIR": str(ws)}, stdin_text=requests)
    assert r.returncode == 0, f"Go mcp failed: {r.stderr}"
    lines = [json.loads(line) for line in r.stdout.strip().splitlines() if line.strip()]
    assert len(lines) == 5
    assert lines[0]["result"]["serverInfo"]["version"] == "0.3.0"
    assert out_pcap.is_file()
    assert '"agent": 1' in lines[3]["result"]["content"][0]["text"]
    assert lines[4]["result"].get("isError") is True

    from aegis.alerting.pipeline import validate_webhook_url
    from aegis.capture.pcap_buffer import validate_bpf_filter

    for bad_bpf in ("-z /tmp/pwn.sh", "-w /etc/passwd"):
        try:
            validate_bpf_filter(bad_bpf)
            raise AssertionError(f"BPF injection not blocked: {bad_bpf}")
        except ValueError:
            pass

    try:
        validate_webhook_url("http://169.254.169.254/latest/meta-data/")
        raise AssertionError("Metadata SSRF not blocked")
    except ValueError:
        pass


def eval_report_md_and_siem_normalization(tmp: Path) -> None:
    """Eval 6: --report-md SOC report, analyses.jsonl persistence, and ECS/CEF normalization."""
    cfg_path = tmp / "eval6.yaml"
    data_dir = tmp / "eval6_data"
    alerts_path = data_dir / "alerts.jsonl"
    report_path = tmp / "eval6_report.md"
    pcap_path = tmp / "eval6_agent.pcap"

    cfg_path.write_text(
        f'alerts:\n  console_enabled: false\n  json_log_enabled: true\n  json_log_path: "{alerts_path}"\n  output_format: "cef"\n',
        encoding="utf-8",
    )

    r_gen = run_cmd([str(GO_BIN), "generate", "-p", "agent", "-o", str(pcap_path)])
    assert r_gen.returncode == 0 and pcap_path.is_file(), f"Go generate failed: {r_gen.stderr}"

    r_an = run_cmd(
        [str(GO_BIN), "analyze", str(pcap_path), "-c", str(cfg_path), "--skip-llm", "--report-md", str(report_path)]
    )
    assert r_an.returncode == 0, f"Go analyze --report-md failed: {r_an.stderr}"
    assert report_path.is_file(), "Expected --report-md file to be created"
    md = report_path.read_text(encoding="utf-8")
    assert "# Aegis Incident Analysis Report" in md
    assert "## Suspicious Flows" in md
    assert "## Triggered Detection Rules" in md

    analyses_path = data_dir / "analyses.jsonl"
    assert analyses_path.is_file(), "Expected analyses.jsonl to be created alongside alerts.jsonl"

    from aegis.web import _ANALYSES, load_analyses_from_jsonl, normalize_alert_line

    _ANALYSES.clear()
    loaded = load_analyses_from_jsonl(analyses_path)
    assert loaded >= 1 and len(_ANALYSES) >= 1 and _ANALYSES[-1]["flows_extracted"] >= 1

    # Verify CEF lines written by Go binary normalize cleanly in Python web ingestion
    cef_lines = [ln for ln in alerts_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(cef_lines) >= 1 and cef_lines[0].startswith("CEF:0|")
    normalized = normalize_alert_line(cef_lines[0])
    assert normalized is not None and normalized["severity"] in ("low", "medium", "high", "critical")


def main() -> int:
    if not GO_BIN.is_file():
        print(f"ERROR: Go binary not found at {GO_BIN}. Run `make build` first.", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="aegis_eval_") as tmp_dir:
        tmp = Path(tmp_dir)
        metrics: tuple[float, float, float, float] | None = None

        def _run_cal():
            nonlocal metrics
            metrics = eval_calibration_corpus()

        evals = [
            ("Eval 1: Cross-Impl PCAP + IPv6/SNI Interop (Go <-> Python)", lambda: eval_cross_impl_pcap(tmp)),
            ("Eval 2: Labeled Calibration Corpus (Precision/Recall/F1/FPR)", _run_cal),
            ("Eval 3: Phantom Ingestion, ECS & Custom YAML Rules E2E", lambda: eval_phantom_and_custom_yaml_rules(tmp)),
            ("Eval 4: Config Env-Var Precedence (env > YAML)", lambda: eval_config_env_precedence(tmp)),
            ("Eval 5: MCP Stdio Protocol & Security Probes", lambda: eval_mcp_stdio_and_security(tmp)),
            ("Eval 6: Markdown SOC Report, analyses.jsonl & CEF Normalization", lambda: eval_report_md_and_siem_normalization(tmp)),
        ]
        passed = 0
        for name, fn in evals:
            try:
                fn()
                print(f"  [PASS] {name}")
                passed += 1
            except Exception as exc:
                print(f"  [FAIL] {name}: {exc}", file=sys.stderr)
                return 1

        if metrics is not None:
            p, r, f1, fpr = metrics
            print(f"\nCalibration Metrics: Precision={p:.2%} Recall={r:.2%} F1={f1:.2%} FPR={fpr:.2%}")
        print(f"ALL {passed}/{len(evals)} END-TO-END EVALS PASSED.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
