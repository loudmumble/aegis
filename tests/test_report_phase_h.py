"""Phase H tests for Markdown SOC incident report generation and CLI --report-md."""

from __future__ import annotations

import stat
from pathlib import Path

from click.testing import CliRunner

from aegis.cli import main
from aegis.detection.analyzer import IntentChain, ThreatVerdict
from aegis.detection.cadence import CadenceClassification, CadenceResult
from aegis.detection.report import render_markdown_report, write_markdown_report
from aegis.detection.rules import Rule, RuleMatch


def test_render_and_write_markdown_report(tmp_path: Path) -> None:
    cadence = [
        CadenceResult(
            flow_key_str="10.0.0.5:51234 -> 198.51.100.10:443",
            server_name="api.anthropic.com",
            classification=CadenceClassification.AGENT,
            confidence=0.93,
            mean_iat_ms=12.5,
            cv=0.11,
            spectral_peak_score=0.89,
            mtu_ratio=0.04,
            agentic_loop_detected=True,
            agentic_loop_cycles=4,
        ),
        CadenceResult(
            flow_key_str="10.0.0.5:51235 -> 93.184.216.34:443",
            classification=CadenceClassification.HUMAN,
            confidence=0.80,
        ),
    ]
    rule = Rule(
        id="AEGIS-010",
        name="Agentic Think-Stream-Act Loop",
        description="Detects think-stream-act agentic loops",
        severity="high",
    )
    matches = [
        RuleMatch(
            rule=rule,
            flow_key="10.0.0.5:51234 -> 198.51.100.10:443",
            severity="high",
            matched_conditions=["agentic_loop_detected == True"],
        )
    ]
    chains = [
        IntentChain(
            chain_id="CHAIN-001",
            attack_type="agentic_think_act_recon",
            confidence=0.90,
            steps=[{"phase": "llm_reasoning", "action": "Agentic loop to api.anthropic.com"}],
        )
    ]
    verdict = ThreatVerdict(
        classification="agentic_attack",
        severity="critical",
        confidence=0.95,
        summary="Autonomous agentic attack loop confirmed.",
        recommended_actions=["Isolate host 10.0.0.5"],
    )

    md = render_markdown_report(
        source="capture.pcap",
        total_flows=2,
        total_packets=120,
        cadence_results=cadence,
        rule_matches=matches,
        intent_chains=chains,
        verdict=verdict,
        alerts_generated=2,
    )

    assert "# Aegis Incident Analysis Report" in md
    assert "`api.anthropic.com`" in md
    assert "`AEGIS-010`" in md
    assert "CHAIN-001" in md
    assert "## LLM Threat Verdict" in md
    assert "- Isolate host 10.0.0.5" in md
    assert "93.184.216.34" not in md

    out_path = tmp_path / "reports" / "incident.md"
    write_markdown_report(out_path, md)
    assert out_path.exists()
    mode = stat.S_IMODE(out_path.stat().st_mode)
    assert mode == 0o600
    assert out_path.read_text(encoding="utf-8") == md


def test_cli_analyze_report_md_flag(tmp_path: Path) -> None:
    """Verify `aegis analyze --skip-llm --report-md` generates a 0600 Markdown report."""
    from aegis.capture import PcapReader

    pcap_path = tmp_path / "attack.pcap"
    PcapReader.generate_test_pcap(pcap_path, pattern="agent")
    report_path = tmp_path / "report.md"

    cfg_path = tmp_path / "aegis.yaml"
    cfg_path.write_text(
        f"data_dir: {tmp_path / 'data'}\n"
        f"alerts:\n"
        f"  jsonl_path: {tmp_path / 'data' / 'alerts.jsonl'}\n"
        f"  console_enabled: false\n",
        encoding="utf-8",
    )

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "analyze",
            str(pcap_path),
            "--config",
            str(cfg_path),
            "--skip-llm",
            "--report-md",
            str(report_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert report_path.exists()
    content = report_path.read_text(encoding="utf-8")
    assert "# Aegis Incident Analysis Report" in content
    assert "## Suspicious Flows" in content
    assert "## Triggered Detection Rules" in content
    assert stat.S_IMODE(report_path.stat().st_mode) == 0o600
