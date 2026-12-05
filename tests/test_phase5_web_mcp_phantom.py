"""Phase 5 tests: Phantom ingestion, web.py JSONL alert loading, and CLI subcommands."""

import json
from pathlib import Path
from click.testing import CliRunner

from aegis.cli import main
from aegis.detection.phantom import ingest_phantom_findings
from aegis.detection.rules import RuleEngine
from aegis.web import _ALERTS, load_alerts_from_jsonl


def test_phantom_ingestion_generates_loadable_rule(tmp_path: Path):
    findings_file = tmp_path / "phantom.json"
    rules_dir = tmp_path / "rules"
    findings_file.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "PH-101",
                        "title": "Phantom Agentic Exfil",
                        "description": "High-rate autonomous exfil detected by Phantom",
                        "severity": "critical",
                        "tags": ["exfil"],
                        "classification": "agent",
                        "min_confidence": 0.6,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    rules, written = ingest_phantom_findings(findings_file, rules_dir, dry_run=False)
    assert len(rules) == 1
    assert len(written) == 1
    assert rules[0].id == "PHANTOM-PH-101"

    engine = RuleEngine(rules_dir=rules_dir, builtin_enabled=True)
    assert any(r.id == "PHANTOM-PH-101" for r in engine.rules)


def test_web_loads_alerts_from_jsonl(tmp_path: Path):
    log_path = tmp_path / "alerts.jsonl"
    log_path.write_text(
        json.dumps(
            {
                "alert_id": "AEGIS-20261204-0001",
                "title": "High-Confidence Agent Traffic",
                "severity": "high",
                "description": "Regular cadence",
                "timestamp": "2026-12-04T00:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _ALERTS.clear()
    count = load_alerts_from_jsonl(log_path)
    assert count == 1
    assert _ALERTS[-1]["type"] == "High-Confidence Agent Traffic"
    _ALERTS.clear()


def test_cli_exposes_serve_mcp_and_ingest_phantom():
    runner = CliRunner()
    res = runner.invoke(main, ["--help"])
    assert res.exit_code == 0
    for cmd in ("analyze", "generate", "rules", "monitor", "serve", "mcp", "ingest-phantom"):
        assert cmd in res.output
