"""Phase C tests: allowlist suppression, alert cooldown deduplication, ECS & CEF SIEM formats."""

import json
from pathlib import Path

from aegis.alerting.pipeline import AlertPipeline, is_allowlisted
from aegis.config import AlertConfig, AllowlistConfig
from aegis.detection.rules import Rule, RuleMatch


def test_allowlist_suppression_cidr_sni_port_process():
    al = AllowlistConfig(
        cidrs=["10.10.0.0/16"],
        ips=["192.0.2.5"],
        ports=[9090],
        snis=["*.internal.corp", "metrics.example.com"],
        processes=["prometheus"],
    )
    assert is_allowlisted(al, "10.10.1.5:50000 → 198.51.100.1:443 (tcp)")
    assert is_allowlisted(al, "172.16.0.1:50000 → 192.0.2.5:443 (tcp)")
    assert is_allowlisted(al, "172.16.0.1:50000 → 198.51.100.1:9090 (tcp)")
    assert is_allowlisted(al, "172.16.0.1:50000 → 198.51.100.1:443 (tcp)", server_name="svc.internal.corp")
    assert is_allowlisted(al, "172.16.0.1:50000 → 198.51.100.1:443 (tcp)", process_name="prometheus")
    assert not is_allowlisted(al, "172.16.0.1:50000 → 198.51.100.1:443 (tcp)", server_name="evil.net", process_name="curl")


def test_alert_cooldown_deduplication():
    cfg = AlertConfig(console_enabled=False, json_log_enabled=False, cooldown_seconds=60.0)
    pipeline = AlertPipeline(cfg)
    rule = Rule(id="AEGIS-001", name="Test", description="d", severity="high", conditions={})
    match = [RuleMatch(rule=rule, flow_key="10.0.0.1:1234 → 10.0.0.2:443 (tcp)", severity="high", matched_conditions=["x"], details="d")]

    assert len(pipeline.process([], match)) == 1
    assert len(pipeline.process([], match)) == 0


def test_ecs_and_cef_siem_formats(tmp_path: Path):
    rule = Rule(id="AEGIS-002", name="Agent|Test", description="cv=0.05 detected", severity="critical", conditions={})
    match = [RuleMatch(rule=rule, flow_key="10.0.0.1:1234 → 10.0.0.2:443 (tcp)", severity="critical", matched_conditions=["x"], details="cv=0.05 detected")]

    ecs_path = tmp_path / "alerts.ecs.jsonl"
    AlertPipeline(AlertConfig(console_enabled=False, json_log_path=ecs_path, output_format="ecs")).process([], match)
    ecs_obj = json.loads(ecs_path.read_text(encoding="utf-8").strip())
    assert "@timestamp" in ecs_obj and ecs_obj["ecs"]["version"] == "8.11.0"
    assert ecs_obj["event"]["severity"] == 95

    cef_path = tmp_path / "alerts.cef.log"
    AlertPipeline(AlertConfig(console_enabled=False, json_log_path=cef_path, output_format="cef")).process([], match)
    cef_line = cef_path.read_text(encoding="utf-8").strip()
    assert cef_line.startswith("CEF:0|Aegis|BehavioralIDS|0.3.0|")
    assert r"Agent\|Test" in cef_line and r"cv\=0.05" in cef_line
