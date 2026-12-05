"""Phase 2 tests: detection fixes, custom .yaml rules, ITT profiles, FIN/RST flags, LLM-only alerts."""

from pathlib import Path
import numpy as np

from aegis.alerting.pipeline import AlertPipeline
from aegis.capture.flows import FlowKey, NetworkFlow
from aegis.config import AlertConfig, CadenceConfig
from aegis.detection.analyzer import ThreatVerdict
from aegis.detection.cadence import CadenceAnalyzer, CadenceClassification, CadenceResult
from aegis.detection.rules import RuleEngine


def test_regularity_bounded_zero_to_one():
    const_iats = np.array([45.0] * 100)
    assert 0.99 <= CadenceAnalyzer._compute_regularity(const_iats) <= 1.0

    tight_iats = np.random.default_rng(42).normal(45.0, 2.0, 200)
    reg_tight = CadenceAnalyzer._compute_regularity(tight_iats)
    assert 0.7 <= reg_tight <= 1.0

    chaotic_iats = np.random.default_rng(42).exponential(2000.0, 200)
    reg_chaotic = CadenceAnalyzer._compute_regularity(chaotic_iats)
    assert 0.0 <= reg_chaotic <= 0.5


def test_scapy_short_fin_rst_flags_complete_flow():
    key = FlowKey.from_packet_fields("10.0.0.1", 1234, "10.0.0.2", 443, "tcp")
    f1 = NetworkFlow(key=key)
    f1.add_packet(1000.0, 60, "10.0.0.1", 1234, "FA", 0)
    assert f1.is_complete is True

    f2 = NetworkFlow(key=key)
    f2.add_packet(1000.0, 60, "10.0.0.1", 1234, "R", 0)
    assert f2.is_complete is True


def test_custom_yaml_rule_loaded_and_min_bytes_fail_closed(tmp_path: Path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "custom.yaml").write_text(
        "id: CUSTOM-YAML-001\n"
        "name: Custom YAML Rule\n"
        "description: Loaded from .yaml extension\n"
        "severity: high\n"
        "tags: [custom]\n"
        "conditions:\n"
        "  classification: agent\n"
        "  min_confidence: 0.5\n",
        encoding="utf-8",
    )
    engine = RuleEngine(rules_dir=rules_dir, builtin_enabled=True)
    ids = [r.id for r in engine.rules]
    assert "CUSTOM-YAML-001" in ids

    # Evaluate without flow: AEGIS-007 (requires min_bytes) MUST NOT fire
    cr = CadenceResult(
        flow_key_str="10.0.0.1:1234 -> 10.0.0.2:443 (tcp)",
        classification=CadenceClassification.AGENT,
        confidence=0.95,
        mean_iat_ms=45.0,
        std_iat_ms=2.0,
        cv=0.04,
        regularity_score=0.95,
        autocorrelation_peak=0.9,
    )
    matches = engine.evaluate(cr, flow=None)
    matched_ids = [m.rule.id for m in matches]
    assert "CUSTOM-YAML-001" in matched_ids
    assert "AEGIS-007" not in matched_ids


def test_custom_itt_profiles_dir_loaded(tmp_path: Path):
    pdir = tmp_path / "profiles"
    pdir.mkdir()
    (pdir / "custom_llm.yaml").write_text(
        "my-custom-llm:\n"
        "  mean_ms: 123.0\n"
        "  std_ms: 5.0\n",
        encoding="utf-8",
    )
    cfg = CadenceConfig(itt_profiles_dir=pdir)
    analyzer = CadenceAnalyzer(cfg)
    fps = analyzer._fingerprint_model(123.0, 5.0)
    assert any(fp.model_name == "my-custom-llm" and fp.confidence > 0.9 for fp in fps)


def test_llm_only_verdict_emits_alert(tmp_path: Path):
    cfg = AlertConfig(
        console_enabled=False,
        json_log_enabled=True,
        json_log_path=tmp_path / "alerts.jsonl",
        min_severity="low",
    )
    pipeline = AlertPipeline(cfg)
    verdict = ThreatVerdict(
        severity="critical",
        classification="malicious_agent",
        summary="Autonomous recon and exfil chain",
        confidence=0.92,
    )
    alerts = pipeline.process([], [], threat_verdict=verdict)
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert (tmp_path / "alerts.jsonl").exists()
