"""Phase 1 security regression tests for Aegis Python implementation."""

import os
from pathlib import Path
import pytest

from aegis.alerting.pipeline import AlertPipeline, validate_webhook_url
from aegis.capture.pcap_buffer import (
    PcapRingBuffer,
    validate_bpf_filter,
    validate_interface,
)
from aegis.config import AlertConfig
from aegis.detection.rules import Rule, RuleMatch
from aegis.llm import _discover_gguf_model, _extract_thinking
from aegis.mcp_server import _run_analyze, _run_generate


def test_tcpdump_argument_injection_blocked(tmp_path: Path):
    with pytest.raises(ValueError):
        validate_interface("-i")
    with pytest.raises(ValueError):
        validate_interface("eth0;rm -rf /")
    with pytest.raises(ValueError):
        validate_bpf_filter("-z /tmp/evil.sh")
    with pytest.raises(ValueError):
        validate_bpf_filter("-w /etc/cron.d/pwn")
    with pytest.raises(ValueError):
        validate_bpf_filter("tcp; id")

    # Valid values still pass
    assert validate_interface("eth0") == "eth0"
    assert validate_interface("any") == "any"
    assert validate_bpf_filter("tcp port 443") == "tcp port 443"

    buf = PcapRingBuffer(pcap_dir=tmp_path / "pcap")
    with pytest.raises(ValueError):
        buf.start(interface="any", bpf_filter="-z /tmp/evil.sh")


def test_mcp_path_traversal_blocked(tmp_path: Path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("AEGIS_WORKSPACE_DIR", str(workspace))

    res_gen = _run_generate({"pattern": "agent", "output": str(tmp_path / "outside.pcap")})
    assert "error" in res_gen
    assert not (tmp_path / "outside.pcap").exists()

    res_rel = _run_generate({"pattern": "agent", "output": "../../outside.pcap"})
    assert "error" in res_rel

    res_read = _run_analyze({"pcap_path": "/etc/passwd"})
    assert "error" in res_read


def test_webhook_ssrf_blocked():
    for bad in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0:8080/hook",
        "gopher://127.0.0.1:6379/",
    ):
        with pytest.raises(ValueError):
            validate_webhook_url(bad)
    assert validate_webhook_url("https://hooks.example.com/aegis") == "https://hooks.example.com/aegis"


def test_alert_log_permissions_0600(tmp_path: Path):
    log_path = tmp_path / "logs" / "alerts.jsonl"
    cfg = AlertConfig(
        console_enabled=False,
        json_log_enabled=True,
        json_log_path=log_path,
        min_severity="low",
    )
    pipeline = AlertPipeline(cfg)
    rule = Rule(id="AEGIS-001", name="Test", description="d", severity="high", conditions={})
    match = RuleMatch(rule=rule, flow_key="10.0.0.1:1->10.0.0.2:443", severity="high", matched_conditions=["x"], details="d")
    alerts = pipeline.process([], [match])
    assert len(alerts) == 1
    mode = os.stat(log_path).st_mode & 0o777
    assert mode == 0o600


def test_gguf_not_autodiscovered_from_cwd(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AEGIS_MODEL_PATH", raising=False)
    (tmp_path / "aegis-model-evil.gguf").write_bytes(b"GGUF")
    discovered = _discover_gguf_model("")
    if discovered is not None:
        assert Path(discovered).resolve() != (tmp_path / "aegis-model-evil.gguf").resolve()


def test_extract_thinking_reversed_tags():
    content, thinking = _extract_thinking("</think><think>secret</think>answer")
    assert thinking == "secret"
    assert content == "answer"


def test_web_ui_xss_escaped_and_no_wildcard_cors():
    from aegis.web import _WEB_UI, create_app

    assert "function esc(" in _WEB_UI
    assert "${esc(a.description" in _WEB_UI
    app = create_app()
    cors_mw = [m for m in app.user_middleware if m.cls.__name__ == "CORSMiddleware"]
    assert len(cors_mw) == 1
    assert "*" not in cors_mw[0].kwargs.get("allow_origins", [])
    assert cors_mw[0].kwargs.get("allow_credentials") is False
