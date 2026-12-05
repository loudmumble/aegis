"""Phase D tests: Prometheus /metrics and live alerts.jsonl tailing."""

import json
import time
from pathlib import Path

from aegis.web import (
    _ALERTS,
    _TAILER_STOP,
    prometheus_metrics,
    push_alert,
    start_jsonl_tailer,
)


def test_prometheus_metrics_output():
    _ALERTS.clear()
    push_alert({"severity": "critical", "title": "Exfil"})
    push_alert({"severity": "high", "title": "C2"})

    resp = prometheus_metrics()
    text = resp.body.decode("utf-8")
    assert 'aegis_alerts_total{severity="critical"} 1' in text
    assert 'aegis_alerts_total{severity="high"} 1' in text
    assert "aegis_rules_loaded 10" in text
    assert "aegis_uptime_seconds" in text
    _ALERTS.clear()


def test_live_jsonl_tailer(tmp_path: Path):
    log_path = tmp_path / "alerts.jsonl"
    log_path.write_text("", encoding="utf-8")

    _ALERTS.clear()
    th = start_jsonl_tailer(log_path, interval=0.03)
    try:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"alert_id": "AEGIS-PY-1", "title": "Tailed Alert", "severity": "high"}) + "\n")

        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and not _ALERTS:
            time.sleep(0.02)

        assert len(_ALERTS) == 1
        assert _ALERTS[0]["title"] == "Tailed Alert"
    finally:
        _TAILER_STOP.set()
        th.join(timeout=1.0)
        _ALERTS.clear()
