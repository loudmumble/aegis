"""Phase 4 tests: LiveCapture thread safety, AlertPipeline wiring, enrichments, fast shutdown."""

import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

from aegis.alerting.pipeline import AlertPipeline
from aegis.capture.kernel_net import FlowEnrichment, KernelConnection
from aegis.capture.live import AnalysisCycleResult, LiveCapture
from aegis.config import AlertConfig, CadenceConfig, CaptureConfig


def test_live_capture_thread_safety_and_alert_pipeline(tmp_path: Path):
    alert_log = tmp_path / "alerts.jsonl"
    alert_cfg = AlertConfig(
        console_enabled=False,
        json_log_enabled=True,
        json_log_path=alert_log,
        min_severity="low",
    )
    pipeline = AlertPipeline(alert_cfg)

    mock_kernel = MagicMock()
    mock_kernel.is_running = True
    mock_kernel.get_connections.return_value = [
        KernelConnection(
            timestamp=time.time(),
            pid=4242,
            comm="agent-proc",
            saddr="10.0.0.50",
            sport=54321,
            daddr="192.168.1.100",
            dport=443,
            protocol="tcp",
        )
    ]

    live = LiveCapture(
        capture_config=CaptureConfig(flow_timeout=30.0),
        cadence_config=CadenceConfig(min_packets_for_analysis=20),
        analysis_interval=10.0,
        kernel_net_collector=mock_kernel,
        alert_pipeline=pipeline,
    )

    captured_results: list[AnalysisCycleResult] = []
    live._on_result = captured_results.append

    # Concurrently feed regular agent-like packets while running analysis cycles
    errors: list[Exception] = []

    def feeder():
        try:
            t = time.time() - 5.0
            for i in range(120):
                with live._lock:
                    live.tracker.process_packet(
                        timestamp=t + i * 0.045,
                        src_ip="192.168.1.100",
                        src_port=443,
                        dst_ip="10.0.0.50",
                        dst_port=54321,
                        protocol="tcp",
                        size=60,
                        flags="PA",
                        payload_size=20,
                    )
        except Exception as exc:
            errors.append(exc)

    def analyzer():
        try:
            for _ in range(5):
                live._run_analysis_cycle()
                time.sleep(0.005)
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=feeder)
    t2 = threading.Thread(target=analyzer)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    live._run_analysis_cycle()
    assert not errors, f"Concurrency errors: {errors}"
    assert captured_results, "Expected analysis cycle results"
    assert alert_log.exists(), "Expected LiveCapture to persist alerts.jsonl via AlertPipeline"
    assert any(
        enr.pid == 4242 and enr.comm == "agent-proc"
        for res in captured_results
        for enr in res.enrichments.values()
    ), "Expected kernel PID enrichment to be surfaced in AnalysisCycleResult"


def test_live_capture_responsive_stop():
    live = LiveCapture(
        capture_config=CaptureConfig(),
        cadence_config=CadenceConfig(),
        analysis_interval=60.0,
    )
    live._running = True
    live._stop_event.clear()
    th = threading.Thread(target=live._analysis_loop, daemon=True)
    th.start()

    t0 = time.monotonic()
    live.stop()
    th.join(timeout=1.0)
    elapsed = time.monotonic() - t0
    assert not th.is_alive(), "Analysis loop thread did not exit promptly"
    assert elapsed < 0.5, f"Shutdown took too long: {elapsed:.2f}s"
