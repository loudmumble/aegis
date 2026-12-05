"""Phase B tests: payload MTU filtering, agentic loop AEGIS-010, spectral C2 AEGIS-009, intent correlator."""

import random

from aegis.capture.flows import FlowKey, NetworkFlow
from aegis.config import CadenceConfig
from aegis.detection.cadence import CadenceAnalyzer, CadenceClassification
from aegis.detection.correlator import correlate_intent_chains
from aegis.detection.rules import RuleEngine
from tests.conftest import build_voidlink_flow


def test_bulk_mtu_download_not_classified_as_agent():
    key = FlowKey.from_packet_fields("10.0.0.1", 50000, "10.0.0.2", 443, "tcp")
    flow = NetworkFlow(key=key)
    ts = 1700000000.0
    for _ in range(80):
        ts += 0.045
        flow.add_packet(ts, 1454, "10.0.0.2", 443, "PA", payload_size=1400)

    res = CadenceAnalyzer(CadenceConfig()).analyze_flow(flow)
    assert res is not None
    assert res.mtu_ratio >= 0.9
    assert res.classification != CadenceClassification.AGENT


def test_agentic_think_stream_act_loop_fires_aegis_010():
    key = FlowKey.from_packet_fields("10.0.0.10", 51000, "10.0.0.20", 443, "tcp")
    flow = NetworkFlow(key=key, server_name="api.anthropic.com")
    ts = 1700000000.0
    for _ in range(4):
        flow.add_packet(ts, 300, "10.0.0.10", 51000, "PA", payload_size=250)
        ts += 0.50
        for _ in range(10):
            flow.add_packet(ts, 110, "10.0.0.20", 443, "PA", payload_size=70)
            ts += 0.040
        ts += 0.80

    res = CadenceAnalyzer(CadenceConfig()).analyze_flow(flow)
    assert res is not None
    assert res.agentic_loop_detected is True
    assert res.agentic_loop_cycles >= 3

    matches = RuleEngine(builtin_enabled=True).evaluate(res, flow)
    assert any(m.rule.id == "AEGIS-010" for m in matches)


def test_voidlink_jittered_c2_fires_aegis_009_via_spectral_peak():
    random.seed(42)
    flow = build_voidlink_flow(num_packets=200)
    res = CadenceAnalyzer(CadenceConfig()).analyze_flow(flow)
    assert res is not None
    assert res.spectral_peak_score >= 0.70
    matches = RuleEngine(builtin_enabled=True).evaluate(res, flow)
    assert any(m.rule.id == "AEGIS-009" for m in matches)


def test_deterministic_multi_flow_intent_correlator():
    base = 1700000000.0
    k_llm = FlowKey.from_packet_fields("10.0.0.50", 51000, "104.18.7.192", 443, "tcp")
    f_llm = NetworkFlow(key=k_llm, server_name="api.openai.com")
    f_llm.add_packet(base, 200, "10.0.0.50", 51000, "PA", 150)
    f_llm.add_packet(base + 1.0, 200, "104.18.7.192", 443, "PA", 150)

    k_ssh = FlowKey.from_packet_fields("10.0.0.50", 52000, "10.0.0.99", 22, "tcp")
    f_ssh = NetworkFlow(key=k_ssh)
    f_ssh.add_packet(base + 5.0, 100, "10.0.0.50", 52000, "S", 0)

    chains = correlate_intent_chains([], [f_llm, f_ssh])
    assert len(chains) == 1
    assert chains[0].attack_type == "llm_guided_lateral_movement"
