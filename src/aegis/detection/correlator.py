"""Deterministic (non-LLM) multi-flow intent chain correlator."""

from __future__ import annotations

from ..capture.flows import NetworkFlow
from .analyzer import IntentChain
from .cadence import CadenceClassification, CadenceResult

KNOWN_LLM_SNI_SUBSTRINGS = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.cohere.ai",
    "api.mistral.ai",
    "api.groq.com",
    "bedrock-runtime",
    "openrouter.ai",
)

LATERAL_MOVEMENT_PORTS: dict[int, str] = {
    22: "SSH",
    445: "SMB",
    3389: "RDP",
    5985: "WinRM",
    5986: "WinRM-TLS",
}


def is_llm_endpoint(flow: NetworkFlow) -> bool:
    """Return True if flow targets a known LLM API endpoint by SNI or port."""
    if flow.key.dst_port == 11434 or flow.key.src_port == 11434:
        return True
    sni = (flow.server_name or "").lower()
    return any(pat in sni for pat in KNOWN_LLM_SNI_SUBSTRINGS)


def correlate_intent_chains(
    cadence_results: list[CadenceResult],
    flows: list[NetworkFlow],
) -> list[IntentChain]:
    """Correlate LLM control flows with subsequent recon, lateral movement, or exfil flows."""
    cadence_by_flow: dict[str, CadenceResult] = {
        r.flow_key_str: r for r in cadence_results
    }
    by_host: dict[str, list[NetworkFlow]] = {}
    for f in flows:
        by_host.setdefault(f.key.src_ip, []).append(f)

    chains: list[IntentChain] = []
    chain_idx = 0

    for host in sorted(by_host.keys()):
        host_flows = sorted(by_host[host], key=lambda x: x.start_time)
        llm_flows: list[NetworkFlow] = []
        for f in host_flows:
            fk = f"{f.key.src_ip}:{f.key.src_port} → {f.key.dst_ip}:{f.key.dst_port} ({f.key.protocol})"
            cr = cadence_by_flow.get(fk)
            if is_llm_endpoint(f) or (
                cr is not None
                and (
                    cr.classification == CadenceClassification.AGENT
                    or cr.agentic_loop_detected
                )
            ):
                llm_flows.append(f)

        if not llm_flows:
            continue

        first_llm = llm_flows[0]
        window_end = first_llm.last_seen + 120.0
        lateral_flows: list[NetworkFlow] = []
        distinct_ports: set[int] = set()
        exfil_flows: list[NetworkFlow] = []

        for f in host_flows:
            if f is first_llm or f.start_time < first_llm.start_time or f.start_time > window_end:
                continue
            if f.key.dst_port in LATERAL_MOVEMENT_PORTS:
                lateral_flows.append(f)
            distinct_ports.add(f.key.dst_port)
            if f.total_bytes_forward >= 500_000:
                exfil_flows.append(f)

        llm_label = f"{first_llm.server_name} ({first_llm.key.dst_ip}:{first_llm.key.dst_port})" if first_llm.server_name else f"{first_llm.key.dst_ip}:{first_llm.key.dst_port}"

        if lateral_flows:
            chain_idx += 1
            steps = [{"phase": "llm_control", "action": f"LLM API/agent session: {llm_label}"}]
            for lf in lateral_flows:
                svc = LATERAL_MOVEMENT_PORTS[lf.key.dst_port]
                steps.append(
                    {
                        "phase": "lateral_movement",
                        "action": f"{svc} connection to {lf.key.dst_ip}:{lf.key.dst_port}",
                    }
                )
            chains.append(
                IntentChain(
                    chain_id=f"CHAIN-{chain_idx:03d}",
                    steps=steps,
                    attack_type="llm_guided_lateral_movement",
                    confidence=0.82,
                )
            )

        if len(distinct_ports) >= 5:
            chain_idx += 1
            chains.append(
                IntentChain(
                    chain_id=f"CHAIN-{chain_idx:03d}",
                    steps=[
                        {"phase": "llm_control", "action": f"LLM API/agent session: {llm_label}"},
                        {
                            "phase": "reconnaissance",
                            "action": f"Host {host} probed {len(distinct_ports)} distinct destination ports within 120s",
                        },
                    ],
                    attack_type="llm_guided_recon",
                    confidence=0.78,
                )
            )

        if exfil_flows:
            chain_idx += 1
            steps = [{"phase": "llm_control", "action": f"LLM API/agent session: {llm_label}"}]
            for ef in exfil_flows:
                steps.append(
                    {
                        "phase": "exfiltration",
                        "action": f"Outbound transfer of {ef.total_bytes_forward} bytes to {ef.key.dst_ip}:{ef.key.dst_port}",
                    }
                )
            chains.append(
                IntentChain(
                    chain_id=f"CHAIN-{chain_idx:03d}",
                    steps=steps,
                    attack_type="llm_guided_exfiltration",
                    confidence=0.85,
                )
            )

    return chains
