"""Structured Markdown SOC incident report generator."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .analyzer import IntentChain, ThreatVerdict
from .cadence import CadenceClassification, CadenceResult
from .rules import RuleMatch


def render_markdown_report(
    source: str,
    total_flows: int,
    total_packets: int,
    cadence_results: list[CadenceResult],
    rule_matches: list[RuleMatch],
    intent_chains: list[IntentChain],
    verdict: ThreatVerdict | None = None,
    alerts_generated: int = 0,
) -> str:
    """Build a structured Markdown incident report for SOC triage/ticketing."""
    lines: list[str] = [
        "# Aegis Incident Analysis Report",
        "",
        f"- **Generated:** {datetime.now(timezone.utc).isoformat()}",
        f"- **Source:** `{source}`",
        f"- **Flows Extracted:** {total_flows}",
        f"- **Total Packets:** {total_packets}",
        f"- **Rule Matches:** {len(rule_matches)}",
        f"- **Correlated Intent Chains:** {len(intent_chains)}",
        f"- **Alerts Generated:** {alerts_generated}",
        "",
        "## Suspicious Flows",
        "",
    ]

    suspicious = [
        r
        for r in cadence_results
        if r.classification in (CadenceClassification.AGENT, CadenceClassification.MIXED)
        or r.agentic_loop_detected
    ]
    if not suspicious:
        lines.extend(["_No suspicious flows detected._", ""])
    else:
        lines.append("| Flow | SNI | Class | Conf | Mean IAT (ms) | CV | Spectral | MTU Ratio | Loop Cycles |")
        lines.append("|---|---|---|---|---|---|---|---|---|")
        for r in suspicious:
            sni = r.server_name or "-"
            lines.append(
                f"| `{r.flow_key_str}` | `{sni}` | **{r.classification.value.upper()}** | "
                f"{r.confidence:.0%} | {r.mean_iat_ms:.1f} | {r.cv:.3f} | "
                f"{r.spectral_peak_score:.2f} | {r.mtu_ratio:.0%} | {r.agentic_loop_cycles} |"
            )
        lines.append("")

    lines.extend(["## Triggered Detection Rules", ""])
    if not rule_matches:
        lines.extend(["_No detection rules triggered._", ""])
    else:
        lines.append("| Severity | Rule ID | Rule Name | Flow | Conditions |")
        lines.append("|---|---|---|---|---|")
        for m in rule_matches:
            conds = "; ".join(m.matched_conditions)
            lines.append(
                f"| **{m.severity.upper()}** | `{m.rule.id}` | {m.rule.name} | `{m.flow_key}` | {conds} |"
            )
        lines.append("")

    if intent_chains:
        lines.extend(["## Correlated Intent Chains", ""])
        for ch in intent_chains:
            lines.append(f"### {ch.chain_id} — `{ch.attack_type}` (Confidence: {ch.confidence:.0%})")
            lines.append("")
            for step in ch.steps:
                if isinstance(step, dict):
                    lines.append(f"- **{step.get('phase', 'step')}**: {step.get('action', '')}")
            lines.append("")

    if verdict is not None:
        lines.extend(
            [
                "## LLM Threat Verdict",
                "",
                f"- **Classification:** `{verdict.classification}`",
                f"- **Severity:** **{verdict.severity.upper()}**",
                f"- **Confidence:** {verdict.confidence:.0%}",
            ]
        )
        if verdict.summary:
            lines.append(f"- **Summary:** {verdict.summary}")
        if verdict.recommended_actions:
            lines.extend(["", "### Recommended Actions", ""])
            for act in verdict.recommended_actions:
                lines.append(f"- {act}")
        lines.append("")

    return "\n".join(lines)


def write_markdown_report(path: Path, content: str) -> None:
    """Write Markdown report to disk with owner-only 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
