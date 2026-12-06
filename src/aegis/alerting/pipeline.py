import logging

logger = logging.getLogger(__name__)
"""Alert pipeline: routes detection results to multiple outputs."""

import ipaddress
import json
import os
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from ..config import AlertConfig
from ..detection.cadence import CadenceResult
from ..detection.rules import RuleMatch
from ..detection.analyzer import ThreatVerdict


def validate_webhook_url(url: str) -> str:
    """Validate webhook URL scheme and reject link-local/cloud metadata endpoints."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid webhook URL: {url!r}")
    host = parsed.hostname.strip("[]")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"Blocked webhook target IP: {host}")
    except ValueError as exc:
        if "Blocked webhook target IP" in str(exc):
            raise
        # Hostname — resolve if possible to block metadata IPs
        try:
            for info in socket.getaddrinfo(host, None):
                resolved_ip = ipaddress.ip_address(info[4][0])
                if resolved_ip.is_link_local or resolved_ip.is_multicast or resolved_ip.is_unspecified:
                    raise ValueError(f"Blocked webhook resolved IP: {resolved_ip}")
        except OSError:
            pass
    return url


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Alert:
    """A structured alert ready for output."""

    alert_id: str
    timestamp: str
    severity: str
    title: str
    description: str
    flow: str
    rule_matches: list[dict[str, Any]] = field(default_factory=list)
    cadence_data: dict[str, Any] = field(default_factory=dict)
    threat_verdict: dict[str, Any] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "flow": self.flow,
            "rule_matches": self.rule_matches,
            "cadence": self.cadence_data,
            "threat": self.threat_verdict,
            "evidence": self.evidence,
        }

    def to_ecs(self) -> dict[str, Any]:
        """Serialize alert in Elastic Common Schema (ECS) 8.11 format."""
        sev_map = {"critical": 95, "high": 75, "medium": 50, "low": 25, "info": 10}
        return {
            "@timestamp": self.timestamp,
            "ecs": {"version": "8.11.0"},
            "event": {
                "id": self.alert_id,
                "kind": "alert",
                "category": ["network", "intrusion_detection"],
                "severity": sev_map.get(self.severity.lower(), 25),
                "module": "aegis",
            },
            "rule": {"name": self.title, "description": self.description},
            "network": {"flow": self.flow},
            "aegis": {
                "severity": self.severity,
                "rule_matches": self.rule_matches,
                "cadence": self.cadence_data,
                "threat": self.threat_verdict,
                "evidence": self.evidence,
            },
        }

    def to_cef(self) -> str:
        """Serialize alert in Common Event Format (CEF)."""
        def _esc_hdr(s: str) -> str:
            return s.replace("\\", "\\\\").replace("|", "\\|")

        def _esc_ext(s: str) -> str:
            return s.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")

        sev_map = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
        sev = sev_map.get(self.severity.lower(), 3)
        return (
            f"CEF:0|Aegis|BehavioralIDS|0.3.0|{_esc_hdr(self.alert_id)}|"
            f"{_esc_hdr(self.title)}|{sev}|"
            f"externalId={_esc_ext(self.alert_id)} msg={_esc_ext(self.description)} "
            f"cs1={_esc_ext(self.flow)} cs1Label=Flow"
        )


def _parse_flow_endpoints(flow_key: str) -> tuple[list[str], list[int]]:
    cleaned = flow_key.replace("→", "->")
    ips: list[str] = []
    ports: list[int] = []
    for part in cleaned.split("->"):
        ep = part.split("(")[0].strip()
        if ":" in ep:
            ip_part, port_part = ep.rsplit(":", 1)
            ip_clean = ip_part.strip().strip("[]")
            if ip_clean:
                ips.append(ip_clean)
            try:
                ports.append(int(port_part.strip()))
            except ValueError:
                pass
    return ips, ports


def is_allowlisted(
    allowlist,
    flow_key: str,
    server_name: str = "",
    process_name: str = "",
) -> bool:
    """Return True if a flow matches any configured allowlist rule."""
    if not allowlist:
        return False
    if not (
        allowlist.cidrs
        or allowlist.ips
        or allowlist.ports
        or allowlist.snis
        or allowlist.processes
    ):
        return False

    if process_name and any(p.lower() == process_name.lower() for p in allowlist.processes):
        return True

    if server_name:
        sni = server_name.lower()
        for pat in allowlist.snis:
            p = pat.strip().lower()
            if not p:
                continue
            if p.startswith("*."):
                if sni.endswith(p[1:]) or sni == p[2:]:
                    return True
            elif sni == p:
                return True

    ips, ports = _parse_flow_endpoints(flow_key)
    if any(port in allowlist.ports for port in ports):
        return True
    for ip_str in ips:
        if ip_str in allowlist.ips:
            return True
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for cidr in allowlist.cidrs:
                try:
                    if ip_obj in ipaddress.ip_network(cidr, strict=False):
                        return True
                except ValueError:
                    continue
        except ValueError:
            continue
    return False


class AlertPipeline:
    """Routes alerts to console, JSON log (JSONL/ECS/CEF), and webhooks."""

    def __init__(self, config: AlertConfig):
        self.config: AlertConfig = config
        self._alert_counter: int = 0
        self._last_alerted: dict[str, float] = {}

    def process(
        self,
        cadence_results: list[CadenceResult],
        rule_matches: list[RuleMatch],
        threat_verdict: ThreatVerdict | None = None,
        process_names: dict[str, str] | None = None,
        intent_chains: list[Any] | None = None,
    ) -> list[Alert]:
        """Process detection results into alerts and route to outputs."""
        alerts: list[Alert] = []

        # Group rule matches by flow
        flow_matches: dict[str, list[RuleMatch]] = {}
        for match in rule_matches:
            flow_matches.setdefault(match.flow_key, []).append(match)

        # Build cadence lookup
        cadence_map: dict[str, CadenceResult] = {}
        for cr in cadence_results:
            cadence_map[cr.flow_key_str] = cr

        # Create one alert per suspicious flow
        for flow_key, matches in flow_matches.items():
            highest_severity = min(
                (SEVERITY_ORDER.get(m.severity, 4) for m in matches),
                default=4,
            )
            severity_name = next(
                k for k, v in SEVERITY_ORDER.items() if v == highest_severity
            )

            # Skip if below minimum severity
            if highest_severity > SEVERITY_ORDER.get(self.config.min_severity, 3):
                continue

            # Skip allowlisted flows (IP/CIDR, port, SNI, or eBPF process name)
            cadence = cadence_map.get(flow_key)
            server_name = getattr(cadence, "server_name", "") if cadence else ""
            proc_name = (process_names or {}).get(flow_key, "")
            if is_allowlisted(
                getattr(self.config, "allowlist", None),
                flow_key,
                server_name=server_name,
                process_name=proc_name,
            ):
                continue

            # Build alert title from highest-severity rule
            top_match = min(matches, key=lambda m: SEVERITY_ORDER.get(m.severity, 4))

            # Enforce per-(flow, rule_id) cooldown deduplication when configured
            now = datetime.now(timezone.utc)
            cooldown = float(getattr(self.config, "cooldown_seconds", 0.0) or 0.0)
            if cooldown > 0:
                cd_key = f"{flow_key}|{top_match.rule.id}"
                now_ts = now.timestamp()
                last_ts = self._last_alerted.get(cd_key)
                if last_ts is not None and (now_ts - last_ts) < cooldown:
                    continue
                self._last_alerted[cd_key] = now_ts

            self._alert_counter += 1
            alert_id = f"AEGIS-{now.strftime('%Y%m%d')}-{self._alert_counter:04d}"

            evidence: list[str] = []
            if cadence:
                evidence.extend(cadence.evidence)
            for m in matches:
                evidence.extend(m.matched_conditions)

            alert = Alert(
                alert_id=alert_id,
                timestamp=now.isoformat(),
                severity=severity_name,
                title=top_match.rule.name,
                description=top_match.details,
                flow=flow_key,
                rule_matches=[m.to_dict() for m in matches],
                cadence_data=cadence.to_dict() if cadence else {},
                threat_verdict=threat_verdict.to_dict() if threat_verdict else {},
                evidence=evidence,
            )
            alerts.append(alert)

        # Also emit an alert if LLM threat verdict indicates a threat without rule matches
        if not alerts and threat_verdict is not None:
            v_sev = SEVERITY_ORDER.get(threat_verdict.severity, 4)
            min_sev = SEVERITY_ORDER.get(self.config.min_severity, 3)
            if (
                threat_verdict.classification not in ("human", "benign", "clean")
                and v_sev <= min_sev
            ):
                self._alert_counter += 1
                now = datetime.now(timezone.utc)
                alert_id = f"AEGIS-{now.strftime('%Y%m%d')}-{self._alert_counter:04d}"
                alerts.append(
                    Alert(
                        alert_id=alert_id,
                        timestamp=now.isoformat(),
                        severity=threat_verdict.severity,
                        title=f"LLM Threat Verdict: {threat_verdict.classification}",
                        description=threat_verdict.summary,
                        flow="multi-flow",
                        rule_matches=[],
                        cadence_data={},
                        threat_verdict=threat_verdict.to_dict(),
                        evidence=threat_verdict.recommended_actions[:5],
                    )
                )

        # Emit high-severity alerts for correlated deterministic intent chains
        if intent_chains:
            min_sev = SEVERITY_ORDER.get(self.config.min_severity, 3)
            if SEVERITY_ORDER["high"] <= min_sev:
                for ch in intent_chains:
                    self._alert_counter += 1
                    now = datetime.now(timezone.utc)
                    alert_id = f"AEGIS-{now.strftime('%Y%m%d')}-{self._alert_counter:04d}"
                    steps = getattr(ch, "steps", []) or []
                    ev = [
                        str(s.get("action", ""))
                        for s in steps
                        if isinstance(s, dict) and s.get("action")
                    ]
                    alerts.append(
                        Alert(
                            alert_id=alert_id,
                            timestamp=now.isoformat(),
                            severity="high",
                            title=f"Correlated Intent Chain: {getattr(ch, 'attack_type', 'unknown')}",
                            description=f"Multi-flow correlation {getattr(ch, 'chain_id', '')} ({len(steps)} steps)",
                            flow=str(getattr(ch, "chain_id", "multi-flow")),
                            evidence=ev,
                        )
                    )

        # Route to outputs
        for alert in alerts:
            if self.config.console_enabled:
                print(
                    f"[{alert.severity.upper()}] {alert.alert_id} {alert.title} ({alert.flow})"
                )
            if self.config.json_log_enabled:
                self._write_json_log(alert)
            if self.config.webhook_enabled and self.config.webhook_url:
                self._send_webhook(alert)

        return alerts

    def _write_json_log(self, alert: Alert) -> None:
        """Append alert to JSONL log file with owner-only permissions."""
        log_path = self.config.json_log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(log_path.parent, 0o700)
        except OSError:
            pass
        fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        fmt = str(getattr(self.config, "output_format", "jsonl") or "jsonl").lower()
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            if fmt == "ecs":
                f.write(json.dumps(alert.to_ecs()) + "\n")
            elif fmt == "cef":
                f.write(alert.to_cef() + "\n")
            else:
                f.write(json.dumps(alert.to_dict()) + "\n")

    def _send_webhook(self, alert: Alert) -> None:
        """Send alert to configured webhook URL with SSRF protection."""
        try:
            url = validate_webhook_url(self.config.webhook_url)
            httpx.post(
                url,
                json=alert.to_dict(),
                timeout=10.0,
                follow_redirects=False,
            )
        except Exception as e:
            logger.debug("Webhook delivery failed: %s", e)  # Best-effort delivery


def append_analysis_summary(alert_log_path, summary: dict[str, Any]) -> None:
    """Append an analysis summary JSON object to analyses.jsonl alongside alerts.jsonl (0600)."""
    from pathlib import Path

    if not alert_log_path or not isinstance(summary, dict):
        return
    p = Path(alert_log_path).parent / "analyses.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    doc = dict(summary)
    doc.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(doc) + "\n")
