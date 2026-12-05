"""Ingest Phantom vulnerability findings and generate custom Aegis YAML rules."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import yaml

from .rules import Rule

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9_-]+")
_VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _sanitize_rule_id(raw: str, idx: int) -> str:
    cleaned = _SAFE_ID_RE.sub("-", str(raw or "").strip().upper()).strip("-")
    if not cleaned:
        return f"PHANTOM-{idx + 1:03d}"
    if not cleaned.startswith("PHANTOM-"):
        cleaned = f"PHANTOM-{cleaned}"
    return cleaned


def _normalize_severity(sev: str) -> str:
    s = str(sev or "").strip().lower()
    return s if s in _VALID_SEVERITIES else "medium"


def ingest_phantom_findings(
    findings_path: Path,
    rules_dir: Path,
    dry_run: bool = False,
) -> tuple[list[Rule], list[Path]]:
    """Parse a Phantom JSON findings report and write scoped YAML rules to rules_dir."""
    if not findings_path.is_file():
        raise FileNotFoundError(f"Phantom findings file not found: {findings_path}")

    raw = json.loads(findings_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        findings = raw.get("findings", [])
    elif isinstance(raw, list):
        findings = raw
    else:
        raise ValueError("Phantom findings JSON must be an object with 'findings' or a list")

    if not isinstance(findings, list) or not findings:
        raise ValueError(f"No findings present in {findings_path}")

    if not dry_run:
        rules_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(rules_dir, 0o700)
        except OSError:
            pass

    generated_rules: list[Rule] = []
    written_paths: list[Path] = []

    for idx, item in enumerate(findings):
        if not isinstance(item, dict):
            continue
        rule_id = _sanitize_rule_id(str(item.get("id", "")), idx)
        title = str(item.get("title", "")).strip() or f"Phantom Finding {rule_id}"
        desc = str(item.get("description", "")).strip() or f"Auto-generated from Phantom finding {rule_id}"
        severity = _normalize_severity(str(item.get("severity", "medium")))
        raw_tags = item.get("tags", [])
        tags = ["phantom"] + ([str(t) for t in raw_tags] if isinstance(raw_tags, list) else [])

        cond: dict[str, Any] = {
            "classification": str(item.get("classification", "agent")).lower(),
            "min_confidence": float(item.get("min_confidence", 0.6) or 0.6),
        }
        if isinstance(item.get("mean_iat_range"), list) and len(item["mean_iat_range"]) == 2:
            cond["mean_iat_range"] = [float(item["mean_iat_range"][0]), float(item["mean_iat_range"][1])]
        if item.get("cv_max"):
            cond["cv_max"] = float(item["cv_max"])
        if item.get("regularity_min"):
            cond["regularity_min"] = float(item["regularity_min"])
        if item.get("min_bytes"):
            cond["min_bytes"] = float(item["min_bytes"])

        rule = Rule(
            id=rule_id,
            name=title,
            description=desc,
            severity=severity,
            tags=tags,
            enabled=True,
            conditions=cond,
        )
        generated_rules.append(rule)

        if not dry_run:
            out_path = rules_dir / f"{rule_id.lower()}.yaml"
            rule_doc = {
                "id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "severity": rule.severity,
                "enabled": rule.enabled,
                "tags": rule.tags,
                "conditions": rule.conditions,
            }
            fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                yaml.safe_dump(rule_doc, f, sort_keys=False)
            written_paths.append(out_path)

    return generated_rules, written_paths
