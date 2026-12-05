"""Cadence analysis: the core of Aegis.

Detects LLM-driven traffic by analyzing inter-arrival time patterns.
Key insight: LLM streaming responses have characteristic timing rhythms
that differ fundamentally from human interaction patterns.

Detection methods:
1. IAT Regularity Score — measures how uniform packet spacing is
2. Coefficient of Variation — low CV = suspiciously regular (agent)
3. Autocorrelation — agents produce periodic patterns
4. Mode Clustering — LLM tokens cluster around model-specific intervals
5. Transition Detection — identifies human→agent handoff points
"""

from dataclasses import dataclass, field
from enum import Enum

import numpy as np

from ..capture.flows import NetworkFlow
from ..config import CadenceConfig


class CadenceClassification(str, Enum):
    AGENT = "agent"
    HUMAN = "human"
    MIXED = "mixed"
    UNKNOWN = "unknown"


# Known LLM model ITT profiles (mean_ms, std_ms) from research
# These are approximate fingerprints for popular models during streaming
KNOWN_MODEL_PROFILES: dict[str, tuple[float, float]] = {
    "gpt-4o": (32.0, 8.0),
    "gpt-4o-mini": (25.0, 6.0),
    "claude-3.5-sonnet": (38.0, 7.0),
    "claude-opus-4-6": (42.0, 9.0),
    "llama-3-70b": (55.0, 12.0),
    "llama-4-scout": (48.0, 10.0),
    "qwen-72b": (50.0, 11.0),
    "deepseek-v3": (40.0, 8.0),
    "ollama-local": (45.0, 15.0),  # Wide variance for local inference
}

# Known C2 beaconing profiles (mean_ms, std_ms) — second-scale intervals
# These detect command-and-control callback patterns, NOT LLM streaming
KNOWN_C2_PROFILES: dict[str, tuple[float, float]] = {
    "voidlink-aggressive": (4096.0, 819.0),  # 4096ms ± 20% jitter
    "voidlink-paranoid": (1024.0, 307.0),  # 1024ms ± 30% jitter
    "cobalt-strike-default": (60000.0, 12000.0),  # 60s ± 20%
    "cobalt-strike-fast": (5000.0, 1000.0),  # 5s ± 20%
    "generic-beacon-1s": (1000.0, 200.0),  # 1s ± 20%
    "generic-beacon-5s": (5000.0, 1000.0),  # 5s ± 20%
    "generic-beacon-30s": (30000.0, 6000.0),  # 30s ± 20%
}


@dataclass
class ModelFingerprint:
    model_name: str
    confidence: float
    mean_iat_ms: float
    profile_distance: float


@dataclass
class CadenceResult:
    """Result of cadence analysis on a single flow."""

    flow_key_str: str
    classification: CadenceClassification
    confidence: float

    # Statistical features
    mean_iat_ms: float = 0.0
    std_iat_ms: float = 0.0
    cv: float = 0.0  # Coefficient of variation
    regularity_score: float = 0.0  # 0=chaotic, 1=perfectly regular
    autocorrelation_peak: float = 0.0
    spectral_peak_score: float = 0.0
    mean_payload_bytes: float = 0.0
    payload_cv: float = 0.0
    mtu_ratio: float = 0.0
    agentic_loop_cycles: int = 0
    agentic_loop_detected: bool = False
    server_name: str = ""

    # Model fingerprinting
    model_fingerprints: list[ModelFingerprint] = field(default_factory=list)
    best_model_match: str = ""

    # Transition detection
    transition_detected: bool = False
    transition_index: int = -1

    # Raw data for downstream analysis
    packet_count: int = 0
    duration_seconds: float = 0.0
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "flow": self.flow_key_str,
            "server_name": self.server_name,
            "classification": self.classification.value,
            "confidence": round(self.confidence, 3),
            "mean_iat_ms": round(self.mean_iat_ms, 2),
            "std_iat_ms": round(self.std_iat_ms, 2),
            "cv": round(self.cv, 3),
            "regularity_score": round(self.regularity_score, 3),
            "autocorrelation_peak": round(self.autocorrelation_peak, 3),
            "spectral_peak_score": round(self.spectral_peak_score, 3),
            "mean_payload_bytes": round(self.mean_payload_bytes, 2),
            "payload_cv": round(self.payload_cv, 3),
            "mtu_ratio": round(self.mtu_ratio, 3),
            "agentic_loop_cycles": self.agentic_loop_cycles,
            "agentic_loop_detected": self.agentic_loop_detected,
            "best_model_match": self.best_model_match,
            "transition_detected": self.transition_detected,
            "packet_count": self.packet_count,
            "duration_seconds": round(self.duration_seconds, 2),
            "evidence": self.evidence,
        }


class CadenceAnalyzer:
    """Analyzes network flow timing to detect LLM-driven traffic."""

    def __init__(self, config: CadenceConfig):
        self.config: CadenceConfig = config
        self._custom_profiles: dict[str, tuple[float, float]] = self._load_custom_profiles()
        self._baseline_history: list[tuple[float, float]] = []  # (timestamp, regularity)

    def _load_custom_profiles(self) -> dict[str, tuple[float, float]]:
        """Load custom ITT model profiles (*.yaml, *.yml, *.json) from itt_profiles_dir."""
        import json
        import yaml

        profiles: dict[str, tuple[float, float]] = {}
        pdir = getattr(self.config, "itt_profiles_dir", None)
        if not pdir or not pdir.exists():
            return profiles
        files = sorted(
            list(pdir.glob("*.yaml")) + list(pdir.glob("*.yml")) + list(pdir.glob("*.json"))
        )
        for pf in files:
            try:
                with open(pf, encoding="utf-8") as f:
                    data = json.load(f) if pf.suffix == ".json" else yaml.safe_load(f)
                if not isinstance(data, dict):
                    continue
                for name, vals in data.items():
                    if isinstance(vals, dict) and "mean_ms" in vals and "std_ms" in vals:
                        profiles[str(name)] = (float(vals["mean_ms"]), float(vals["std_ms"]))
                    elif isinstance(vals, (list, tuple)) and len(vals) == 2:
                        profiles[str(name)] = (float(vals[0]), float(vals[1]))
            except Exception:
                continue
        return profiles

    def _check_baseline_anomaly(self, regularity: float, timestamp: float) -> str | None:
        """Update rolling behavioral baseline and flag statistical deviations."""
        window = max(1.0, float(self.config.baseline_window_seconds))
        cutoff = timestamp - window
        self._baseline_history = [(t, r) for (t, r) in self._baseline_history if t >= cutoff]
        anomaly_msg: str | None = None
        if len(self._baseline_history) >= 5:
            vals = np.array([r for _, r in self._baseline_history], dtype=np.float64)
            b_mean = float(np.mean(vals))
            b_std = float(np.std(vals))
            if b_std > 1e-6:
                z = abs(regularity - b_mean) / b_std
                if z >= self.config.anomaly_sensitivity:
                    anomaly_msg = (
                        f"Baseline anomaly: regularity={regularity:.3f} deviates "
                        f"{z:.1f}σ from rolling mean {b_mean:.3f}"
                    )
        self._baseline_history.append((timestamp, regularity))
        return anomaly_msg

    def analyze_flow(self, flow: NetworkFlow) -> CadenceResult | None:
        """Analyze a single flow for LLM cadence patterns.

        Returns None if the flow has insufficient data.
        """
        # Use payload-bearing reverse (server→client) IATs to exclude zero-payload TCP ACKs
        iats = flow.payload_reverse_iats
        if len(iats) < self.config.min_packets_for_analysis:
            iats = flow.payload_inter_arrival_times
            if len(iats) < self.config.min_packets_for_analysis:
                return None

        flow_key_str = (
            f"{flow.key.src_ip}:{flow.key.src_port}"
            + f" → {flow.key.dst_ip}:{flow.key.dst_port}"
            + f" ({flow.key.protocol})"
        )

        iat_array = np.array(iats, dtype=np.float64)

        # Core statistical features
        mean_iat = float(np.mean(iat_array))
        std_iat = float(np.std(iat_array))
        cv = std_iat / mean_iat if mean_iat > 0 else float("inf")

        regularity = self._compute_regularity(iat_array, bucket_ms=self.config.iat_bucket_ms)
        autocorr_peak = self._compute_autocorrelation(iat_array)
        spectral_peak = self._compute_spectral_peak(iat_array)
        mean_payload, payload_cv, mtu_ratio = self._compute_payload_stats(flow)
        loop_cycles = self._detect_agentic_loop(flow)
        loop_detected = loop_cycles >= 3
        fingerprints = self._fingerprint_model(mean_iat, std_iat)
        transition_idx = self._detect_transition(iat_array)

        # Classification logic
        classification, confidence, evidence = self._classify(
            cv=cv,
            regularity=regularity,
            autocorr_peak=autocorr_peak,
            fingerprints=fingerprints,
            transition_idx=transition_idx,
            mean_iat=mean_iat,
            std_iat=std_iat,
            iat_array=iat_array,
        )

        if mtu_ratio > 0.6 and classification == CadenceClassification.AGENT and not loop_detected:
            evidence.append(
                f"High MTU packet ratio ({mtu_ratio:.0%}) — bulk transfer, not token streaming"
            )
            classification = CadenceClassification.HUMAN
            confidence = max(0.5, confidence * 0.6)

        if loop_detected:
            evidence.append(
                f"Autonomous agentic think-stream-act loop detected ({loop_cycles} cycles)"
            )
            if classification != CadenceClassification.MIXED:
                classification = CadenceClassification.AGENT
                confidence = max(confidence, 0.80)

        baseline_note = self._check_baseline_anomaly(regularity, flow.last_seen or 0.0)
        if baseline_note:
            evidence.append(baseline_note)

        return CadenceResult(
            flow_key_str=flow_key_str,
            server_name=flow.server_name,
            classification=classification,
            confidence=confidence,
            mean_iat_ms=mean_iat,
            std_iat_ms=std_iat,
            cv=cv,
            regularity_score=regularity,
            autocorrelation_peak=autocorr_peak,
            spectral_peak_score=spectral_peak,
            mean_payload_bytes=mean_payload,
            payload_cv=payload_cv,
            mtu_ratio=mtu_ratio,
            agentic_loop_cycles=loop_cycles,
            agentic_loop_detected=loop_detected,
            model_fingerprints=fingerprints,
            best_model_match=fingerprints[0].model_name if fingerprints else "",
            transition_detected=transition_idx >= 0,
            transition_index=transition_idx,
            packet_count=flow.packet_count,
            duration_seconds=flow.duration,
            evidence=evidence,
        )

    @staticmethod
    def _compute_spectral_peak(iats: np.ndarray) -> float:
        """Compute Rayleigh circular phase-locking periodicity score in [0.0, 1.0].

        Resilient to ±25% beacon jitter where lag autocorrelation degrades.
        """
        if len(iats) < 10:
            return 0.0
        mean_val = float(np.mean(iats))
        if mean_val <= 0:
            return 0.0
        theta = np.pi * (iats / mean_val)
        rayleigh = float(np.hypot(np.mean(np.cos(theta)), np.mean(np.sin(theta))))
        return min(1.0, max(0.0, rayleigh))

    @staticmethod
    def _compute_payload_stats(flow: NetworkFlow) -> tuple[float, float, float]:
        """Compute (mean_payload_bytes, payload_cv, mtu_ratio>=1200B)."""
        sizes = [p.payload_size for p in flow.reverse_packets if p.payload_size > 0]
        if not sizes:
            sizes = [p.payload_size for p in flow.packets if p.payload_size > 0]
        if not sizes:
            return 0.0, 0.0, 0.0
        arr = np.array(sizes, dtype=np.float64)
        mean_sz = float(np.mean(arr))
        std_sz = float(np.std(arr))
        cv = std_sz / mean_sz if mean_sz > 0 else 0.0
        mtu_ratio = float(np.sum(arr >= 1200.0)) / float(len(arr))
        return mean_sz, cv, mtu_ratio

    @staticmethod
    def _detect_agentic_loop(flow: NetworkFlow) -> int:
        """Count repeating client-prompt -> TTFT pause -> server-token-burst cycles."""
        pkts = [p for p in flow.packets if p.payload_size > 0]
        if len(pkts) < 20:
            return 0
        cycles = 0
        i = 0
        n = len(pkts)
        while i < n:
            if pkts[i].direction != "forward":
                i += 1
                continue
            last_fwd = pkts[i].timestamp
            while i < n and pkts[i].direction == "forward":
                last_fwd = pkts[i].timestamp
                i += 1
            if i >= n:
                break
            ttft = pkts[i].timestamp - last_fwd
            burst_start = i
            while i < n and pkts[i].direction == "reverse":
                i += 1
            burst_len = i - burst_start
            if 0.15 <= ttft <= 15.0 and burst_len >= 5:
                burst_iats = [
                    (pkts[j].timestamp - pkts[j - 1].timestamp) * 1000.0
                    for j in range(burst_start + 1, i)
                ]
                bm = float(np.mean(burst_iats))
                if 5.0 < bm < 200.0:
                    cycles += 1
        return cycles

    def analyze_flows(self, flows: list[NetworkFlow]) -> list[CadenceResult]:
        """Analyze multiple flows. Returns results for flows with sufficient data."""
        results: list[CadenceResult] = []
        for flow in flows:
            result = self.analyze_flow(flow)
            if result is not None:
                results.append(result)
        return results

    @staticmethod
    def _compute_regularity(iats: np.ndarray, bucket_ms: float = 0.0) -> float:
        """Compute regularity score: how uniform are the inter-arrival times?

        Returns 0.0 (chaotic) to 1.0 (perfectly regular).
        Combines normalized Shannon entropy over [0, max(iats)] with CV concentration
        so regularity is scale-invariant and bounded in [0.0, 1.0].
        """
        if len(iats) < 5:
            return 0.0

        min_val = float(np.min(iats))
        max_val = float(np.max(iats))
        if max_val - min_val <= 1e-9:
            return 1.0

        n_bins = min(50, len(iats) // 4)
        if n_bins < 3:
            return 0.0

        low = min(0.0, min_val)
        counts, _ = np.histogram(iats, bins=n_bins, range=(low, max_val), density=False)
        total = float(np.sum(counts))
        if total <= 0:
            return 0.0
        probs = counts[counts > 0].astype(float) / total

        # Normalized Shannon entropy: 0 = all mass in one bin (regular), 1 = uniform
        entropy = -float(np.sum(probs * np.log2(probs))) / float(np.log2(n_bins))
        entropy_reg = max(0.0, min(1.0, 1.0 - entropy))

        mean_val = float(np.mean(iats))
        std_val = float(np.std(iats))
        cv = std_val / mean_val if mean_val > 0 else float("inf")
        cv_reg = float(np.exp(-cv)) if np.isfinite(cv) else 0.0

        regularity = 0.15 * entropy_reg + 0.85 * cv_reg
        return max(0.0, min(1.0, regularity))

    @staticmethod
    def _compute_autocorrelation(iats: np.ndarray) -> float:
        """Compute peak autocorrelation at non-zero lag.

        High autocorrelation means periodic/regular timing (agent-like).
        """
        if len(iats) < 10:
            return 0.0

        centered = iats - np.mean(iats)
        norm = np.sum(centered**2)
        if norm < 1e-10:
            return 1.0  # Perfectly regular

        max_lag = min(len(iats) // 2, 50)
        best_corr = 0.0
        for lag in range(1, max_lag):
            corr = np.sum(centered[: len(centered) - lag] * centered[lag:]) / norm
            best_corr = max(best_corr, float(corr))

        return best_corr

    def _fingerprint_model(
        self,
        mean_iat: float,
        std_iat: float,
    ) -> list[ModelFingerprint]:
        """Compare observed IAT statistics against known LLM model and C2 beaconing profiles."""
        fingerprints: list[ModelFingerprint] = []

        all_model_profiles = dict(KNOWN_MODEL_PROFILES)
        if getattr(self, "_custom_profiles", None):
            all_model_profiles.update(self._custom_profiles)

        for model_name, (profile_mean, profile_std) in all_model_profiles.items():
            mean_dist = abs(mean_iat - profile_mean) / max(profile_std, 1.0)
            std_dist = abs(std_iat - profile_std) / max(profile_std, 1.0)
            distance = (mean_dist**2 + std_dist**2) ** 0.5
            confidence = float(np.exp(-(distance**2) / 4.0))
            if confidence > 0.1:
                fingerprints.append(
                    ModelFingerprint(
                        model_name=model_name,
                        confidence=confidence,
                        mean_iat_ms=mean_iat,
                        profile_distance=distance,
                    )
                )

        for profile_name, (profile_mean, profile_std) in KNOWN_C2_PROFILES.items():
            mean_dist = abs(mean_iat - profile_mean) / max(profile_std, 1.0)
            std_dist = abs(std_iat - profile_std) / max(profile_std, 1.0)
            distance = (mean_dist**2 + std_dist**2) ** 0.5
            confidence = float(np.exp(-(distance**2) / 4.0))
            if confidence > 0.1:
                fingerprints.append(
                    ModelFingerprint(
                        model_name=f"c2:{profile_name}",
                        confidence=confidence,
                        mean_iat_ms=mean_iat,
                        profile_distance=distance,
                    )
                )

        fingerprints.sort(key=lambda f: f.confidence, reverse=True)
        return fingerprints[:5]

    def _detect_transition(self, iats: np.ndarray) -> int:
        """Detect human→agent transition point using sliding window CV analysis.

        Returns the index where a transition is detected, or -1.
        """
        window = self.config.itt_window_size
        if len(iats) < window * 2:
            return -1

        # Compute sliding window CV
        cvs: list[float] = []
        for i in range(len(iats) - window + 1):
            w = iats[i : i + window]
            mean = float(np.mean(w))
            std = float(np.std(w))
            cv = std / mean if mean > 0 else float("inf")
            cvs.append(cv)

        if len(cvs) < 2:
            return -1

        cv_array = np.array(cvs)

        # Look for a significant drop in CV (human → agent = high CV → low CV)
        for i in range(1, len(cv_array)):
            if cv_array[i - 1] > 0.5 and cv_array[i] < 0.2:
                # Confirm it stays low
                remaining = cv_array[i:]
                if len(remaining) >= 5 and float(np.mean(remaining[:5])) < 0.25:
                    return i + window  # Approximate packet index

        return -1

    def _classify(
        self,
        cv: float,
        regularity: float,
        autocorr_peak: float,
        fingerprints: list[ModelFingerprint],
        transition_idx: int,
        mean_iat: float,
        std_iat: float,
        iat_array: np.ndarray,
    ) -> tuple[CadenceClassification, float, list[str]]:
        """Classify flow as agent/human/mixed based on all features."""
        evidence: list[str] = []
        scores: dict[str, float] = {"agent": 0.0, "human": 0.0, "mixed": 0.0}

        # Feature 1: Coefficient of variation
        jitter_thresh = self.config.human_jitter_threshold
        if cv < jitter_thresh:
            scores["agent"] += 0.3
            evidence.append(f"Very low CV ({cv:.3f}) — suspiciously regular timing")
        elif cv < max(0.3, jitter_thresh * 2):
            scores["agent"] += 0.15
            evidence.append(f"Low CV ({cv:.3f}) — moderately regular")
        elif cv > 0.8:
            scores["human"] += 0.25
            evidence.append(f"High CV ({cv:.3f}) — natural timing variance")
        elif cv > 0.40:
            scores["human"] += 0.20
            evidence.append(f"Elevated CV ({cv:.3f}) — natural timing variance")
        else:
            evidence.append(f"Moderate CV ({cv:.3f})")

        # Feature 2: Regularity score
        if regularity > self.config.agent_regularity_threshold:
            scores["agent"] += 0.25
            evidence.append(
                f"High regularity ({regularity:.3f}) — above agent threshold"
            )
        elif regularity < 0.40:
            scores["human"] += 0.2
            evidence.append(f"Low regularity ({regularity:.3f}) — human-like jitter")

        # Feature 3: Autocorrelation
        if autocorr_peak > 0.7:
            scores["agent"] += 0.2
            evidence.append(
                f"Strong autocorrelation ({autocorr_peak:.3f}) — periodic pattern"
            )
        elif autocorr_peak < 0.2:
            scores["human"] += 0.15
            evidence.append(f"Weak autocorrelation ({autocorr_peak:.3f}) — aperiodic")

        # Feature 4: Model fingerprint match
        if fingerprints and fingerprints[0].confidence > 0.5:
            scores["agent"] += 0.2
            best = fingerprints[0]
            evidence.append(
                f"Model fingerprint match: {best.model_name} "
                + f"({best.confidence:.0%} confidence)"
            )

        # Feature 5: Transition detection
        if transition_idx >= 0:
            scores["mixed"] += 0.4
            scores["agent"] += 0.1
            evidence.append(
                f"Human→agent transition detected at packet ~{transition_idx}"
            )

        # Feature 6: IAT range check (LLMs typically 15-80ms per token)
        if 15.0 < mean_iat < 80.0 and std_iat < 20.0:
            scores["agent"] += 0.15
            evidence.append(
                f"IAT in LLM streaming range ({mean_iat:.1f}ms ± {std_iat:.1f}ms)"
            )

        # Feature 6b: C2 beaconing range (500ms-10s with moderate regularity)
        if 500.0 < mean_iat < 10000.0 and cv < 0.35:
            scores["agent"] += 0.20
            evidence.append(
                f"IAT in C2 beaconing range ({mean_iat:.0f}ms ± {std_iat:.0f}ms, CV={cv:.3f})"
            )

        # Feature 7: No long pauses (agents don't "think" between commands)
        long_pauses = int(np.sum(iat_array > 5000))  # >5s pauses
        if long_pauses > 3:
            scores["human"] += 0.2
            evidence.append(f"{long_pauses} long pauses (>5s) — human think time")
        elif long_pauses == 0 and len(iat_array) > 50:
            scores["agent"] += 0.1
            evidence.append("No long pauses in sustained session — agent-like")

        # Determine winner
        total = sum(scores.values())
        if total < 0.1:
            return CadenceClassification.UNKNOWN, 0.0, evidence

        if scores["mixed"] > scores["agent"] and scores["mixed"] > scores["human"]:
            confidence = scores["mixed"] / total
            return CadenceClassification.MIXED, min(confidence, 0.95), evidence

        if scores["agent"] > scores["human"]:
            confidence = scores["agent"] / total
            return CadenceClassification.AGENT, min(confidence, 0.95), evidence

        confidence = scores["human"] / total
        return CadenceClassification.HUMAN, min(confidence, 0.95), evidence
