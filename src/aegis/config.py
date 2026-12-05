import os

from dataclasses import dataclass, field
from pathlib import Path

import yaml


def _load_dotenv(path: Path = Path(".env")) -> dict[str, str]:
    """Safely parse a .env file into key-value pairs without mutating os.environ."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if key:
                values[key] = val
    except OSError:
        return values
    return values


def _env_or_dotenv(key: str, default: str) -> str:
    env_val = os.environ.get(key)
    if env_val:
        return env_val
    dotenv_val = _load_dotenv().get(key)
    if dotenv_val:
        return dotenv_val
    return default


@dataclass
class OllamaConfig:
    base_url: str = field(default_factory=lambda: _env_or_dotenv("OLLAMA_URL", "http://localhost:11434"))
    model: str = field(default_factory=lambda: _env_or_dotenv("AEGIS_MODEL", "aegis-v2"))
    reasoning_model: str = field(default_factory=lambda: _env_or_dotenv("AEGIS_REASONING_MODEL", "llama3.2:latest"))
    temperature: float = 0.1
    timeout: int = 120
    max_tokens: int = 4096


@dataclass
class EmbeddedModelConfig:
    """Configuration for the embedded GGUF model (llama-cpp-python)."""

    model_path: str = ""  # auto-discovered if empty
    n_ctx: int = 2048  # context window size
    n_threads: int = 0  # 0 = auto-detect CPU count
    n_gpu_layers: int = 0  # 0 = CPU only, -1 = all layers on GPU
    verbose: bool = False


@dataclass
class HybridLLMConfig:
    """Configuration for the hybrid LLM backend (embedded + Ollama fallback)."""

    backend: str = "auto"  # "auto" | "embedded" | "ollama"
    embedded: EmbeddedModelConfig = field(default_factory=EmbeddedModelConfig)
    ollama: OllamaConfig = field(default_factory=OllamaConfig)


@dataclass
class CaptureConfig:
    interface: str = "any"
    bpf_filter: str = "tcp"
    snap_length: int = 96
    ring_buffer_size: int = 10000
    flow_timeout: float = 30.0
    pcap_dir: Path = field(default_factory=lambda: Path("./aegis-data/pcap"))


@dataclass
class CadenceConfig:
    # Inter-arrival time analysis
    min_packets_for_analysis: int = 20
    iat_bucket_ms: float = 5.0
    # Regularity thresholds
    human_jitter_threshold: float = 0.15
    agent_regularity_threshold: float = 0.85
    # ITT fingerprinting
    itt_window_size: int = 50
    itt_profiles_dir: Path = field(
        default_factory=lambda: Path("./aegis-data/profiles")
    )
    # Behavioral baseline
    baseline_window_seconds: float = 300.0
    anomaly_sensitivity: float = 2.0


@dataclass
class RulesConfig:
    rules_dir: Path = field(default_factory=lambda: Path("./aegis-data/rules"))
    builtin_enabled: bool = True


@dataclass
class AllowlistConfig:
    """Opt-in benign traffic exclusions to suppress false positives."""

    cidrs: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    snis: list[str] = field(default_factory=list)
    processes: list[str] = field(default_factory=list)


@dataclass
class AlertConfig:
    console_enabled: bool = True
    json_log_enabled: bool = True
    json_log_path: Path = field(
        default_factory=lambda: Path("./aegis-data/alerts.jsonl")
    )
    webhook_url: str = ""
    webhook_enabled: bool = False
    min_severity: str = "low"
    cooldown_seconds: float = 0.0
    output_format: str = "jsonl"  # "jsonl" | "ecs" | "cef"
    allowlist: AllowlistConfig = field(default_factory=AllowlistConfig)


@dataclass
class AegisConfig:
    ollama: OllamaConfig = field(default_factory=OllamaConfig)
    llm: HybridLLMConfig = field(default_factory=HybridLLMConfig)
    capture: CaptureConfig = field(default_factory=CaptureConfig)
    cadence: CadenceConfig = field(default_factory=CadenceConfig)
    rules: RulesConfig = field(default_factory=RulesConfig)
    alerts: AlertConfig = field(default_factory=AlertConfig)
    allowlist: AllowlistConfig = field(default_factory=AllowlistConfig)
    verbose: bool = False

    def __post_init__(self):
        self.llm.ollama = self.ollama
        if (
            self.allowlist.cidrs
            or self.allowlist.ips
            or self.allowlist.ports
            or self.allowlist.snis
            or self.allowlist.processes
        ):
            self.alerts.allowlist = self.allowlist

    @classmethod
    def from_file(cls, path: Path) -> "AegisConfig":
        if path.exists():
            with open(path) as f:
                data = yaml.safe_load(f) or {}
            if not isinstance(data, dict):
                return cls()
            config = cls()
            sections = ("ollama", "capture", "cadence", "rules", "alerts", "allowlist")
            for section_name in sections:
                section_data = data.get(section_name)
                if isinstance(section_data, dict):
                    section = getattr(config, section_name)
                    for k, v in section_data.items():
                        if hasattr(section, k):
                            current = getattr(section, k)
                            if isinstance(current, Path):
                                setattr(section, k, Path(v))
                            else:
                                setattr(section, k, v)
            if isinstance(data.get("allowlist"), dict):
                config.alerts.allowlist = config.allowlist
            embedded_data = data.get("embedded")
            if isinstance(embedded_data, dict):
                for k, v in embedded_data.items():
                    if hasattr(config.llm.embedded, k):
                        setattr(config.llm.embedded, k, v)
            llm_data = data.get("llm")
            if isinstance(llm_data, dict):
                if "backend" in llm_data and isinstance(llm_data["backend"], str):
                    config.llm.backend = llm_data["backend"]
                llm_embedded = llm_data.get("embedded")
                if isinstance(llm_embedded, dict):
                    for k, v in llm_embedded.items():
                        if hasattr(config.llm.embedded, k):
                            setattr(config.llm.embedded, k, v)
                llm_ollama = llm_data.get("ollama")
                if isinstance(llm_ollama, dict):
                    for k, v in llm_ollama.items():
                        if hasattr(config.ollama, k):
                            setattr(config.ollama, k, v)
            if "verbose" in data and isinstance(data["verbose"], bool):
                config.verbose = data["verbose"]
            # Environment variables override YAML config values when set.
            if os.environ.get("OLLAMA_URL"):
                config.ollama.base_url = os.environ["OLLAMA_URL"]
            if os.environ.get("AEGIS_MODEL"):
                config.ollama.model = os.environ["AEGIS_MODEL"]
            if os.environ.get("AEGIS_REASONING_MODEL"):
                config.ollama.reasoning_model = os.environ["AEGIS_REASONING_MODEL"]
            config.llm.ollama = config.ollama
            return config
        return cls()

    def ensure_dirs(self) -> None:
        for d in (
            self.capture.pcap_dir,
            self.cadence.itt_profiles_dir,
            self.rules.rules_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
        if self.alerts.json_log_enabled:
            self.alerts.json_log_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.alerts.json_log_path.parent, 0o700)
            except OSError:
                pass
