"""Phase 0 tests: configuration precedence, .env loading, YAML hardening, and version sync."""

from pathlib import Path
import os

from aegis import __version__
from aegis.config import AegisConfig, _load_dotenv


def test_version_unified():
    assert __version__ == "0.3.0"


def test_env_overrides_yaml(tmp_path: Path, monkeypatch):
    cfg_file = tmp_path / "aegis.yaml"
    cfg_file.write_text(
        "ollama:\n"
        "  base_url: http://from-yaml:11434\n"
        "  model: yaml-model\n"
        "  reasoning_model: yaml-reason\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OLLAMA_URL", "http://from-env:11434")
    monkeypatch.setenv("AEGIS_MODEL", "env-model")
    monkeypatch.delenv("AEGIS_REASONING_MODEL", raising=False)

    cfg = AegisConfig.from_file(cfg_file)
    assert cfg.ollama.base_url == "http://from-env:11434"
    assert cfg.ollama.model == "env-model"
    assert cfg.ollama.reasoning_model == "yaml-reason"
    assert cfg.llm.ollama.base_url == "http://from-env:11434"


def test_yaml_null_sections_and_attribute_injection_blocked(tmp_path: Path):
    cfg_file = tmp_path / "malformed.yaml"
    cfg_file.write_text(
        "ollama: null\n"
        "embedded:\n"
        "  injected_attr: pwned\n"
        "  n_ctx: 4096\n"
        "llm:\n"
        "  backend: ollama\n"
        "  ollama:\n"
        "    evil_key: bad\n"
        "    timeout: 90\n",
        encoding="utf-8",
    )
    cfg = AegisConfig.from_file(cfg_file)
    assert cfg.llm.embedded.n_ctx == 4096
    assert not hasattr(cfg.llm.embedded, "injected_attr")
    assert cfg.ollama.timeout == 90
    assert not hasattr(cfg.ollama, "evil_key")


def test_dotenv_loader(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n"
        "OLLAMA_URL=http://dotenv:11434\n"
        'AEGIS_MODEL="dotenv-model"\n'
        "export AEGIS_REASONING_MODEL='dotenv-reason'\n",
        encoding="utf-8",
    )
    parsed = _load_dotenv(env_file)
    assert parsed["OLLAMA_URL"] == "http://dotenv:11434"
    assert parsed["AEGIS_MODEL"] == "dotenv-model"
    assert parsed["AEGIS_REASONING_MODEL"] == "dotenv-reason"


def test_ensure_dirs_owner_only_permissions(tmp_path: Path):
    cfg = AegisConfig()
    cfg.capture.pcap_dir = tmp_path / "pcap"
    cfg.cadence.itt_profiles_dir = tmp_path / "profiles"
    cfg.rules.rules_dir = tmp_path / "rules"
    cfg.alerts.json_log_path = tmp_path / "alerts" / "alerts.jsonl"
    cfg.ensure_dirs()
    mode = os.stat(cfg.capture.pcap_dir).st_mode & 0o777
    assert mode == 0o700
