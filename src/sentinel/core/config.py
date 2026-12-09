"""Strict configuration: defaults < YAML file < environment (ADR-004, ADR-009)."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from sentinel.core.errors import ConfigError
from sentinel.core.yamlio import load_yaml_mapping

DEFAULT_CONFIG_NAME = "sentinel.yaml"


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ApiConfig(_Section):
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)
    allow_remote: bool = False

    @model_validator(mode="after")
    def _loopback_unless_explicit(self) -> Self:
        if not self.allow_remote and not _is_loopback(self.host):
            raise ValueError(
                f"api.host {self.host!r} is not loopback; set api.allow_remote: true to "
                "expose the API (see docs/security: remote deployment risks)"
            )
        return self


class ApprovalConfig(_Section):
    ttl_seconds: int = Field(default=300, ge=1, le=86_400)


class EvidenceConfig(_Section):
    #: "metadata" stores only argument keys/types/sizes/hash; "redacted" stores redacted values.
    argument_capture: Literal["metadata", "redacted"] = "metadata"


class LoggingConfig(_Section):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    format: Literal["json", "text"] = "json"


class SentinelConfig(_Section):
    """Top-level config. There is deliberately NO ``fail_closed`` switch (ADR-004)."""

    data_dir: Path = Path(".sentinel")
    policy_path: Path | None = None
    api: ApiConfig = Field(default_factory=ApiConfig)
    approvals: ApprovalConfig = Field(default_factory=ApprovalConfig)
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)


# env var -> dotted config path
ENV_OVERRIDES: dict[str, tuple[str, ...]] = {
    "SENTINEL_DATA_DIR": ("data_dir",),
    "SENTINEL_POLICY_PATH": ("policy_path",),
    "SENTINEL_LOG_LEVEL": ("logging", "level"),
    "SENTINEL_LOG_FORMAT": ("logging", "format"),
    "SENTINEL_API_HOST": ("api", "host"),
    "SENTINEL_API_PORT": ("api", "port"),
    "SENTINEL_API_ALLOW_REMOTE": ("api", "allow_remote"),
}


def _set_path(data: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
    node = data
    for key in path[:-1]:
        child = node.get(key)
        if not isinstance(child, dict):
            child = {}
            node[key] = child
        node = child
    node[path[-1]] = value


def _parse_bool(raw: str, name: str) -> bool:
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes"}:
        return True
    if lowered in {"0", "false", "no"}:
        return False
    raise ConfigError(f"{name}: expected a boolean (true/false), got {raw!r}")


def _format_errors(exc: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}" for err in exc.errors()
    )


def _absolutize(config: SentinelConfig, base: Path) -> SentinelConfig:
    updates: dict[str, Any] = {}
    if not config.data_dir.is_absolute():
        updates["data_dir"] = (base / config.data_dir).resolve()
    if config.policy_path is not None and not config.policy_path.is_absolute():
        updates["policy_path"] = (base / config.policy_path).resolve()
    return config.model_copy(update=updates) if updates else config


def load_config(
    path: Path | None = None,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> SentinelConfig:
    """Load configuration.

    Relative paths in a config *file* resolve against that file's directory; relative paths
    from the environment resolve against ``cwd``. Raises ``ConfigError`` on any problem.
    """
    environ = os.environ if env is None else env
    base_cwd = (cwd or Path.cwd()).resolve()
    data: dict[str, Any] = {}
    file_base = base_cwd

    if path is not None:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read config file {path}: {exc}") from exc
        try:
            data = load_yaml_mapping(text, source=str(path))
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        file_base = path.resolve().parent

    try:
        file_config = _absolutize(SentinelConfig.model_validate(data), file_base)
    except ValidationError as exc:
        raise ConfigError(f"invalid config: {_format_errors(exc)}") from exc

    overrides = {n: environ[n] for n in ENV_OVERRIDES if n in environ}
    if not overrides:
        return file_config

    merged = file_config.model_dump(mode="python")
    for name, raw in overrides.items():
        target = ENV_OVERRIDES[name]
        _set_path(merged, target, _parse_bool(raw, name) if target[-1] == "allow_remote" else raw)
    try:
        final = SentinelConfig.model_validate(merged)
    except ValidationError as exc:
        raise ConfigError(
            f"invalid config (after environment overrides): {_format_errors(exc)}"
        ) from exc
    # File-derived paths are already absolute; only env-supplied relative paths use cwd.
    return _absolutize(final, base_cwd)
