from pathlib import Path

import pytest

from sentinel.core.config import SentinelConfig, load_config
from sentinel.core.errors import ConfigError


def test_defaults_are_safe() -> None:
    cfg = SentinelConfig()
    assert cfg.api.host == "127.0.0.1" and not cfg.api.allow_remote
    assert cfg.evidence.argument_capture == "metadata"
    assert cfg.approvals.ttl_seconds == 300


def test_load_without_file_or_env(tmp_path: Path) -> None:
    cfg = load_config(None, env={}, cwd=tmp_path)
    assert cfg.data_dir == (tmp_path / ".sentinel").resolve()


def test_file_relative_paths_resolve_to_file_dir(tmp_path: Path) -> None:
    sub = tmp_path / "proj"
    sub.mkdir()
    f = sub / "sentinel.yaml"
    f.write_text("data_dir: state\npolicy_path: p.yaml\nlogging: {level: DEBUG}\n")
    cfg = load_config(f, env={}, cwd=tmp_path)
    assert cfg.data_dir == (sub / "state").resolve()
    assert cfg.policy_path == (sub / "p.yaml").resolve()
    assert cfg.logging.level == "DEBUG"


def test_env_overrides_file(tmp_path: Path) -> None:
    f = tmp_path / "c.yaml"
    f.write_text("logging: {level: DEBUG}\napi: {port: 9000}\n")
    cfg = load_config(
        f, env={"SENTINEL_LOG_LEVEL": "ERROR", "SENTINEL_DATA_DIR": "rel"}, cwd=tmp_path
    )
    assert cfg.logging.level == "ERROR"
    assert cfg.api.port == 9000
    assert cfg.data_dir == (tmp_path / "rel").resolve()


def test_unknown_keys_rejected(tmp_path: Path) -> None:
    f = tmp_path / "c.yaml"
    f.write_text("bogus: 1\n")
    with pytest.raises(ConfigError, match="bogus"):
        load_config(f, env={})


def test_fail_closed_cannot_be_disabled(tmp_path: Path) -> None:
    f = tmp_path / "c.yaml"
    f.write_text("fail_closed: false\n")
    with pytest.raises(ConfigError, match="fail_closed"):
        load_config(f, env={})


def test_duplicate_keys_rejected(tmp_path: Path) -> None:
    f = tmp_path / "c.yaml"
    f.write_text("logging: {level: INFO}\nlogging: {level: DEBUG}\n")
    with pytest.raises(ConfigError, match="duplicate"):
        load_config(f, env={})


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.5", "example.com"])  # noqa: S104
def test_non_loopback_requires_explicit_opt_in(host: str) -> None:
    with pytest.raises(ConfigError, match="not loopback"):
        load_config(None, env={"SENTINEL_API_HOST": host})
    cfg = load_config(None, env={"SENTINEL_API_HOST": host, "SENTINEL_API_ALLOW_REMOTE": "true"})
    assert cfg.api.host == host


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost", "127.5.5.5"])
def test_loopback_hosts_accepted(host: str) -> None:
    assert load_config(None, env={"SENTINEL_API_HOST": host}).api.host == host


def test_bad_env_values() -> None:
    with pytest.raises(ConfigError, match="boolean"):
        load_config(None, env={"SENTINEL_API_ALLOW_REMOTE": "maybe"})
    with pytest.raises(ConfigError, match="port"):
        load_config(None, env={"SENTINEL_API_PORT": "70000"})
    with pytest.raises(ConfigError):
        load_config(None, env={"SENTINEL_LOG_LEVEL": "LOUD"})


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "nope.yaml", env={})
