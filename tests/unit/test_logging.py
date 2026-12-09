import json
import sys
from io import StringIO

import pytest

from sentinel.core.errors import ConfigError
from sentinel.core.logging import configure_logging, get_logger


def test_json_logs_to_given_stream_and_redact(capsys: pytest.CaptureFixture[str]) -> None:
    buf = StringIO()
    configure_logging("INFO", "json", buf)
    get_logger("t").info("call with Bearer abcdefghijklmnop", extra={"password": "p", "n": 3})
    record = json.loads(buf.getvalue())
    assert record["level"] == "INFO" and record["n"] == 3
    assert record["password"] == "[REDACTED]"
    assert "abcdefghijklmnop" not in buf.getvalue()
    out, _ = capsys.readouterr()
    assert out == ""  # nothing on stdout


def test_text_format() -> None:
    buf = StringIO()
    configure_logging("DEBUG", "text", buf)
    get_logger("t").debug("hello", extra={"token": "x"})
    assert "hello" in buf.getvalue() and "[REDACTED]" in buf.getvalue()


def test_level_filtering() -> None:
    buf = StringIO()
    configure_logging("WARNING", "json", buf)
    get_logger().info("quiet")
    get_logger().warning("loud")
    assert "quiet" not in buf.getvalue() and "loud" in buf.getvalue()


def test_refuses_stdout() -> None:
    with pytest.raises(ConfigError, match="stdout"):
        configure_logging("INFO", "json", sys.stdout)
    with pytest.raises(ConfigError, match="stdout"):
        configure_logging("INFO", "json", sys.__stdout__)


def test_invalid_level() -> None:
    with pytest.raises(ConfigError, match="invalid log level"):
        configure_logging("LOUD", "json", StringIO())


def test_exception_text_redacted() -> None:
    buf = StringIO()
    configure_logging("ERROR", "json", buf)
    try:
        raise RuntimeError("failed with Bearer abcdefghijklmnop")
    except RuntimeError:
        get_logger().exception("boom")
    assert "abcdefghijklmnop" not in buf.getvalue()


def test_reconfigure_replaces_handlers() -> None:
    a, b = StringIO(), StringIO()
    configure_logging("INFO", "json", a)
    configure_logging("INFO", "json", b)
    get_logger().info("once")
    assert a.getvalue() == "" and "once" in b.getvalue()
