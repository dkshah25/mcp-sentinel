from sentinel.core.redaction import REDACTED, redact, redact_text


def test_redacts_sensitive_keys_and_reports_paths() -> None:
    r = redact({"path": "/tmp/a", "password": "hunter2", "nested": {"api_key": "abc", "ok": 1}})
    assert r.value == {
        "path": "/tmp/a",
        "password": REDACTED,
        "nested": {"api_key": REDACTED, "ok": 1},
    }
    assert sorted(r.paths) == ["nested.api_key", "password"]


def test_does_not_mutate_input() -> None:
    original = {"token": "t", "items": [{"secret": "s"}]}
    redact(original)
    assert original == {"token": "t", "items": [{"secret": "s"}]}


def test_empty_sensitive_values_left_alone() -> None:
    assert redact({"password": ""}).value == {"password": ""}


def test_value_patterns() -> None:
    samples = [
        "Authorization: Bearer abcdefghijklmnop",
        "key AKIAABCDEFGHIJKLMNOP end",
        "ghp_" + "a" * 36,
        "sk-" + "b" * 32,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig",
        "xoxb-1234567890-abcdef",
        "postgres://admin:s3cret@db.local/x",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
    ]
    for s in samples:
        out, changed = redact_text(s)
        assert changed, s
        for leaked in ("abcdefghijklmnop", "AKIAABCDEFGHIJKLMNOP", "s3cret", "MIIB"):
            assert leaked not in out


def test_url_redaction_keeps_host() -> None:
    out, _ = redact_text("postgres://admin:s3cret@db.local/x")
    assert out == f"postgres://{REDACTED}@db.local/x"


def test_secrets_in_lists_and_nested_strings() -> None:
    r = redact({"args": ["ok", "Bearer abcdefghijklmnop"]})
    assert r.value["args"][1] == REDACTED
    assert r.paths == ["args[1]"]


def test_benign_text_untouched() -> None:
    assert redact_text("read /home/user/notes.txt please")[1] is False


def test_depth_limit_does_not_recurse_forever() -> None:
    deep: dict[str, object] = {}
    node = deep
    for _ in range(100):
        child: dict[str, object] = {}
        node["a"] = child
        node = child
    r = redact(deep)
    assert r.paths  # truncated somewhere
