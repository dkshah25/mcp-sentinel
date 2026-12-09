import pytest

from sentinel.core.yamlio import MAX_YAML_BYTES, load_yaml_mapping


def test_loads_mapping_and_empty() -> None:
    assert load_yaml_mapping("a: 1\nb: [1, 2]") == {"a": 1, "b": [1, 2]}
    assert load_yaml_mapping("") == {}


def test_rejects_duplicate_keys_top_level_and_nested() -> None:
    with pytest.raises(ValueError, match="duplicate key"):
        load_yaml_mapping("a: 1\na: 2")
    with pytest.raises(ValueError, match="duplicate key"):
        load_yaml_mapping("x:\n  k: 1\n  k: 2")


def test_rejects_non_mapping_and_bad_yaml() -> None:
    with pytest.raises(ValueError, match="must be a mapping"):
        load_yaml_mapping("- 1\n- 2")
    with pytest.raises(ValueError, match="invalid YAML"):
        load_yaml_mapping("a: [unclosed")


def test_rejects_python_object_tags() -> None:
    with pytest.raises(ValueError):
        load_yaml_mapping("a: !!python/object/apply:os.system ['echo hi']")


def test_rejects_oversized() -> None:
    with pytest.raises(ValueError, match="exceeds"):
        load_yaml_mapping("a: " + "x" * MAX_YAML_BYTES)
