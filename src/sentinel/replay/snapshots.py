"""Immutable, integrity-verified historical policy snapshots."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError

from sentinel.core.errors import PolicyValidationError
from sentinel.policy.loader import policy_version_string
from sentinel.policy.schema import Policy


class PolicySnapshotStore:
    """Stores immutable canonical policy snapshots keyed by ``policy_version``."""

    def __init__(self, snapshots_dir: Path) -> None:
        self.snapshots_dir = snapshots_dir
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)

    def _path_for(self, policy_version: str) -> Path:
        safe = policy_version.replace("/", "_").replace("\\", "_")
        return self.snapshots_dir / f"{safe}.json"

    def save(self, policy: Policy) -> str:
        """Persist an immutable snapshot and return its ``policy_version``."""
        version = policy_version_string(policy)
        path = self._path_for(version)
        payload = json.dumps(policy.canonical_data(), indent=2, sort_keys=True) + "\n"
        if path.exists():
            existing = path.read_text(encoding="utf-8")
            if existing == payload:
                return version
            raise PolicyValidationError(
                f"snapshot integrity conflict for {version}: existing snapshot differs"
            )
        path.write_text(payload, encoding="utf-8")
        return version

    def load(self, policy_version: str) -> Policy:
        """Load and integrity-verify a historical policy snapshot."""
        path = self._path_for(policy_version)
        if not path.exists():
            raise PolicyValidationError(f"historical policy snapshot {policy_version!r} not found")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            policy = Policy.model_validate(data)
        except (OSError, ValueError, ValidationError) as exc:
            raise PolicyValidationError(
                f"corrupted policy snapshot {policy_version!r}: {exc}"
            ) from exc

        actual_version = policy_version_string(policy)
        if actual_version != policy_version:
            raise PolicyValidationError(
                f"snapshot integrity check failed: "
                f"expected {policy_version!r}, got {actual_version!r}"
            )
        return policy

    def list_versions(self) -> list[str]:
        """List available snapshot version identifiers."""
        return sorted(p.stem for p in self.snapshots_dir.glob("*.json"))
