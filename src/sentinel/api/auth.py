"""Token authentication and read/mutation authorization for the local API."""

from __future__ import annotations

import contextlib
import hmac
import os
import secrets
from pathlib import Path

from fastapi import Header, HTTPException, status

from sentinel.core.errors import ConfigError


class TokenManager:
    """Manages a locally persisted, cryptographically random API bearer token."""

    def __init__(self, data_dir: Path) -> None:
        self.token_path = data_dir / ".api_token"
        data_dir.mkdir(parents=True, exist_ok=True)
        self._token = self._load_or_create()

    def _restrict_permissions(self) -> None:
        if os.name == "posix":
            try:
                os.chmod(self.token_path, 0o600)
                mode = self.token_path.stat().st_mode & 0o077
            except OSError as exc:
                raise ConfigError(
                    f"failed to restrict API token permissions on {self.token_path}: {exc}"
                ) from exc
            if mode != 0:
                raise ConfigError(
                    f"API token {self.token_path} has overly permissive mode {oct(mode)}"
                )
        else:
            with contextlib.suppress(OSError):
                os.chmod(self.token_path, 0o600)

    def _load_or_create(self) -> str:
        if self.token_path.exists():
            tok = self.token_path.read_text(encoding="utf-8").strip()
            if tok:
                self._restrict_permissions()
                return tok
        return self.rotate()

    def rotate(self) -> str:
        """Generate a new random token and persist it with restrictive permissions."""
        tok = secrets.token_urlsafe(32)
        self.token_path.write_text(tok + "\n", encoding="utf-8")
        self._restrict_permissions()
        self._token = tok
        return tok

    def verify(self, candidate: str) -> bool:
        """Constant-time token comparison."""
        return hmac.compare_digest(candidate.encode("utf-8"), self._token.encode("utf-8"))

    def require_read(self, authorization: str | None = Header(default=None)) -> str:
        """FastAPI dependency requiring a valid Bearer token."""
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing or invalid Authorization header",
            )
        token = authorization.removeprefix("Bearer ").strip()
        if not self.verify(token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid API token",
            )
        return "authenticated"

    def require_mutation(
        self,
        authorization: str | None = Header(default=None),
        x_sentinel_confirm: str | None = Header(default=None),
    ) -> str:
        """FastAPI dependency requiring both Bearer auth and explicit mutation confirmation."""
        self.require_read(authorization)
        if (x_sentinel_confirm or "").lower() != "true":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="mutation requires X-Sentinel-Confirm: true header",
            )
        return "authorized_mutation"
