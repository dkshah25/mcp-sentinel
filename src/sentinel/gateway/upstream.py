"""Async upstream MCP server subprocess manager."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping, Sequence
from typing import Any

from sentinel.gateway.framing import (
    DEFAULT_MAX_MESSAGE_BYTES,
    FramingError,
    encode_jsonrpc_message,
    parse_jsonrpc_line,
)

logger = logging.getLogger("sentinel.gateway.upstream")


class UpstreamProcess:
    """Manages an upstream MCP server child process over stdio pipes."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    ) -> None:
        if not command:
            raise ValueError("upstream command must not be empty")
        self._command = list(command)
        self._env = dict(env) if env is not None else None
        self._cwd = cwd
        self._max_message_bytes = max_message_bytes
        self._proc: asyncio.subprocess.Process | None = None
        self._stderr_task: asyncio.Task[None] | None = None

    @property
    def returncode(self) -> int | None:
        return self._proc.returncode if self._proc is not None else None

    async def start(self) -> None:
        """Spawn the upstream MCP server process."""
        if self._proc is not None:
            return
        self._proc = await asyncio.create_subprocess_exec(
            *self._command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self._env,
            cwd=self._cwd,
        )
        self._stderr_task = asyncio.create_task(self._drain_stderr())

    async def _drain_stderr(self) -> None:
        if self._proc is None or self._proc.stderr is None:
            return
        while True:
            line = await self._proc.stderr.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip()
            if text:
                logger.warning("upstream stderr: %s", text)

    async def send(self, msg: dict[str, Any]) -> None:
        """Send a JSON-RPC message to the upstream process's stdin."""
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError("upstream process is not running")
        if self._proc.returncode is not None:
            raise BrokenPipeError(f"upstream exited with code {self._proc.returncode}")
        data = encode_jsonrpc_message(msg)
        self._proc.stdin.write(data)
        await self._proc.stdin.drain()

    async def receive(self) -> dict[str, Any] | None:
        """Read the next valid JSON-RPC message from upstream stdout, or None on EOF."""
        if self._proc is None or self._proc.stdout is None:
            return None
        while True:
            raw = await self._proc.stdout.readline()
            if not raw:
                return None
            if not raw.strip():
                continue
            try:
                return parse_jsonrpc_line(raw, max_bytes=self._max_message_bytes)
            except FramingError as exc:
                logger.error("dropping malformed upstream message: %s", exc)
                continue

    def close_stdin(self) -> None:
        """Close the upstream process's stdin to signal EOF."""
        if (
            self._proc is not None
            and self._proc.stdin is not None
            and not self._proc.stdin.is_closing()
        ):
            self._proc.stdin.close()

    async def close(self, *, timeout: float = 2.0) -> int | None:
        """Close stdin, terminate if still running, and wait for exit."""
        if self._proc is None:
            return None
        if self._proc.stdin is not None and not self._proc.stdin.is_closing():
            self._proc.stdin.close()
        if self._proc.returncode is None:
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=timeout)
            except TimeoutError:
                self._proc.terminate()
                try:
                    await asyncio.wait_for(self._proc.wait(), timeout=timeout)
                except TimeoutError:
                    self._proc.kill()
                    await self._proc.wait()
        if self._stderr_task is not None:
            await self._stderr_task
        return self._proc.returncode
