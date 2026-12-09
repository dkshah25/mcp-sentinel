"""Stdio JSON-RPC gateway mediating between downstream MCP client and upstream server."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from pydantic import BaseModel, ConfigDict

from sentinel.approvals.store import ApprovalStore
from sentinel.core.canonical import hash_json
from sentinel.core.errors import ApprovalError, EvidenceError
from sentinel.core.models import Decision, ReasonCode, ToolCall, ToolIdentity
from sentinel.evidence.models import ExecutionStatus
from sentinel.evidence.store import EvidenceStore
from sentinel.gateway.framing import (
    DEFAULT_MAX_MESSAGE_BYTES,
    FramingError,
    encode_jsonrpc_message,
    jsonrpc_error_response,
    parse_jsonrpc_line,
)
from sentinel.gateway.upstream import UpstreamProcess
from sentinel.identity.store import IdentityStore
from sentinel.policy.engine import PolicyEngine
from sentinel.policy.schema import Policy

logger = logging.getLogger("sentinel.gateway.stdio")

POLICY_DENIED_CODE = -32001
INVALID_PARAMS_CODE = -32602


class ObservedTool(BaseModel):
    """Tool metadata observed from ``tools/list`` (descriptions treated as untrusted data)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    name: str
    description: str | None = None
    input_schema: dict[str, Any] | None = None
    fingerprint: str


class StdioGateway:
    """Framing-aware JSON-RPC mediator over stdio (ADR-002)."""

    def __init__(
        self,
        policy: Policy,
        upstream: UpstreamProcess,
        *,
        server_id: str = "default",
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        evidence_store: EvidenceStore | None = None,
        identity_store: IdentityStore | None = None,
        approval_store: ApprovalStore | None = None,
    ) -> None:
        self._engine = PolicyEngine(policy)
        self._upstream = upstream
        self._server_id = server_id
        self._max_message_bytes = max_message_bytes
        self._evidence = evidence_store
        self._identity = identity_store
        self._approvals = approval_store
        self._write_lock = asyncio.Lock()
        self._pending_tools_list_ids: set[str | int] = set()
        self.observed_tools: dict[str, ObservedTool] = {}

    def _record_evidence(
        self,
        *,
        request_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        decision: Decision,
        reason_code: ReasonCode,
        matched_rule: str | None,
        execution_status: ExecutionStatus,
    ) -> None:
        if self._evidence is None:
            return
        observed = self.observed_tools.get(tool_name)
        try:
            self._evidence.record(
                request_id=request_id,
                server_id=self._server_id,
                tool_name=tool_name,
                arguments=arguments,
                decision=decision,
                reason_code=reason_code,
                matched_rule=matched_rule,
                policy_version=self._engine.version,
                execution_status=execution_status,
                tool_fingerprint=observed.fingerprint if observed is not None else None,
            )
        except EvidenceError as exc:
            logger.error("failed to persist evidence event: %s", exc)

    async def _write_downstream(self, writer: asyncio.StreamWriter, msg: dict[str, Any]) -> None:
        data = encode_jsonrpc_message(msg)
        async with self._write_lock:
            writer.write(data)
            await writer.drain()

    async def run(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Run the bidirectional mediation loop until downstream EOF or upstream exit."""
        await self._upstream.start()
        try:
            down_task = asyncio.create_task(self._downstream_to_upstream(reader, writer))
            up_task = asyncio.create_task(self._upstream_to_downstream(writer))
            done, pending = await asyncio.wait(
                {down_task, up_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if down_task in done and up_task in pending:
                # Downstream reached EOF: signal EOF to upstream and drain remaining responses.
                self._upstream.close_stdin()
                await up_task
            else:
                for task in pending:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
            for task in done:
                exc = task.exception()
                if exc is not None:
                    logger.error("gateway loop error: %s", exc)
        finally:
            await self._upstream.close()

    async def _downstream_to_upstream(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        while True:
            raw = await reader.readline()
            if not raw:
                return
            if not raw.strip():
                continue
            try:
                msg = parse_jsonrpc_line(raw, max_bytes=self._max_message_bytes)
            except FramingError as exc:
                logger.warning("downstream framing error: %s", exc)
                await self._write_downstream(
                    writer,
                    jsonrpc_error_response(None, exc.code, str(exc)),
                )
                continue

            await self._handle_downstream_message(msg, writer)

    async def _handle_downstream_message(
        self,
        msg: dict[str, Any],
        writer: asyncio.StreamWriter,
    ) -> None:
        method = msg.get("method")
        req_id = msg.get("id")

        if method == "tools/list" and isinstance(req_id, (str, int)):
            self._pending_tools_list_ids.add(req_id)
            await self._upstream.send(msg)
            return

        if method == "tools/call":
            await self._handle_tools_call(msg, req_id, writer)
            return

        await self._upstream.send(msg)

    async def _handle_tools_call(
        self,
        msg: dict[str, Any],
        req_id: Any,
        writer: asyncio.StreamWriter,
    ) -> None:
        params = msg.get("params")
        if not isinstance(params, dict):
            if req_id is not None:
                await self._write_downstream(
                    writer,
                    jsonrpc_error_response(
                        req_id,
                        INVALID_PARAMS_CODE,
                        "tools/call params must be an object",
                    ),
                )
            return

        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            if req_id is not None:
                await self._write_downstream(
                    writer,
                    jsonrpc_error_response(
                        req_id,
                        INVALID_PARAMS_CODE,
                        "tools/call params.name must be a non-empty string",
                    ),
                )
            return

        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            if req_id is not None:
                await self._write_downstream(
                    writer,
                    jsonrpc_error_response(
                        req_id,
                        INVALID_PARAMS_CODE,
                        "tools/call params.arguments must be an object",
                    ),
                )
            return

        req_id_str = str(req_id) if req_id is not None else "notification"
        try:
            call = ToolCall(
                request_id=req_id_str,
                tool=ToolIdentity(server_id=self._server_id, tool_name=tool_name),
                arguments=arguments,
            )
            decision = self._engine.evaluate(call)
        except Exception as exc:  # fail closed on any evaluation error
            logger.error("policy evaluation error (fail-closed): %s", exc)
            self._record_evidence(
                request_id=req_id_str,
                tool_name=tool_name,
                arguments=arguments,
                decision=Decision.DENY,
                reason_code=ReasonCode.EVALUATION_ERROR,
                matched_rule=None,
                execution_status="policy_error",
            )
            if req_id is not None:
                await self._write_downstream(
                    writer,
                    jsonrpc_error_response(
                        req_id,
                        POLICY_DENIED_CODE,
                        "Policy evaluation failed; denying (fail-closed).",
                        data={"reason_code": ReasonCode.EVALUATION_ERROR.value},
                    ),
                )
            return

        if decision.decision is Decision.ALLOW:
            try:
                await self._upstream.send(msg)
            except Exception as exc:
                self._record_evidence(
                    request_id=req_id_str,
                    tool_name=tool_name,
                    arguments=arguments,
                    decision=decision.decision,
                    reason_code=decision.reason_code,
                    matched_rule=decision.matched_rule,
                    execution_status="upstream_error",
                )
                logger.error("upstream send failed: %s", exc)
                if req_id is not None:
                    await self._write_downstream(
                        writer,
                        jsonrpc_error_response(req_id, -32000, f"Upstream error: {exc}"),
                    )
                return
            self._record_evidence(
                request_id=req_id_str,
                tool_name=tool_name,
                arguments=arguments,
                decision=decision.decision,
                reason_code=decision.reason_code,
                matched_rule=decision.matched_rule,
                execution_status="allowed_forwarded",
            )
            return

        if decision.decision is Decision.REQUIRE_APPROVAL and self._approvals is not None:
            approval_id = self._extract_and_strip_approval_id(msg, params)
            if approval_id is not None:
                try:
                    self._approvals.consume(
                        approval_id,
                        server_id=self._server_id,
                        tool_name=tool_name,
                        arguments=arguments,
                        policy_version=self._engine.version,
                    )
                except ApprovalError as exc:
                    self._record_evidence(
                        request_id=req_id_str,
                        tool_name=tool_name,
                        arguments=arguments,
                        decision=Decision.DENY,
                        reason_code=ReasonCode.APPROVAL_RULE,
                        matched_rule=decision.matched_rule,
                        execution_status="denied",
                    )
                    if req_id is not None:
                        await self._write_downstream(
                            writer,
                            jsonrpc_error_response(
                                req_id,
                                POLICY_DENIED_CODE,
                                f"Approval rejected: {exc.message}",
                                data={"reason_code": "APPROVAL_REJECTED"},
                            ),
                        )
                    return

                await self._upstream.send(msg)
                self._record_evidence(
                    request_id=req_id_str,
                    tool_name=tool_name,
                    arguments=arguments,
                    decision=Decision.ALLOW,
                    reason_code=ReasonCode.APPROVAL_RULE,
                    matched_rule=decision.matched_rule,
                    execution_status="allowed_forwarded",
                )
                return

            pending = self._approvals.issue(
                server_id=self._server_id,
                tool_name=tool_name,
                arguments=arguments,
                policy_version=self._engine.version,
            )
            self._record_evidence(
                request_id=req_id_str,
                tool_name=tool_name,
                arguments=arguments,
                decision=decision.decision,
                reason_code=decision.reason_code,
                matched_rule=decision.matched_rule,
                execution_status="approval_required",
            )
            if req_id is not None:
                await self._write_downstream(
                    writer,
                    jsonrpc_error_response(
                        req_id,
                        POLICY_DENIED_CODE,
                        decision.explanation,
                        data={
                            "reason_code": decision.reason_code.value,
                            "matched_rule": decision.matched_rule,
                            "decision": decision.decision.value,
                            "approval_id": pending.approval_id,
                        },
                    ),
                )
            return

        status: ExecutionStatus = (
            "approval_required" if decision.decision is Decision.REQUIRE_APPROVAL else "denied"
        )
        self._record_evidence(
            request_id=req_id_str,
            tool_name=tool_name,
            arguments=arguments,
            decision=decision.decision,
            reason_code=decision.reason_code,
            matched_rule=decision.matched_rule,
            execution_status=status,
        )

        logger.info(
            "blocked tools/call %s/%s decision=%s rule=%s",
            self._server_id,
            tool_name,
            decision.decision.value,
            decision.matched_rule,
        )
        if req_id is not None:
            await self._write_downstream(
                writer,
                jsonrpc_error_response(
                    req_id,
                    POLICY_DENIED_CODE,
                    decision.explanation,
                    data={
                        "reason_code": decision.reason_code.value,
                        "matched_rule": decision.matched_rule,
                        "decision": decision.decision.value,
                    },
                ),
            )

    @staticmethod
    def _extract_and_strip_approval_id(
        msg: dict[str, Any],
        params: dict[str, Any],
    ) -> str | None:
        for container in (params, msg):
            meta = container.get("_meta")
            if isinstance(meta, dict) and isinstance(meta.get("sentinel_approval_id"), str):
                token = str(meta.pop("sentinel_approval_id"))
                if not meta:
                    container.pop("_meta", None)
                return token
        return None

    async def _upstream_to_downstream(self, writer: asyncio.StreamWriter) -> None:
        while True:
            msg = await self._upstream.receive()
            if msg is None:
                return
            resp_id = msg.get("id")
            if isinstance(resp_id, (str, int)) and resp_id in self._pending_tools_list_ids:
                self._pending_tools_list_ids.discard(resp_id)
                self._record_tools_list(msg)
            await self._write_downstream(writer, msg)

    def _record_tools_list(self, msg: dict[str, Any]) -> None:
        result = msg.get("result")
        if not isinstance(result, dict):
            return
        tools = result.get("tools")
        if not isinstance(tools, list):
            return
        for item in tools:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name:
                continue
            desc = item.get("description")
            schema = item.get("inputSchema")
            fp = hash_json(
                {
                    "name": name,
                    "description": desc if isinstance(desc, str) else None,
                    "inputSchema": schema if isinstance(schema, dict) else None,
                }
            )
            self.observed_tools[name] = ObservedTool(
                server_id=self._server_id,
                name=name,
                description=desc if isinstance(desc, str) else None,
                input_schema=schema if isinstance(schema, dict) else None,
                fingerprint=fp,
            )
            if self._identity is not None:
                drift = self._identity.observe(self._server_id, item)
                if drift.status == "drifted":
                    logger.warning("tool identity drift detected: %s", drift.explanation)
