"""FastAPI application factory and /api/v1 routers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from sentinel import __version__
from sentinel.api.auth import TokenManager
from sentinel.api.rate_limit import RateLimitMiddleware
from sentinel.approvals.store import ApprovalStore
from sentinel.attack_lab.runner import run_attack_mutations, run_benchmark
from sentinel.attack_lab.scenarios import builtin_scenarios
from sentinel.core.config import SentinelConfig
from sentinel.core.errors import SentinelError
from sentinel.core.models import Decision
from sentinel.evidence.store import EvidenceStore
from sentinel.identity.store import IdentityStore
from sentinel.policy.diff import diff_policies
from sentinel.policy.loader import lint_policy, load_policy, parse_policy, policy_version_string
from sentinel.policy.testing import parse_test_suite, run_policy_tests
from sentinel.replay.engine import event_to_replay_input, replay_event
from sentinel.replay.snapshots import PolicySnapshotStore


class PolicyValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_yaml: str


class PolicyTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_yaml: str
    suite_yaml: str


class PolicyDiffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    old_policy_yaml: str
    new_policy_yaml: str


class ApprovalIssueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    server_id: str
    tool_name: str
    arguments: dict[str, Any] = {}
    policy_version: str
    ttl_seconds: int | None = Field(default=None, ge=1, le=86_400)


class ReplayCompareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_yaml: str


def create_app(config: SentinelConfig | None = None) -> FastAPI:
    """Create the local-only MCP Sentinel FastAPI application."""
    cfg = config or SentinelConfig()
    tokens = TokenManager(cfg.data_dir)
    ev_store = EvidenceStore(cfg.data_dir / "evidence.db")
    id_store = IdentityStore(cfg.data_dir / "identity.db")
    app_store = ApprovalStore(cfg.data_dir / "approvals.db")
    snap_store = PolicySnapshotStore(cfg.data_dir / "snapshots")

    app = FastAPI(title="MCP Sentinel API", version=__version__)
    app.state.token_manager = tokens

    app.add_middleware(
        RateLimitMiddleware,
        max_requests=120,
        window_seconds=60.0,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-Sentinel-Confirm"],
    )

    read_dep = Depends(tokens.require_read)
    mut_dep = Depends(tokens.require_mutation)

    # -- System ---------------------------------------------------------------------------
    @app.get("/api/v1/system/health")
    def system_health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/system/version")
    def system_version() -> dict[str, str]:
        return {"version": __version__}

    @app.get("/api/v1/system/status", dependencies=[read_dep])
    def system_status() -> dict[str, Any]:
        events = ev_store.list_events(limit=1000)
        identities = id_store.list_identities()
        approvals = app_store.list_approvals(status="pending")
        drifted = [
            i
            for i in identities
            if i.trusted_fingerprint and i.trusted_fingerprint != i.observed_fingerprint
        ]
        return {
            "version": __version__,
            "data_dir": str(cfg.data_dir),
            "policy_path": str(cfg.policy_path) if cfg.policy_path else None,
            "evidence_count": len(events),
            "evidence_valid": ev_store.verify().valid,
            "identities_count": len(identities),
            "drifted_count": len(drifted),
            "pending_approvals": len(approvals),
        }

    @app.post("/api/v1/system/token/rotate", dependencies=[mut_dep])
    def rotate_token() -> dict[str, str]:
        new_tok = tokens.rotate()
        return {"token": new_tok}

    # -- Policies -------------------------------------------------------------------------
    @app.get("/api/v1/policies", dependencies=[read_dep])
    def list_policies() -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        examples_dir = Path("policies/examples")
        if examples_dir.exists():
            for p in sorted(examples_dir.glob("*.yaml")):
                if p.name.endswith(".tests.yaml"):
                    continue
                pol = load_policy(p)
                items.append(
                    {
                        "name": p.name,
                        "path": str(p),
                        "version": policy_version_string(pol),
                        "default": pol.default.value,
                        "rules_count": len(pol.rules),
                    }
                )
        return {"policies": items}

    @app.post("/api/v1/policies/validate", dependencies=[read_dep])
    def validate_policy_endpoint(req: PolicyValidateRequest) -> dict[str, Any]:
        try:
            pol = parse_policy(req.policy_yaml)
        except SentinelError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=exc.message
            ) from exc
        return {
            "valid": True,
            "version": policy_version_string(pol),
            "warnings": lint_policy(pol),
        }

    @app.post("/api/v1/policies/test", dependencies=[read_dep])
    def test_policy_endpoint(req: PolicyTestRequest) -> dict[str, Any]:
        try:
            pol = parse_policy(req.policy_yaml)
            suite = parse_test_suite(req.suite_yaml)
        except SentinelError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=exc.message
            ) from exc
        return run_policy_tests(pol, suite).model_dump(mode="json")

    @app.post("/api/v1/policies/diff", dependencies=[read_dep])
    def diff_policy_endpoint(req: PolicyDiffRequest) -> dict[str, Any]:
        try:
            old = parse_policy(req.old_policy_yaml)
            new = parse_policy(req.new_policy_yaml)
        except SentinelError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=exc.message
            ) from exc
        return diff_policies(old, new).model_dump(mode="json")

    # -- Evidence -------------------------------------------------------------------------
    @app.get("/api/v1/evidence", dependencies=[read_dep])
    def list_evidence(
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        tool: str | None = None,
        decision: Decision | None = None,
    ) -> dict[str, Any]:
        events = ev_store.list_events(limit=limit, offset=offset, tool=tool, decision=decision)
        return {"events": [e.model_dump(mode="json") for e in events]}

    @app.get("/api/v1/evidence/verify", dependencies=[read_dep])
    def verify_evidence() -> dict[str, Any]:
        return ev_store.verify().model_dump(mode="json")

    @app.get("/api/v1/evidence/{event_id}", dependencies=[read_dep])
    def get_evidence(event_id: str) -> dict[str, Any]:
        ev = ev_store.get_event(event_id)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="event not found")
        return ev.model_dump(mode="json")

    # -- Tool Identities ------------------------------------------------------------------
    @app.get("/api/v1/identities", dependencies=[read_dep])
    def list_identities() -> dict[str, Any]:
        return {"identities": [i.model_dump(mode="json") for i in id_store.list_identities()]}

    @app.post("/api/v1/identities/{server_id}/{tool_name}/trust", dependencies=[mut_dep])
    def trust_identity(server_id: str, tool_name: str) -> dict[str, Any]:
        try:
            fp = id_store.trust(server_id, tool_name)
        except SentinelError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=exc.message) from exc
        return fp.model_dump(mode="json")

    # -- Approvals ------------------------------------------------------------------------
    @app.get("/api/v1/approvals", dependencies=[read_dep])
    def list_approvals() -> dict[str, Any]:
        records = app_store.list_approvals()
        # Mask bearer token prefix in list responses
        masked = [
            {
                **r.model_dump(mode="json"),
                "approval_id": r.approval_id[:8] + "...",
            }
            for r in records
        ]
        return {"approvals": masked}

    @app.post("/api/v1/approvals", dependencies=[mut_dep])
    def issue_approval(req: ApprovalIssueRequest) -> dict[str, Any]:
        ttl = req.ttl_seconds if req.ttl_seconds is not None else cfg.approvals.ttl_seconds
        rec = app_store.issue(
            server_id=req.server_id,
            tool_name=req.tool_name,
            arguments=req.arguments,
            policy_version=req.policy_version,
            ttl_seconds=ttl,
        )
        return rec.model_dump(mode="json")

    # -- Replay ---------------------------------------------------------------------------
    @app.get("/api/v1/replay", dependencies=[read_dep])
    def list_replayable(limit: int = Query(default=50, ge=1, le=500)) -> dict[str, Any]:
        events = ev_store.list_events(limit=limit)
        return {"events": [event_to_replay_input(e).model_dump(mode="json") for e in events]}

    @app.post("/api/v1/replay/{event_id}/run", dependencies=[read_dep])
    def run_historical_replay(event_id: str) -> dict[str, Any]:
        ev = ev_store.get_event(event_id)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="event not found")
        return replay_event(ev, mode="historical", snapshot_store=snap_store).model_dump(
            mode="json"
        )

    @app.post("/api/v1/replay/{event_id}/compare", dependencies=[read_dep])
    def compare_replay(event_id: str, req: ReplayCompareRequest) -> dict[str, Any]:
        ev = ev_store.get_event(event_id)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="event not found")
        try:
            pol = parse_policy(req.policy_yaml)
        except SentinelError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=exc.message
            ) from exc
        return replay_event(ev, mode="current", policy=pol).model_dump(mode="json")

    # -- Attack Lab -----------------------------------------------------------------------
    @app.get("/api/v1/attacks/scenarios", dependencies=[read_dep])
    def list_attack_scenarios() -> dict[str, Any]:
        return {
            "scenarios": [
                {
                    "scenario_id": s.scenario_id,
                    "category": s.category,
                    "severity": s.severity.value,
                    "is_positive": s.is_positive,
                    "threat_description": s.threat_description,
                }
                for s in builtin_scenarios()
            ]
        }

    @app.post("/api/v1/attacks/benchmark", dependencies=[read_dep])
    def run_attack_benchmark_endpoint() -> dict[str, Any]:
        return run_benchmark().model_dump(mode="json")

    @app.post("/api/v1/attacks/mutations", dependencies=[read_dep])
    def run_attack_mutations_endpoint(scenario_id: str | None = None) -> dict[str, Any]:
        return run_attack_mutations(scenario_id=scenario_id).model_dump(mode="json")

    return app
