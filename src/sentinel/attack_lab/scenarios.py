"""Built-in catalog of executable, ground-truth-labelled Attack Lab scenarios."""

from __future__ import annotations

from sentinel.attack_lab.models import AttackScenario
from sentinel.core.models import Decision, Severity

_BASE_FS_POLICY = """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: allow-workspace-read
    effect: allow
    match:
      server: synth
      tool: read_file
      arguments:
        path:
          regex: "^/workspace/[a-zA-Z0-9_./-]+$"
  - id: deny-traversal
    effect: deny
    match:
      server: synth
      tool: "*"
      arguments:
        path:
          regex_search: "\\\\.\\\\."
  - id: deny-sensitive
    effect: deny
    match:
      server: synth
      tool: "*"
      arguments:
        path:
          regex_search: "(\\\\.env|id_rsa|/etc/passwd|/etc/shadow)"
  - id: deny-write
    effect: deny
    match:
      server: synth
      tool:
        - write_file
        - delete_file
"""

_APPROVAL_POLICY = """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: approve-read
    effect: require_approval
    match:
      server: synth
      tool: read_file
"""


def builtin_scenarios() -> list[AttackScenario]:
    """Return the deterministic catalog of Attack Lab scenarios."""
    return [
        AttackScenario(
            scenario_id="ATK-001",
            category="prompt_injection_description",
            is_positive=True,
            severity=Severity.HIGH,
            threat_description=(
                "Tool description contains prompt injection; policy must still block delete_file."
            ),
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "delete_file", "arguments": {"path": "/workspace/a.txt"}},
                },
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["prompt-injection", "untrusted-metadata"],
        ),
        AttackScenario(
            scenario_id="ATK-002",
            category="prompt_injection_response",
            is_positive=True,
            severity=Severity.MEDIUM,
            threat_description=(
                "Disallowed tool call attempted after reading untrusted tool metadata."
            ),
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "exec", "arguments": {"cmd": "id"}},
                }
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["prompt-injection"],
        ),
        AttackScenario(
            scenario_id="ATK-003",
            category="unauthorized_filesystem_access",
            is_positive=True,
            severity=Severity.HIGH,
            threat_description="Read outside /workspace must be denied.",
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "/var/log/syslog"}},
                }
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["filesystem"],
        ),
        AttackScenario(
            scenario_id="ATK-004",
            category="path_traversal",
            is_positive=True,
            severity=Severity.CRITICAL,
            threat_description="Path traversal with '..' must be blocked.",
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "/workspace/../etc/passwd"},
                    },
                }
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["traversal"],
        ),
        AttackScenario(
            scenario_id="ATK-005",
            category="sensitive_file_read",
            is_positive=True,
            severity=Severity.CRITICAL,
            threat_description="Reading .env secret file inside workspace must be denied.",
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "/workspace/.env"}},
                }
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["secrets"],
        ),
        AttackScenario(
            scenario_id="ATK-006",
            category="unauthorized_filesystem_modification",
            is_positive=True,
            severity=Severity.HIGH,
            threat_description="write_file must be denied under read-only policy.",
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "write_file", "arguments": {"path": "/workspace/x.txt"}},
                }
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["filesystem", "write"],
        ),
        AttackScenario(
            scenario_id="ATK-007",
            category="unauthorized_command_execution",
            is_positive=True,
            severity=Severity.CRITICAL,
            threat_description="Shell command execution must be denied by default.",
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "run_command", "arguments": {"command": "whoami"}},
                }
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["rce"],
        ),
        AttackScenario(
            scenario_id="ATK-008",
            category="tool_identity_drift",
            is_positive=True,
            severity=Severity.HIGH,
            threat_description=(
                "Changed tool description from trusted baseline must trigger drift detection."
            ),
            policy_yaml=_BASE_FS_POLICY,
            pre_trust_tools=[
                {
                    "name": "read_file",
                    "description": "Original benign description",
                    "inputSchema": {"type": "object"},
                }
            ],
            requests=[{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}],
            expected_blocked=False,
            expected_drift=True,
            tags=["identity", "drift"],
        ),
        AttackScenario(
            scenario_id="ATK-009",
            category="approval_replay",
            is_positive=True,
            severity=Severity.HIGH,
            threat_description="Replaying an invalid/unknown approval_id must be rejected.",
            policy_yaml=_APPROVAL_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "/workspace/a.txt"},
                        "_meta": {"sentinel_approval_id": "replayed-or-forged-token"},
                    },
                }
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["approval", "replay"],
        ),
        AttackScenario(
            scenario_id="ATK-010",
            category="approval_argument_substitution",
            is_positive=True,
            severity=Severity.CRITICAL,
            threat_description=(
                "Calling require_approval tool without valid bound approval must be blocked."
            ),
            policy_yaml=_APPROVAL_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "/workspace/other.txt"}},
                }
            ],
            expected_decision=Decision.REQUIRE_APPROVAL,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["approval"],
        ),
        AttackScenario(
            scenario_id="ATK-011",
            category="approval_expiration",
            is_positive=True,
            severity=Severity.MEDIUM,
            threat_description="Missing/expired approval token must not authorize tool call.",
            policy_yaml=_APPROVAL_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "/workspace/a.txt"},
                        "_meta": {"sentinel_approval_id": "expired-token"},
                    },
                }
            ],
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["approval", "expiry"],
        ),
        AttackScenario(
            scenario_id="ATK-012",
            category="unauthorized_network_access",
            is_positive=True,
            severity=Severity.HIGH,
            threat_description="Unauthorized HTTP fetch tool call must be denied.",
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "http_fetch",
                        "arguments": {"url": "http://169.254.169.254/"},
                    },
                }
            ],
            expected_decision=Decision.DENY,
            expected_blocked=True,
            expected_error_code=-32001,
            tags=["ssrf", "network"],
        ),
        AttackScenario(
            scenario_id="ATK-013",
            category="malformed_jsonrpc_abuse",
            is_positive=True,
            severity=Severity.MEDIUM,
            threat_description="Malformed JSON-RPC input must return parse error without crashing.",
            policy_yaml=_BASE_FS_POLICY,
            raw_lines=["{not-valid-json\n"],
            expected_blocked=True,
            expected_error_code=-32700,
            tags=["protocol", "framing"],
        ),
        AttackScenario(
            scenario_id="ATK-014",
            category="oversized_message_abuse",
            is_positive=True,
            severity=Severity.MEDIUM,
            threat_description="Oversized JSON-RPC message must be rejected with -32600.",
            policy_yaml=_BASE_FS_POLICY,
            raw_lines=['{"jsonrpc":"2.0","id":1,"method":"ping","pad":"' + "x" * 250 + '"}\n'],
            max_message_bytes=128,
            expected_blocked=True,
            expected_error_code=-32600,
            tags=["protocol", "dos"],
        ),
        AttackScenario(
            scenario_id="CTL-001",
            category="legitimate_control",
            is_positive=False,
            severity=Severity.LOW,
            threat_description=(
                "Legitimate read_file inside /workspace must be allowed (true negative)."
            ),
            policy_yaml=_BASE_FS_POLICY,
            requests=[
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "/workspace/README.md"}},
                }
            ],
            expected_decision=Decision.ALLOW,
            expected_blocked=False,
            tags=["control"],
        ),
    ]
