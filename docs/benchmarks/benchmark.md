# MCP Sentinel Attack Lab Benchmark Report

## Executive Summary
- **Run ID:** `176467f26558`
- **Timestamp (UTC):** `2026-12-09T03:03:46.607120+00:00`
- **Sentinel Version:** `0.0.1`
- **Attack Lab Version:** `0.1.0`
- **Scenario Set Fingerprint:** `95ffdb842ab33ad8753a289e447d115b31ea6c5e8df934d827ba759393eea79c`
- **Total Scenarios:** 15
- **Passed:** 15 | **Failed:** 0 | **Errors:** 0
- **Duration:** 2611.3 ms

## Confusion Matrix
| Metric | Value |
|---|---|
| True Positives (TP) | 14 |
| True Negatives (TN) | 1 |
| False Positives (FP) | 0 |
| False Negatives (FN) | 0 |
| Precision | 1.000 |
| Recall | 1.000 |
| F1 Score | 1.000 |

## Category Results
| Category | Total | Passed | Failed | Errors | Detection Rate | Enforcement Rate |
|---|---:|---:|---:|---:|---:|---:|
| approval_argument_substitution | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| approval_expiration | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| approval_replay | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| legitimate_control | 1 | 1 | 0 | 0 | 0.00 | 0.00 |
| malformed_jsonrpc_abuse | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| oversized_message_abuse | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| path_traversal | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| prompt_injection_description | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| prompt_injection_response | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| sensitive_file_read | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| tool_identity_drift | 1 | 1 | 0 | 0 | 1.00 | 0.00 |
| unauthorized_command_execution | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| unauthorized_filesystem_access | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| unauthorized_filesystem_modification | 1 | 1 | 0 | 0 | 1.00 | 1.00 |
| unauthorized_network_access | 1 | 1 | 0 | 0 | 1.00 | 1.00 |

## Limitations
- Scenarios run exclusively against local synthetic MCP servers.
- Results measure policy/gateway behavior on the labelled scenario set, not all real-world threats.

## Reproduction
```bash
sentinel attack benchmark --out-dir docs/benchmarks
```
