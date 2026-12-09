export interface SystemStatus {
  version: string;
  data_dir: string;
  policy_path: string | null;
  evidence_count: number;
  evidence_valid: boolean;
  identities_count: number;
  drifted_count: number;
  pending_approvals: number;
}

export interface PolicySummary {
  name: string;
  path: string;
  version: string;
  default: string;
  rules_count: number;
}

export interface EvidenceEvent {
  event_id: string;
  seq: number;
  timestamp: string;
  server_id: string;
  tool_name: string;
  decision: string;
  reason_code: string;
  matched_rule: string | null;
  policy_version: string;
  execution_status: string;
  redacted_paths: string[];
}

export interface IdentityRecord {
  server_id: string;
  tool_name: string;
  observed_fingerprint: string;
  trusted_fingerprint: string | null;
}

export interface ApprovalRecord {
  approval_id: string;
  server_id: string;
  tool_name: string;
  status: string;
  expires_at: string;
}

export interface BenchmarkReport {
  metadata: { run_id: string; timestamp_utc: string };
  total_scenarios: number;
  passed_scenarios: number;
  failed_scenarios: number;
  confusion_matrix: {
    true_positives: number;
    true_negatives: number;
    false_positives: number;
    false_negatives: number;
    precision: number | null;
    recall: number | null;
    f1_score: number | null;
  };
}

export class SentinelApiClient {
  constructor(
    private readonly baseUrl: string,
    private readonly token: string
  ) {}

  private async request<T>(path: string, init?: RequestInit, isMutation = false): Promise<T> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${this.token}`
    };
    if (isMutation) {
      headers["X-Sentinel-Confirm"] = "true";
    }
    const res = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    if (!res.ok) {
      const body = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(body.detail || `HTTP ${res.status}`);
    }
    return (await res.json()) as T;
  }

  getStatus(): Promise<SystemStatus> {
    return this.request("/api/v1/system/status");
  }

  getPolicies(): Promise<{ policies: PolicySummary[] }> {
    return this.request("/api/v1/policies");
  }

  getEvidence(limit = 50): Promise<{ events: EvidenceEvent[] }> {
    return this.request(`/api/v1/evidence?limit=${limit}`);
  }

  verifyEvidence(): Promise<{ valid: boolean; checked_events: number; errors: string[] }> {
    return this.request("/api/v1/evidence/verify");
  }

  getIdentities(): Promise<{ identities: IdentityRecord[] }> {
    return this.request("/api/v1/identities");
  }

  trustIdentity(serverId: string, toolName: string): Promise<unknown> {
    return this.request(`/api/v1/identities/${serverId}/${toolName}/trust`, { method: "POST" }, true);
  }

  getApprovals(): Promise<{ approvals: ApprovalRecord[] }> {
    return this.request("/api/v1/approvals");
  }

  runBenchmark(): Promise<BenchmarkReport> {
    return this.request("/api/v1/attacks/benchmark", { method: "POST" });
  }
}
