import React, { useEffect, useMemo, useState } from "react";
import {
  ApprovalRecord,
  BenchmarkReport,
  EvidenceEvent,
  IdentityRecord,
  PolicySummary,
  SentinelApiClient,
  SystemStatus
} from "./api/client";

type Tab = "overview" | "policies" | "evidence" | "identities" | "approvals" | "attacks";

export function App() {
  const [apiUrl, setApiUrl] = useState("http://127.0.0.1:8765");
  const [token, setToken] = useState("");
  const [tab, setTab] = useState<Tab>("overview");
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [policies, setPolicies] = useState<PolicySummary[]>([]);
  const [events, setEvents] = useState<EvidenceEvent[]>([]);
  const [identities, setIdentities] = useState<IdentityRecord[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const client = useMemo(() => new SentinelApiClient(apiUrl, token), [apiUrl, token]);

  async function refreshAll() {
    if (!token) return;
    setLoading(true);
    setError(null);
    try {
      const [st, pol, ev, idn, app] = await Promise.all([
        client.getStatus(),
        client.getPolicies(),
        client.getEvidence(50),
        client.getIdentities(),
        client.getApprovals()
      ]);
      setStatus(st);
      setPolicies(pol.policies);
      setEvents(ev.events);
      setIdentities(idn.identities);
      setApprovals(app.approvals);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to connect to API");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (token) {
      void refreshAll();
    }
  }, [token]);

  async function handleTrust(serverId: string, toolName: string) {
    if (!window.confirm(`Explicitly trust ${serverId}/${toolName}?`)) return;
    try {
      await client.trustIdentity(serverId, toolName);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Trust failed");
    }
  }

  async function handleRunBenchmark() {
    setLoading(true);
    setError(null);
    try {
      setBenchmark(await client.runBenchmark());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Benchmark failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="shell">
      <header className="topbar">
        <div>
          <h1>MCP Sentinel</h1>
          <span className="subtitle">Local Security Control Plane</span>
        </div>
        <div className="auth-bar">
          <input
            aria-label="API URL"
            value={apiUrl}
            onChange={(e) => setApiUrl(e.target.value)}
            placeholder="http://127.0.0.1:8765"
          />
          <input
            aria-label="API Token"
            type="password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Paste .api_token"
          />
          <button onClick={() => void refreshAll()} disabled={!token || loading}>
            {loading ? "Syncing..." : "Refresh"}
          </button>
        </div>
      </header>

      <nav className="tabs">
        {(["overview", "policies", "evidence", "identities", "approvals", "attacks"] as Tab[]).map((t) => (
          <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>
            {t.toUpperCase()}
          </button>
        ))}
      </nav>

      {error && <div className="banner error">{error}</div>}
      {!token && <div className="banner">Enter your local API token from <code>.sentinel/.api_token</code> to connect.</div>}

      <main className="content">
        {tab === "overview" && status && (
          <div className="grid">
            <div className="card"><h3>Version</h3><p className="metric">{status.version}</p></div>
            <div className="card"><h3>Evidence Events</h3><p className="metric">{status.evidence_count}</p></div>
            <div className="card"><h3>Chain Integrity</h3><p className="metric">{status.evidence_valid ? "VALID" : "INVALID"}</p></div>
            <div className="card"><h3>Drifted Tools</h3><p className="metric">{status.drifted_count}</p></div>
            <div className="card"><h3>Pending Approvals</h3><p className="metric">{status.pending_approvals}</p></div>
          </div>
        )}

        {tab === "policies" && (
          <section>
            <h2>Policies ({policies.length})</h2>
            {policies.length === 0 ? <p className="empty">No policies loaded.</p> : (
              <table>
                <thead><tr><th>Name</th><th>Version</th><th>Default</th><th>Rules</th></tr></thead>
                <tbody>
                  {policies.map((p) => (
                    <tr key={p.path}><td>{p.name}</td><td>{p.version}</td><td>{p.default}</td><td>{p.rules_count}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )}

        {tab === "evidence" && (
          <section>
            <h2>Evidence Trace ({events.length})</h2>
            {events.length === 0 ? <p className="empty">No evidence events recorded.</p> : (
              <table>
                <thead><tr><th>Seq</th><th>Tool</th><th>Decision</th><th>Reason</th><th>Status</th></tr></thead>
                <tbody>
                  {events.map((e) => (
                    <tr key={e.event_id}>
                      <td>{e.seq}</td>
                      <td>{e.server_id}/{e.tool_name}</td>
                      <td>{e.decision}</td>
                      <td>{e.reason_code}</td>
                      <td>{e.execution_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )}

        {tab === "identities" && (
          <section>
            <h2>Tool Identities ({identities.length})</h2>
            {identities.length === 0 ? <p className="empty">No tool identities observed.</p> : (
              <table>
                <thead><tr><th>Tool</th><th>Observed</th><th>Trusted</th><th>Action</th></tr></thead>
                <tbody>
                  {identities.map((i) => (
                    <tr key={`${i.server_id}/${i.tool_name}`}>
                      <td>{i.server_id}/{i.tool_name}</td>
                      <td><code>{i.observed_fingerprint.slice(0, 12)}</code></td>
                      <td>{i.trusted_fingerprint ? <code>{i.trusted_fingerprint.slice(0, 12)}</code> : "untrusted"}</td>
                      <td><button onClick={() => void handleTrust(i.server_id, i.tool_name)}>Trust</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )}

        {tab === "approvals" && (
          <section>
            <h2>Approvals ({approvals.length})</h2>
            {approvals.length === 0 ? <p className="empty">No approvals recorded.</p> : (
              <table>
                <thead><tr><th>ID (Masked)</th><th>Tool</th><th>Status</th><th>Expires</th></tr></thead>
                <tbody>
                  {approvals.map((a) => (
                    <tr key={a.approval_id}><td><code>{a.approval_id}</code></td><td>{a.server_id}/{a.tool_name}</td><td>{a.status}</td><td>{a.expires_at}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )}

        {tab === "attacks" && (
          <section>
            <h2>Attack Lab (Synthetic)</h2>
            <button onClick={() => void handleRunBenchmark()} disabled={!token || loading}>Run Benchmark</button>
            {benchmark && (
              <div className="card" style={{ marginTop: "1rem" }}>
                <p>Run <code>{benchmark.metadata.run_id}</code>: {benchmark.passed_scenarios}/{benchmark.total_scenarios} passed</p>
                <p>TP={benchmark.confusion_matrix.true_positives} TN={benchmark.confusion_matrix.true_negatives} FP={benchmark.confusion_matrix.false_positives} FN={benchmark.confusion_matrix.false_negatives}</p>
              </div>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
