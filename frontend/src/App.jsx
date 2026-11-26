import React, { useEffect, useState } from "react";

const API = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

export default function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem("soc-token") || "");
  const [user, setUser] = useState(null);
  const [health, setHealth] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [reports, setReports] = useState([]);
  const [selected, setSelected] = useState(null);
  const [host, setHost] = useState("web-srv-03");
  const [source, setSource] = useState("Wazuh");
  const [desc, setDesc] = useState("Multiple SSH authentication failures");
  const [score, setScore] = useState("0.88");
  const [username, setUsername] = useState("analyst");
  const [password, setPassword] = useState("analyst123");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [reporting, setReporting] = useState(false);

  const readResponse = async (response) => {
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.detail || `Request failed (${response.status})`);
    return body;
  };

  const apiFetch = (path, options = {}) => fetch(`${API}${path}`, {
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers,
    },
  });

  const loadData = async () => {
    const [hRes, aRes, rRes] = await Promise.all([
      fetch(`${API}/health`), apiFetch("/alerts?page=1&page_size=50"), apiFetch("/reports?page=1&page_size=10"),
    ]);
    const [hJson, aJson, rJson] = await Promise.all([readResponse(hRes), readResponse(aRes), readResponse(rRes)]);
    setHealth(hJson);
    setAlerts(aJson.items);
    setReports(rJson.items);
    setSelected((current) => {
      if (!current) return aJson.items[0] || null;
      return aJson.items.find((alert) => alert.event_id === current.event_id) || current;
    });
  };

  useEffect(() => {
    if (!token) return;
    loadData().catch((err) => {
      setError(err.message);
      if (err.message.toLowerCase().includes("token") || err.message.toLowerCase().includes("session")) {
        sessionStorage.removeItem("soc-token");
        setToken("");
      }
    });
  }, [token]);

  const handleLogin = async (e) => {
    e.preventDefault();
    setError("");
    try {
      const response = await fetch(`${API}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const result = await readResponse(response);
      sessionStorage.setItem("soc-token", result.access_token);
      setUser(result.user);
      setToken(result.access_token);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleLogout = async () => {
    try { await apiFetch("/auth/logout", { method: "POST" }); } catch { /* Session may already have expired. */ }
    sessionStorage.removeItem("soc-token");
    setToken("");
    setUser(null);
    setAlerts([]);
    setSelected(null);
  };

  const handleIngest = async (e) => {
    e.preventDefault();
    setError("");
    setSaving(true);
    try {
      const response = await apiFetch("/alerts", {
        method: "POST",
        body: JSON.stringify({ host, source_tool: source, rule_description: desc, risk_score: Number(score) }),
      });
      setSelected(await readResponse(response));
      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleFeedback = async (eventId, verdict) => {
    setError("");
    try {
      const response = await apiFetch("/feedback", {
        method: "POST",
        body: JSON.stringify({ event_id: eventId, verdict }),
      });
      await readResponse(response);
      await loadData();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleGenerateReport = async () => {
    setError("");
    setReporting(true);
    try {
      const response = await apiFetch("/reports", {
        method: "POST",
        body: JSON.stringify({ report_type: "performance" }),
      });
      await readResponse(response);
      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setReporting(false);
    }
  };

  const handleDownloadReport = async (reportId) => {
    setError("");
    try {
      const response = await apiFetch(`/reports/${reportId}/download?format=html`);
      if (!response.ok) await readResponse(response);
      const url = URL.createObjectURL(await response.blob());
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${reportId}.html`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message);
    }
  };

  if (!token) {
    return (
      <div className="container login-card">
        <h1>SOC Triage AI</h1>
        <p>Sign in to review alerts.</p>
        {error && <p className="error" role="alert">{error}</p>}
        <form className="login-form" onSubmit={handleLogin}>
          <label>Username<input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required /></label>
          <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required /></label>
          <button type="submit">Sign in</button>
        </form>
        <small>Demo accounts: analyst / analyst123, admin / admin123</small>
      </div>
    );
  }

  return (
    <div className="container">
      <div className="heading-row">
        <h1>SOC Triage AI — Group 02</h1>
        <button className="secondary" onClick={handleLogout}>Sign out{user ? ` (${user.username})` : ""}</button>
      </div>
      <div className="status">
        <strong>Backend:</strong>{" "}
        {health
          ? `${health.status.toUpperCase()} | DB: ${health.database} | Alerts: ${health.alert_count} | Model: ${health.model_version} | θ = ${health.routing_threshold_theta}`
          : "Connecting to FastAPI..."}
      </div>
      {error && <p className="error" role="alert">{error}</p>}

      <form className="form-row" onSubmit={handleIngest}>
        <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="Host" required />
        <select value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="Wazuh">Wazuh</option><option value="Suricata">Suricata</option><option value="AMiner">AMiner</option>
        </select>
        <input className="description-input" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="Rule Description" required />
        <input type="number" step="0.01" min="0" max="1" value={score} onChange={(e) => setScore(e.target.value)} className="score-input" required />
        <button type="submit" disabled={saving}>{saving ? "Sending..." : "Send Alert JSON"}</button>
      </form>

      <section className="reports-panel">
        <div><h2>Reports</h2><p>Generate a current alert summary and download it as HTML.</p></div>
        <button onClick={handleGenerateReport} disabled={reporting}>{reporting ? "Generating..." : "Generate Report"}</button>
        <ul>{reports.slice(0, 3).map((report) => (
          <li key={report.report_id}>{report.created_at} · {report.report_type}
            <button className="text-button" onClick={() => handleDownloadReport(report.report_id)}>Download</button>
          </li>
        ))}</ul>
      </section>

      {selected?.explanation && (
        <div className="card">
          <h3>Selected Alert: {selected.event_id} — Score: {selected.risk_score.toFixed(3)} ({selected.route_path} Path)</h3>
          <p><strong>What Happened:</strong> {selected.explanation.what_happened}</p>
          <p><strong>Why Flagged:</strong> {selected.explanation.why_flagged}</p>
          <p><strong>Evidence:</strong> {selected.explanation.evidence.join(" | ")}</p>
          <p><strong>Recommended Steps:</strong> {selected.explanation.recommended_steps.join(" ")}</p>
          <p><strong>ATT&amp;CK:</strong> {selected.explanation.attack_techniques.join(", ")} | <strong>Status:</strong> {selected.review_status}</p>
          <div className="button-row">
            <button onClick={() => handleFeedback(selected.event_id, "true_positive")}>Mark True Positive</button>
            <button className="secondary" onClick={() => handleFeedback(selected.event_id, "false_positive")}>Mark False Positive</button>
          </div>
        </div>
      )}

      <table>
        <thead><tr><th>Event ID</th><th>Timestamp (UTC)</th><th>Host</th><th>Source</th><th>Rule</th><th>Score</th><th>Path</th><th>Status</th></tr></thead>
        <tbody>{alerts.map((alert) => (
          <tr key={alert.event_id} onClick={() => setSelected(alert)} className="selectable-row">
            <td>{alert.event_id}</td><td>{alert.ts_utc}</td><td>{alert.host}</td><td>{alert.source_tool}</td><td>{alert.rule_description}</td>
            <td>{alert.risk_score.toFixed(3)}</td><td><span className={alert.route_path === "ML" ? "badge-ml" : "badge-nlp"}>{alert.route_path}</span></td><td>{alert.review_status}</td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}
