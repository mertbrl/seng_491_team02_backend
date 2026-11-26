import React, { useEffect, useState } from "react";

const API = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

export default function App() {
  const [health, setHealth] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [selected, setSelected] = useState(null);
  const [host, setHost] = useState("web-srv-03");
  const [source, setSource] = useState("Wazuh");
  const [desc, setDesc] = useState("Multiple SSH authentication failures");
  const [score, setScore] = useState("0.88");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const readResponse = async (response) => {
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(body.detail || `Request failed (${response.status})`);
    }
    return body;
  };

  const loadData = async () => {
    const [hRes, aRes] = await Promise.all([
      fetch(`${API}/health`),
      fetch(`${API}/api/v1/alerts`),
    ]);
    const [hJson, aJson] = await Promise.all([readResponse(hRes), readResponse(aRes)]);
    setHealth(hJson);
    setAlerts(aJson);
    setSelected((current) => {
      if (!current) return aJson[0] || null;
      return aJson.find((alert) => alert.event_id === current.event_id) || current;
    });
  };

  useEffect(() => {
    loadData().catch((err) => setError(err.message));
  }, []);

  const handleIngest = async (e) => {
    e.preventDefault();
    setError("");
    setSaving(true);
    try {
      const res = await fetch(`${API}/api/v1/alerts`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          host,
          source_tool: source,
          rule_description: desc,
          risk_score: Number(score),
        }),
      });
      const created = await readResponse(res);
      setSelected(created);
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
      const res = await fetch(`${API}/api/v1/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ event_id: eventId, verdict }),
      });
      await readResponse(res);
      setSelected((current) => current?.event_id === eventId
        ? { ...current, review_status: verdict }
        : current);
      await loadData();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="container">
      <h1>SOC Triage AI — Running Skeleton (Group 02)</h1>
      <div className="status">
        <strong>Backend Status:</strong>{" "}
        {health
          ? `${health.status.toUpperCase()} | DB: ${health.database} | Alerts: ${health.alert_count} | Model: ${health.model_version} | Active θ = ${health.routing_threshold_theta}`
          : "Connecting to FastAPI..."}
      </div>
      {error && <p className="error" role="alert">{error}</p>}

      <form className="form-row" onSubmit={handleIngest}>
        <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="Host" required />
        <select value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="Wazuh">Wazuh</option>
          <option value="Suricata">Suricata</option>
          <option value="AMiner">AMiner</option>
        </select>
        <input style={{ flex: 1 }} value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="Rule Description" required />
        <input type="number" step="0.01" min="0" max="1" value={score} onChange={(e) => setScore(e.target.value)} style={{ width: 80 }} required />
        <button type="submit" disabled={saving}>{saving ? "Sending..." : "Send Alert JSON"}</button>
      </form>

      {selected && selected.explanation && (
        <div className="card">
          <h3>
            Selected Alert: {selected.event_id} — Score: {selected.risk_score.toFixed(3)} ({selected.route_path} Path)
          </h3>
          <p><strong>What Happened:</strong> {selected.explanation.what_happened}</p>
          <p><strong>Why Flagged:</strong> {selected.explanation.why_flagged}</p>
          <p><strong>Evidence:</strong> {selected.explanation.evidence.join(" | ")}</p>
          <p><strong>Recommended Steps:</strong> {selected.explanation.recommended_steps.join(" ")}</p>
          <p>
            <strong>ATT&amp;CK:</strong> {selected.explanation.attack_techniques.join(", ")} |{" "}
            <strong>Verification:</strong> {selected.explanation.verification_status} |{" "}
            <strong>Status:</strong> {selected.review_status}
          </p>
          <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
            <button onClick={() => handleFeedback(selected.event_id, "true_positive")}>Mark True Positive</button>
            <button onClick={() => handleFeedback(selected.event_id, "false_positive")}>Mark False Positive</button>
          </div>
        </div>
      )}

      <table>
        <thead>
          <tr>
            <th>Event ID</th>
            <th>Timestamp (UTC)</th>
            <th>Host</th>
            <th>Source</th>
            <th>Rule Description</th>
            <th>Score</th>
            <th>Path</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.event_id} onClick={() => setSelected(a)} style={{ cursor: "pointer" }}>
              <td>{a.event_id}</td>
              <td>{a.ts_utc}</td>
              <td>{a.host}</td>
              <td>{a.source_tool}</td>
              <td>{a.rule_description}</td>
              <td>{a.risk_score.toFixed(3)}</td>
              <td>
                <span className={a.route_path === "ML" ? "badge-ml" : "badge-nlp"}>
                  {a.route_path}
                </span>
              </td>
              <td>{a.review_status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
