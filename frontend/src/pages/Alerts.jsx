import { useState } from "react";
import { api } from "../api.js";
import { usePolling } from "../hooks.js";
import { fmtDateTime } from "../format.js";
import { ErrorNote, SeverityBadge } from "../components/ui.jsx";

export default function Alerts() {
  const [status, setStatus] = useState("open");
  const [err, setErr] = useState(null);
  const { data, error, reload } = usePolling(() => api.listAlerts({ status, limit: 100 }), 4000, true);
  const items = data?.items ?? [];

  async function ack(id) {
    setErr(null);
    try { await api.ackAlert(id); reload(); } catch (e) { setErr(e); }
  }

  return (
    <>
      <div className="row between wrap">
        <h2>Alerts</h2>
        <label className="inline">Show
          <select value={status} onChange={(e) => { setStatus(e.target.value); }}>
            <option value="open">open</option><option value="acknowledged">acknowledged</option><option value="">all</option>
          </select></label>
      </div>
      <p className="sr" role="status" aria-live="polite">{items.length} alerts shown</p>
      <ErrorNote error={error || err} />
      <div className="card scroll">
        <table>
          <thead><tr><th>Time</th><th>Severity</th><th>Reason</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id}>
                <td>{fmtDateTime(a.created_at)}</td><td><SeverityBadge value={a.severity} /></td><td>{a.message}</td>
                <td>{a.status}</td>
                <td className="row">
                  <a href={`#/results/${a.result_id}`}>Evidence</a>
                  {a.status === "open" && <button className="ghost" onClick={() => ack(a.id)}>Acknowledge</button>}
                </td>
              </tr>
            ))}
            {!items.length && <tr><td colSpan={5} className="muted">No alerts.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}
