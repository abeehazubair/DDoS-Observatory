import { useEffect, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../App.jsx";
import { usePolling } from "../hooks.js";
import { downloadBlob, fmtDateTime } from "../format.js";
import { ActionBadge, ClassBadge, ErrorNote, ResultCard, SeverityBadge } from "../components/ui.jsx";

export default function Results({ arg }) {
  const { user } = useAuth();
  const ops = user.role !== "viewer";
  const [severity, setSeverity] = useState("");
  const [classification, setClassification] = useState("");
  const [selected, setSelected] = useState(arg || null);
  const [detail, setDetail] = useState(null);
  const [sample, setSample] = useState(null);
  const [exportErr, setExportErr] = useState(null);
  const [live, setLive] = useState(false);
  const { data, error, reload } = usePolling(() => api.listResults({ severity, classification, limit: 100 }), 5000, live);

  useEffect(() => { reload(); }, [severity, classification]); // eslint-disable-line
  useEffect(() => { if (arg) setSelected(arg); }, [arg]);
  useEffect(() => {
    setDetail(null); setSample(null);
    if (selected) api.getResult(selected).then(setDetail).catch(() => setDetail({ error: true }));
  }, [selected]);

  async function exportAs(format) {
    setExportErr(null);
    try { downloadBlob(await api.exportReport(format, detail?.batch_id), `report.${format}`); } catch (e) { setExportErr(e); }
  }
  async function loadSample() {
    try { setSample(await api.getBatch(detail.batch_id, { limit: 25 })); } catch (e) { setExportErr(e); }
  }

  const items = data?.items ?? [];
  return (
    <>
      <div className="row between wrap">
        <h2>History</h2>
        <div className="row wrap">
          <label className="inline">Severity
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">all</option>{["none", "low", "medium", "high", "critical"].map((s) => <option key={s}>{s}</option>)}
            </select></label>
          <label className="inline">Class
            <select value={classification} onChange={(e) => setClassification(e.target.value)}>
              <option value="">all</option>{["normal", "suspicious", "attack"].map((s) => <option key={s}>{s}</option>)}
            </select></label>
          <label className="inline"><input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> Auto-refresh</label>
          {ops && <><button className="ghost" onClick={() => exportAs("csv")}>Export CSV</button>
            <button className="ghost" onClick={() => exportAs("json")}>Export JSON</button></>}
        </div>
      </div>
      {ops && <p className="muted small">Export includes all results{detail ? " for the selected batch" : ""}; no user ids or secrets are included.</p>}
      <ErrorNote error={error || exportErr} />
      <div className="grid2 wide-left">
        <div className="card scroll">
          <table>
            <thead><tr><th>Time</th>{ops && <th>Scenario</th>}<th>Class</th><th>Severity</th><th>Action</th></tr></thead>
            <tbody>
              {items.map((r) => (
                <tr key={r.id} className={r.id === selected ? "sel" : ""}>
                  <td><button className="link" onClick={() => setSelected(r.id)} aria-label={`Open result from ${fmtDateTime(r.created_at)}`}>{fmtDateTime(r.created_at)}</button></td>
                  {ops && <td>{r.scenario_label}</td>}
                  <td><ClassBadge value={r.classification} /></td><td><SeverityBadge value={r.severity} /></td><td><ActionBadge value={r.recommended_action} /></td>
                </tr>
              ))}
              {!items.length && <tr><td colSpan={5} className="muted">No results match.</td></tr>}
            </tbody>
          </table>
        </div>
        <section>
          {!selected && <p className="muted">Select a row to see the evidence.</p>}
          {detail?.error && <div className="note error">Result not found or not accessible.</div>}
          {detail && !detail.error && <>
            <ResultCard result={detail} />
            {ops && detail.batch_id && <div className="card">
              <button className="ghost" onClick={loadSample}>Show traffic sample</button>
              {sample && <table><thead><tr><th>ms</th><th>source</th><th>method</th><th>path</th><th>status</th></tr></thead>
                <tbody>{sample.events.map((e, i) => <tr key={i}><td>{e.offset_ms}</td><td>{e.source_ip}</td><td>{e.method}</td><td>{e.path}</td><td>{e.status}</td></tr>)}</tbody></table>}
            </div>}
          </>}
        </section>
      </div>
    </>
  );
}
