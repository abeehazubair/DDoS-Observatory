import { useMemo, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../App.jsx";
import { usePolling } from "../hooks.js";
import { fmtTime } from "../format.js";
import { ActionBadge, ChartCanvas, ClassBadge, ErrorNote, ResultCard, SeverityBadge } from "../components/ui.jsx";

const COLORS = { normal: "#16a34a", suspicious: "#d97706", attack: "#dc2626" };

export default function Dashboard() {
  const { user } = useAuth();
  const ops = user.role !== "viewer";
  const [live, setLive] = useState(true);
  const { data, error, updatedAt, reload } = usePolling(async () => {
    const [results, alerts, cfg] = await Promise.all([
      api.listResults({ limit: 60 }),
      ops ? api.listAlerts({ status: "open", limit: 20 }) : null,
      ops ? api.getConfig() : null,
    ]);
    return { results: results.items, alerts: alerts?.items ?? [], cfg };
  }, 3000, live);

  const results = data?.results ?? [];
  const latest = results[0];
  const counts = useMemo(() => {
    const c = { normal: 0, suspicious: 0, attack: 0 };
    results.forEach((r) => { c[r.classification] = (c[r.classification] || 0) + 1; });
    return c;
  }, [results]);

  const chrono = useMemo(() => [...results].reverse(), [results]);
  const p = data?.cfg?.params;
  const lineData = useMemo(() => ({
    labels: chrono.map((r) => fmtTime(r.created_at)),
    datasets: [
      { label: "Peak req/s", data: chrono.map((r) => r.metrics?.peak_rps ?? null), borderColor: "#2563eb", backgroundColor: "#2563eb",
        pointBackgroundColor: chrono.map((r) => COLORS[r.classification]), pointRadius: 5, tension: 0.2 },
      ...(p ? [
        { label: "Suspicious threshold", data: chrono.map(() => p.rps_suspicious), borderColor: "#d97706", borderDash: [6, 4], pointRadius: 0 },
        { label: "Attack threshold", data: chrono.map(() => p.rps_attack), borderColor: "#dc2626", borderDash: [6, 4], pointRadius: 0 },
      ] : []),
    ],
  }), [chrono, p]);
  const donut = useMemo(() => ({
    labels: ["normal", "suspicious", "attack"],
    datasets: [{ data: [counts.normal, counts.suspicious, counts.attack], backgroundColor: [COLORS.normal, COLORS.suspicious, COLORS.attack] }],
  }), [counts]);

  const status = !latest ? "No data yet" : latest.classification === "attack" ? "Under attack" : latest.classification === "suspicious" ? "Suspicious activity" : "All clear";

  return (
    <>
      <div className="row between wrap">
        <h2>Dashboard</h2>
        <div className="row">
          <span className="muted small" aria-live="off">{live ? "Live · " : "Paused · "}updated {updatedAt ? updatedAt.toLocaleTimeString() : "—"}</span>
          <button className="ghost" onClick={() => setLive(!live)}>{live ? "Pause" : "Resume"}</button>
          <button className="ghost" onClick={reload}>Refresh</button>
        </div>
      </div>
      <ErrorNote error={error} />
      <div className={`status ${latest?.classification || "none"}`} role="status" aria-live="polite">
        <span>Status</span><strong>{status}</strong>
        {latest && <span className="muted small">based on latest analysis · {fmtTime(latest.created_at)}</span>}
      </div>

      <section className="stats" aria-label="Summary">
        <div className="card stat"><span>Analyses</span><strong>{results.length}</strong></div>
        <div className="card stat"><span>Attacks</span><strong className="bad">{counts.attack}</strong></div>
        <div className="card stat"><span>Suspicious</span><strong className="warn">{counts.suspicious}</strong></div>
        {ops && <div className="card stat"><span>Open alerts</span><strong>{data?.alerts.length ?? 0}</strong></div>}
      </section>

      <div className="grid2">
        {ops ? (
          <section className="card"><h3>Traffic rate per analysis</h3>
            {results.length ? <ChartCanvas type="line" data={lineData} label="Peak requests per second per analysis with thresholds"
              options={{ scales: { y: { beginAtZero: true, title: { display: true, text: "req/s" } } } }} />
              : <p className="muted">Run a scenario from the Traffic generator to see data.</p>}
          </section>
        ) : null}
        <section className="card"><h3>Classification mix</h3>
          {results.length ? <ChartCanvas type="doughnut" data={donut} label="Share of normal, suspicious and attack analyses" /> : <p className="muted">No analyses yet.</p>}
        </section>
      </div>

      <div className="grid2">
        <section><h3>Latest decision</h3>{latest ? <ResultCard result={latest} /> : <p className="muted">Nothing analysed yet.</p>}</section>
        <section>
          {ops ? (<>
            <h3>Open alerts</h3>
            <div className="card">
              {data?.alerts.length ? (
                <ul className="plain">{data.alerts.slice(0, 6).map((a) => (
                  <li key={a.id}><SeverityBadge value={a.severity} /> {a.message} <a href={`#/results/${a.result_id}`}>details</a></li>))}</ul>
              ) : <p className="muted">No open alerts.</p>}
              <a href="#/alerts">All alerts →</a>
            </div>
            {p && <><h3>Active thresholds <span className="muted small">v{data.cfg.version}</span></h3>
              <div className="card"><dl className="metrics">{Object.entries(p).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl></div></>}
          </>) : (<>
            <h3>Recent verdicts</h3>
            <div className="card"><table><thead><tr><th>Time</th><th>Class</th><th>Severity</th><th>Action</th></tr></thead>
              <tbody>{results.slice(0, 10).map((r) => (<tr key={r.id}><td>{fmtTime(r.created_at)}</td><td><ClassBadge value={r.classification} /></td>
                <td><SeverityBadge value={r.severity} /></td><td><ActionBadge value={r.recommended_action} /></td></tr>))}</tbody></table></div>
          </>)}
        </section>
      </div>
    </>
  );
}
