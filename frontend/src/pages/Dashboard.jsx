import { useMemo, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../App.jsx";
import { usePolling } from "../hooks.js";
import { fmtDateTime } from "../format.js";
import { ActionBadge, ChartCanvas, ClassBadge, ErrorNote, SeverityBadge } from "../components/ui.jsx";

const COLORS = { normal: "#159b82", suspicious: "#d99b37", attack: "#dc6265" };

function MetricCard({ label, value, note, tone }) {
  return (
    <article className={`metric-card ${tone || ""}`}>
      <span className="metric-label">{label}</span>
      <strong className="metric-value">{value}</strong>
      <span className="metric-note">{note}</span>
    </article>
  );
}

export default function Dashboard() {
  const { user } = useAuth();
  const ops = user.role !== "viewer";
  const [live, setLive] = useState(true);
  const { data, error, updatedAt, reload } = usePolling(async () => {
    const [results, alerts] = await Promise.all([
      api.listResults({ limit: 60 }),
      ops ? api.listAlerts({ status: "open", limit: 20 }) : null,
    ]);
    return { results: results.items, alerts: alerts?.items ?? [] };
  }, 3000, live);

  const results = data?.results ?? [];
  const latest = results[0];
  const counts = useMemo(() => {
    const values = { normal: 0, suspicious: 0, attack: 0 };
    results.forEach((result) => { values[result.classification] = (values[result.classification] || 0) + 1; });
    return values;
  }, [results]);
  const chrono = useMemo(() => [...results].reverse(), [results]);
  const lineData = useMemo(() => ({
    labels: chrono.map((result) => new Date(result.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })),
    datasets: [{
      label: "Peak requests / sec",
      data: chrono.map((result) => result.metrics?.peak_rps ?? null),
      borderColor: COLORS.normal,
      backgroundColor: "rgba(21, 155, 130, .12)",
      pointBackgroundColor: chrono.map((result) => COLORS[result.classification]),
      pointBorderColor: "#fff",
      pointBorderWidth: 2,
      pointRadius: 4,
      pointHoverRadius: 6,
      tension: 0.35,
      fill: true,
    }],
  }), [chrono]);

  const status = !latest
    ? { tone: "empty", title: "Waiting for your first analysis", detail: "Run a traffic scenario to start monitoring activity." }
    : latest.classification === "attack"
      ? { tone: "attack", title: "Attack activity detected", detail: "The latest analysis identified traffic that needs attention." }
      : latest.classification === "suspicious"
        ? { tone: "suspicious", title: "Suspicious activity detected", detail: "The latest analysis flagged unusual traffic patterns." }
        : { tone: "normal", title: "All clear", detail: "The latest analysis found no suspicious activity." };
  const statusIcon = status.tone === "normal" ? "✓" : status.tone === "empty" ? "·" : "!";
  const updatedLabel = updatedAt ? updatedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—";

  return (
    <div className="dashboard">
      <section className="dashboard-heading">
        <div>
          <p className="eyebrow">OVERVIEW <span>·</span> LIVE MONITORING</p>
          <h1>Dashboard</h1>
          <p className="page-description">A clear view of your latest traffic and detection activity.</p>
        </div>
        <div className="dashboard-actions">
          <span className="live-indicator"><span className={live ? "pulse-dot" : "paused-dot"} />{live ? "Live updates" : "Updates paused"}</span>
          <button className="button-secondary refresh-button" onClick={reload} aria-label="Refresh dashboard">
            <svg className="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M20 7v5h-5M4 17v-5h5" /><path d="M5.5 9A7 7 0 0 1 18 6l2 2M4 16l2 2a7 7 0 0 0 12.5-3" /></svg>
            <span>Refresh</span>
          </button>
          <button className="button-primary" onClick={() => { location.hash = ops ? "#/generate" : "#/results"; }}>
            {ops ? "Analyze traffic" : "View history"} <span aria-hidden="true">→</span>
          </button>
          <button className="button-secondary live-toggle" onClick={() => setLive(!live)} aria-label={live ? "Pause live updates" : "Resume live updates"}>
            <span aria-hidden="true">{live ? "Ⅱ" : "▶"}</span><span>{live ? "Pause" : "Resume"}</span>
          </button>
        </div>
      </section>

      <ErrorNote error={error} />

      <section className={`health-banner health-${status.tone}`} role="status" aria-live="polite">
        <span className="health-icon" aria-hidden="true">{statusIcon}</span>
        <div className="health-copy">
          <strong>{status.title}</strong>
          <span>{status.detail}</span>
        </div>
        {latest && <div className="health-meta"><span>Last analysis</span><strong>{fmtDateTime(latest.created_at)}</strong></div>}
      </section>

      <section className="metrics-grid" aria-label="Recent activity summary">
        <MetricCard label="Recent analyses" value={results.length} note="Latest records" />
        <MetricCard label="Attacks detected" value={counts.attack} note="In recent analyses" tone="metric-danger" />
        <MetricCard label="Needs review" value={counts.suspicious} note="Suspicious verdicts" tone="metric-warning" />
        {ops
          ? <MetricCard label="Open alerts" value={data?.alerts.length ?? "—"} note="Awaiting review" tone="metric-accent" />
          : <MetricCard label="Normal verdicts" value={counts.normal} note="In recent analyses" tone="metric-accent" />}
      </section>

      <section className={`dashboard-panels ${ops ? "" : "viewer-panels"}`}>
        {ops ? (
          <article className="panel trend-panel">
            <div className="panel-heading">
              <div><h2>Traffic activity</h2><p>Peak request rate across recent analyses</p></div>
              <span className="panel-caption">Updated {updatedLabel}</span>
            </div>
            {results.length
              ? <ChartCanvas type="line" data={lineData} label="Peak requests per second across recent analyses"
                options={{
                  scales: {
                    x: { grid: { display: false }, ticks: { maxTicksLimit: 7, maxRotation: 0 } },
                    y: { beginAtZero: true, border: { display: false }, grid: { color: "rgba(148, 163, 184, .14)" }, title: { display: true, text: "Requests / sec" } },
                  },
                  plugins: { legend: { display: false }, tooltip: { intersect: false, mode: "index" } },
                }} />
              : <div className="empty-chart"><span className="empty-chart-mark">⌁</span><strong>No traffic data yet</strong><span>Analyze a scenario to see activity here.</span></div>}
          </article>
        ) : (
          <article className="panel verdicts-panel">
            <div className="panel-heading"><div><h2>Latest verdicts</h2><p>Recent detection decisions</p></div></div>
            {results.length ? (
              <ul className="verdict-list">
                {results.slice(0, 4).map((result) => (
                  <li key={result.id}>
                    <ClassBadge value={result.classification} />
                    <span>{fmtDateTime(result.created_at)}</span>
                    <SeverityBadge value={result.severity} />
                  </li>
                ))}
              </ul>
            ) : <div className="panel-empty"><span>No verdicts available yet.</span></div>}
          </article>
        )}

        <article className="panel alerts-panel">
          <div className="panel-heading">
            <div><h2>{ops ? "Open alerts" : "Classification mix"}</h2><p>{ops ? "Items that may need your attention" : "Recent analysis outcomes"}</p></div>
            {ops && <a className="text-link" href="#/alerts">View all <span aria-hidden="true">→</span></a>}
          </div>
          {ops ? (
            data?.alerts.length ? (
              <ul className="alert-list">
                {data.alerts.slice(0, 4).map((alert) => (
                  <li className="alert-item" key={alert.id}>
                    <span className={`alert-marker alert-${alert.severity}`} aria-hidden="true" />
                    <div className="alert-copy"><strong>{alert.message}</strong><span>{fmtDateTime(alert.created_at)}</span></div>
                    <a className="alert-open" href={`#/results/${alert.result_id}`} aria-label={`View evidence: ${alert.message}`}>↗</a>
                  </li>
                ))}
              </ul>
            ) : <div className="panel-empty"><span className="empty-check" aria-hidden="true">✓</span><strong>You’re all caught up</strong><span>No open alerts right now.</span></div>
          ) : (
            <div className="breakdown-list">
              {["normal", "suspicious", "attack"].map((kind) => {
                const total = results.length ? Math.round((counts[kind] / results.length) * 100) : 0;
                return (
                  <div className={`breakdown-row breakdown-${kind}`} key={kind}>
                    <div className="breakdown-label"><ClassBadge value={kind} /><strong>{counts[kind]}</strong></div>
                    <div className="breakdown-track" role="progressbar" aria-label={`${kind} verdicts`} aria-valuenow={total} aria-valuemin="0" aria-valuemax="100"><span style={{ width: `${total}%` }} /></div>
                    <span className="breakdown-percent">{total}%</span>
                  </div>
                );
              })}
            </div>
          )}
        </article>
      </section>

      <section className="panel recent-panel">
        <div className="panel-heading">
          <div><h2>Recent analyses</h2><p>The latest decisions from your traffic pipeline</p></div>
          <a className="text-link" href="#/results">View history <span aria-hidden="true">→</span></a>
        </div>
        <div className="table-scroll">
          <table className="recent-table">
            <thead><tr><th>Time</th>{ops && <th>Scenario</th>}<th>Classification</th><th>Severity</th><th>Recommended action</th></tr></thead>
            <tbody>
              {results.slice(0, 5).map((result) => (
                <tr key={result.id}>
                  <td>{fmtDateTime(result.created_at)}</td>
                  {ops && <td className="scenario-cell">{result.scenario_label || "—"}</td>}
                  <td><ClassBadge value={result.classification} /></td>
                  <td><SeverityBadge value={result.severity} /></td>
                  <td><ActionBadge value={result.recommended_action} /></td>
                </tr>
              ))}
              {!results.length && <tr><td className="table-empty" colSpan={ops ? 5 : 4}>No analyses yet. Run a traffic scenario to see results here.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
      <p className="dashboard-footnote">Showing the most recent {results.length} analyses <span>·</span> Last refreshed at {updatedLabel}</p>
    </div>
  );
}
