import { useEffect, useRef } from "react";
import Chart from "chart.js/auto";
import { errorText, fmtDateTime, pct } from "../format.js";

Chart.defaults.color = "#64748b";
Chart.defaults.borderColor = "rgba(148,163,184,.25)";

const CLASS_ICON = { normal: "●", suspicious: "▲", attack: "■" };

export function ClassBadge({ value }) {
  return <span className={`badge ${value}`}>{CLASS_ICON[value] || "○"} {value}</span>;
}
export const SeverityBadge = ({ value }) => <span className={`badge sev-${value}`}>{value}</span>;
export const ActionBadge = ({ value }) => <span className={`badge act-${value}`}>{value}</span>;

export function ErrorNote({ error }) {
  if (!error) return null;
  return <div className="note error" role="alert">{errorText(error)}</div>;
}

export function ChartCanvas({ type, data, options, height = 240, label }) {
  const canvas = useRef(null);
  const chart = useRef(null);
  const initial = useRef({ data, options });

  useEffect(() => {
    Chart.getChart(canvas.current)?.destroy(); // clear any leftover chart on this canvas
    chart.current = new Chart(canvas.current, {
      type,
      data: initial.current.data,
      options: { responsive: true, maintainAspectRatio: false, animation: false, ...initial.current.options },
    });
    return () => { chart.current?.destroy(); chart.current = null; };
  }, [type]);

  useEffect(() => {
    const c = chart.current;
    if (!c) return;
    c.data.labels = data.labels;
    c.data.datasets = data.datasets;
    c.update("none");
  }, [data]);

  return <div style={{ height }}><canvas ref={canvas} role="img" aria-label={label} /></div>;
}

// Explainable decision: verdict, rule-by-rule evidence, reasons, metrics, reproducibility info.
export function ResultCard({ result }) {
  const r = result;
  if (!r.rules) {
    return (
      <div className="card">
        <p><ClassBadge value={r.classification} /> <SeverityBadge value={r.severity} /> <ActionBadge value={r.recommended_action} /></p>
        <p className="muted">Your role sees the verdict only. {fmtDateTime(r.created_at)}</p>
      </div>
    );
  }
  return (
    <div className="card">
      <div className="row wrap">
        <ClassBadge value={r.classification} />
        <span>Severity <SeverityBadge value={r.severity} /></span>
        <span>Confidence <strong>{pct(r.confidence)}</strong></span>
        <span>Action <ActionBadge value={r.recommended_action} /></span>
      </div>
      <h4>Why</h4>
      <ul>{r.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul>
      <h4>Rule evidence</h4>
      <table>
        <thead><tr><th>Rule</th><th>Observed</th><th>Threshold</th><th>Triggered</th></tr></thead>
        <tbody>
          {r.rules.map((x) => (
            <tr key={x.name}>
              <td><code>{x.name}</code></td>
              <td>{x.observed}</td>
              <td>{x.threshold}</td>
              <td>{x.triggered ? <strong className="bad">yes</strong> : "no"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h4>Metrics</h4>
      <dl className="metrics">
        {Object.entries(r.metrics).map(([k, v]) => (<div key={k}><dt>{k}</dt><dd>{v === null ? "—" : String(v)}</dd></div>))}
      </dl>
      <p className="muted small">
        {r.scenario_label} · engine {r.engine.name}@{r.engine.version} · config v{r.config_version} · decided in {r.latency_ms} ms · {fmtDateTime(r.created_at)}
      </p>
    </div>
  );
}
