import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api.js";
import { PRESETS, eventsToCsv, generate } from "../generator.js";
import { downloadBlob, errorText } from "../format.js";
import { ErrorNote, ResultCard } from "../components/ui.jsx";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export default function Generate() {
  const [preset, setPreset] = useState("normal");
  const [rps, setRps] = useState(PRESETS.normal.rps);
  const [sources, setSources] = useState(PRESETS.normal.sources);
  const [duration, setDuration] = useState(PRESETS.normal.duration);
  const [busy, setBusy] = useState(false);
  const [last, setLast] = useState(null);
  const [error, setError] = useState(null);
  const [rejected, setRejected] = useState(null);
  const [streaming, setStreaming] = useState(false);
  const [runs, setRuns] = useState(0);
  const [csvFile, setCsvFile] = useState(null);

  const params = { preset, rps: Number(rps), sources: Number(sources), duration: Number(duration) };
  const ref = useRef(params);
  ref.current = params;
  const preview = useMemo(() => generate({ ...params, seed: 1 }), [preset, rps, sources, duration]); // eslint-disable-line

  function choose(k) {
    setPreset(k);
    setRps(PRESETS[k].rps); setSources(PRESETS[k].sources); setDuration(PRESETS[k].duration);
  }

  async function runOnce(seed) {
    const g = generate({ ...ref.current, seed });
    const sub = await api.submitTraffic({ scenario_label: g.scenario_label, events: g.events });
    return api.runAnalysis(sub.batch_id);
  }

  async function submit() {
    setBusy(true); setError(null); setRejected(null);
    try { setLast(await runOnce(Date.now() % 1_000_000)); setRuns((n) => n + 1); } catch (e) { setError(e); } finally { setBusy(false); }
  }

  useEffect(() => {
    if (!streaming) return undefined;
    let stop = false;
    (async () => {
      while (!stop) {
        try { setLast(await runOnce(Date.now() % 1_000_000)); setRuns((n) => n + 1); }
        catch (e) { setError(e); setStreaming(false); return; }
        await sleep(6000);
      }
    })();
    return () => { stop = true; };
  }, [streaming]); // eslint-disable-line

  async function sendInvalid() {
    setError(null); setRejected(null); setLast(null);
    try {
      await api.submitTraffic({ scenario_label: "invalid test", events: [{ offset_ms: 0, source_ip: "8.8.8.8", path: "/", method: "GET", status: 200 }] });
      setRejected({ message: "Unexpected: the server accepted an invalid event." });
    } catch (e) { setRejected(e); }
  }

  async function importCsv() {
    if (!csvFile) return;
    setBusy(true); setError(null); setRejected(null);
    try {
      const sub = await api.importCsv("csv import", csvFile);
      setLast(await api.runAnalysis(sub.batch_id));
    } catch (e) { setError(e); } finally { setBusy(false); }
  }

  const sample = () => downloadBlob(new Blob([eventsToCsv(generate({ preset: "normal", seed: 7 }).events)], { type: "text/csv" }), "sample_normal.csv");

  return (
    <>
      <h2>Traffic generator</h2>
      <p className="muted">Generates synthetic requests (private address ranges only), submits them to the backend and shows the explainable decision.</p>
      <div className="grid2">
        <section className="card">
          <h3>Scenario</h3>
          <label>Preset
            <select value={preset} onChange={(e) => choose(e.target.value)} disabled={streaming}>
              {Object.entries(PRESETS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
            </select>
          </label>
          <p className="muted small">{PRESETS[preset].desc}</p>
          <div className="row wrap">
            <label>Requests/s<input type="number" min="1" max="1000" value={rps} onChange={(e) => setRps(e.target.value)} disabled={streaming} /></label>
            <label>Sources<input type="number" min="1" max="500" value={sources} onChange={(e) => setSources(e.target.value)} disabled={streaming} /></label>
            <label>Duration (s)<input type="number" min="1" max="120" value={duration} onChange={(e) => setDuration(e.target.value)} disabled={streaming} /></label>
          </div>
          <p className="small">Preview: <strong>{preview.events.length}</strong> events over {preview.effective.duration}s
            {preview.clamped && <span className="warn"> (duration reduced to stay under 5000 events)</span>}</p>
          <div className="row wrap">
            <button onClick={submit} disabled={busy || streaming}>{busy ? "Working…" : "Submit & analyze"}</button>
            <button className="ghost" onClick={() => setStreaming(!streaming)} disabled={busy}>{streaming ? "Stop stream" : "Start live stream (every 6s)"}</button>
          </div>
          {streaming && <p className="small" role="status">Streaming… {runs} batches analysed. Watch the Dashboard update.</p>}
        </section>

        <section className="card">
          <h3>Import &amp; misuse tests</h3>
          <label>CSV file (offset_ms,source_ip,path,method[,status])
            <input type="file" accept=".csv,text/csv" onChange={(e) => setCsvFile(e.target.files[0] || null)} />
          </label>
          <div className="row wrap">
            <button onClick={importCsv} disabled={!csvFile || busy}>Import &amp; analyze</button>
            <button className="ghost" onClick={sample}>Download sample CSV</button>
          </div>
          <hr />
          <p className="small">Send a deliberately invalid event (public IP). The server should reject it and log the attempt.</p>
          <button className="ghost" onClick={sendInvalid}>Submit invalid sample</button>
        </section>
      </div>

      <ErrorNote error={error} />
      {rejected && <div className="note warn-note" role="status"><strong>Rejected by server:</strong> {rejected.code && <code>{rejected.code}</code>} {errorText(rejected)}</div>}
      {last && <><h3>Decision</h3><ResultCard result={last} /></>}
    </>
  );
}
