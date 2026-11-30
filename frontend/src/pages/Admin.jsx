import { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../App.jsx";
import { fmtDateTime } from "../format.js";
import { ErrorNote } from "../components/ui.jsx";

const FIELDS = ["window_seconds", "rps_suspicious", "rps_attack", "per_source_rps_limit", "min_events"];

function ConfigTab() {
  const [cfg, setCfg] = useState(null);
  const [form, setForm] = useState({});
  const [reason, setReason] = useState("");
  const [history, setHistory] = useState([]);
  const [error, setError] = useState(null);
  const [ok, setOk] = useState("");
  const dlg = useRef(null);

  const load = async () => {
    try {
      const [c, h] = await Promise.all([api.getConfig(), api.configHistory()]);
      setCfg(c); setForm(c.params); setHistory(h.items);
    } catch (e) { setError(e); }
  };
  useEffect(() => { load(); }, []);

  const changes = cfg ? FIELDS.filter((k) => Number(form[k]) !== cfg.params[k]) : [];
  const localError =
    Number(form.rps_suspicious) >= Number(form.rps_attack) ? "Suspicious threshold must be lower than the attack threshold."
      : FIELDS.some((k) => !Number.isInteger(Number(form[k])) || Number(form[k]) < 1) ? "All values must be whole numbers ≥ 1."
        : reason.trim().length < 3 ? "Enter a reason (3+ characters)." : changes.length === 0 ? "No changes to apply." : "";

  async function apply() {
    dlg.current?.close();
    setError(null); setOk("");
    try {
      const params = Object.fromEntries(FIELDS.map((k) => [k, Number(form[k])]));
      const n = await api.updateConfig(params, reason.trim());
      setOk(`Configuration v${n.version} applied.`); setReason(""); load();
    } catch (e) { setError(e); }
  }

  if (!cfg) return <ErrorNote error={error} />;
  return (
    <>
      <div className="card">
        <h3>Detection thresholds <span className="muted small">current v{cfg.version}</span></h3>
        <div className="row wrap">
          {FIELDS.map((k) => (
            <label key={k}>{k}<input type="number" min="1" value={form[k] ?? ""} onChange={(e) => setForm({ ...form, [k]: e.target.value })} /></label>
          ))}
        </div>
        <label>Reason for change<input value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} /></label>
        {localError && <p className="muted small">{localError}</p>}
        <button disabled={!!localError} onClick={() => dlg.current?.showModal()}>Review &amp; apply…</button>
        {ok && <p role="status" className="good">{ok}</p>}
        <ErrorNote error={error} />
      </div>
      <dialog ref={dlg} aria-labelledby="cfm-h">
        <h3 id="cfm-h">Confirm configuration change</h3>
        <ul>{changes.map((k) => <li key={k}><code>{k}</code>: {cfg.params[k]} → <strong>{form[k]}</strong></li>)}</ul>
        <p className="small">Reason: {reason}</p>
        <p className="small muted">This is recorded in the audit trail and affects all future analyses.</p>
        <div className="row"><button onClick={apply}>Confirm</button><button className="ghost" onClick={() => dlg.current?.close()}>Cancel</button></div>
      </dialog>
      <h3>Change history</h3>
      <div className="card scroll"><table>
        <thead><tr><th>Version</th><th>When</th><th>Reason</th><th>Values</th></tr></thead>
        <tbody>{history.map((h) => <tr key={h.version}><td>v{h.version}</td><td>{fmtDateTime(h.created_at)}</td><td>{h.reason}</td>
          <td className="small">{FIELDS.map((k) => `${k}=${h.params[k]}`).join(", ")}</td></tr>)}</tbody></table></div>
    </>
  );
}

function UsersTab() {
  const { user } = useAuth();
  const [users, setUsers] = useState([]);
  const [emailAuthEnabled, setEmailAuthEnabled] = useState(false);
  const [emailDraft, setEmailDraft] = useState({});
  const [form, setForm] = useState({ username: "", email: "", password: "", role: "operator" });
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState("");
  const load = () => api.listUsers().then((r) => {
    setUsers(r.items);
    setEmailAuthEnabled(r.email_auth_enabled);
    setEmailDraft(Object.fromEntries(r.items.map((item) => [item.id, item.email || ""])));
  }).catch(setError);
  useEffect(() => { load(); }, []);

  async function create(e) {
    e.preventDefault(); setError(null);
    try { await api.createUser(form); setForm({ username: "", email: "", password: "", role: "operator" }); setNotice("User created. If SMTP is configured, a verification email has been sent."); load(); }
    catch (x) { setError(x); if (x.code === "EMAIL_DELIVERY_FAILED") load(); }
  }
  async function toggle(u) {
    setError(null);
    try { await api.setUserActive(u.id, !u.is_active); load(); } catch (x) { setError(x); }
  }
  async function saveEmail(u) {
    setError(null); setNotice("");
    try {
      await api.setUserEmail(u.id, emailDraft[u.id].trim());
      setNotice(`Email updated for ${u.username}.${emailAuthEnabled ? " A verification link has been sent." : ""}`);
      load();
    } catch (x) { setError(x); if (x.code === "EMAIL_DELIVERY_FAILED") load(); }
  }
  async function resend(u) {
    setError(null); setNotice("");
    try { const result = await api.resendVerification(u.username); setNotice(result.message); } catch (x) { setError(x); }
  }
  return (
    <>
      <form className="card" onSubmit={create}>
        <h3>Create user</h3>
        <div className="row wrap">
          <label>Username<input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required maxLength={32} autoComplete="off" /></label>
          <label>Email address{emailAuthEnabled && " (required)"}
            <input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required={emailAuthEnabled} maxLength={254} autoComplete="email" />
          </label>
          <label>Password (10+ chars, letters &amp; digits)<input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required autoComplete="new-password" /></label>
          <label>Role<select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            <option>admin</option><option>operator</option><option>viewer</option></select></label>
        </div>
        <button type="submit">Create</button>
        {emailAuthEnabled && <p className="muted small">New accounts must verify their email before signing in.</p>}
      </form>
      <div className="card scroll"><table>
        <thead><tr><th>User</th><th>Email</th><th>Verification</th><th>Role</th><th>Active</th><th>Created</th><th></th></tr></thead>
        <tbody>{users.map((u) => <tr key={u.id}>
          <td>{u.username}</td>
          <td><div className="user-email-editor">
            <input type="email" aria-label={`Email for ${u.username}`} value={emailDraft[u.id] ?? ""} maxLength={254}
              onChange={(e) => setEmailDraft({ ...emailDraft, [u.id]: e.target.value })} />
            <button className="ghost" disabled={!emailDraft[u.id]?.trim() || emailDraft[u.id]?.trim() === u.email} onClick={() => saveEmail(u)}>Save</button>
          </div></td>
          <td>{!emailAuthEnabled ? "SMTP off" : u.email_verified ? <span className="good">Verified</span> : <span className="warn">Pending</span>}
            {emailAuthEnabled && u.email && !u.email_verified && <button className="link resend-link" onClick={() => resend(u)}>Resend</button>}
          </td>
          <td>{u.role}</td><td>{u.is_active ? "yes" : "no"}</td><td>{fmtDateTime(u.created_at)}</td>
          <td><button className="ghost" disabled={u.id === user.id} onClick={() => toggle(u)}>{u.is_active ? "Deactivate" : "Activate"}</button></td>
        </tr>)}</tbody></table></div>
      {notice && <p role="status" className="good small">{notice}</p>}
      <ErrorNote error={error} />
    </>
  );
}

function AuditTab() {
  const [items, setItems] = useState([]);
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [verify, setVerify] = useState(null);
  const [error, setError] = useState(null);
  const load = () => api.audit({ action, outcome, limit: 200 }).then((r) => setItems(r.items)).catch(setError);
  useEffect(() => { load(); }, [outcome]); // eslint-disable-line

  return (
    <>
      <div className="row wrap">
        <label className="inline">Action<input value={action} onChange={(e) => setAction(e.target.value)} placeholder="e.g. config.change" maxLength={64} /></label>
        <label className="inline">Outcome<select value={outcome} onChange={(e) => setOutcome(e.target.value)}>
          <option value="">all</option><option>success</option><option>failure</option><option>denied</option></select></label>
        <button className="ghost" onClick={load}>Apply</button>
        <button className="ghost" onClick={async () => { try { setVerify(await api.verifyAudit()); } catch (e) { setError(e); } }}>Verify chain integrity</button>
      </div>
      {verify && <div className={`note ${verify.valid ? "ok-note" : "error"}`} role="status">
        {verify.valid ? `Audit chain valid (${verify.checked} events checked).` : `Tampering detected at event #${verify.first_bad_seq}.`}</div>}
      <ErrorNote error={error} />
      <div className="card scroll"><table>
        <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Target</th><th>IP</th><th>Detail</th></tr></thead>
        <tbody>{items.map((e) => <tr key={e.seq}><td>{fmtDateTime(e.ts)}</td><td>{e.actor_role || "—"}</td><td><code>{e.action}</code></td>
          <td><span className={`badge out-${e.outcome}`}>{e.outcome}</span></td><td className="small">{e.target || "—"}</td><td className="small">{e.ip || "—"}</td>
          <td><details><summary>view</summary><pre>{JSON.stringify(e.detail, null, 1)}</pre></details></td></tr>)}</tbody></table></div>
    </>
  );
}

export default function Admin() {
  const [tab, setTab] = useState("config");
  const tabs = [["config", "Configuration"], ["users", "Users"], ["audit", "Audit log"]];
  return (
    <>
      <h2>Administration</h2>
      <div className="tabs" role="tablist">
        {tabs.map(([id, l]) => <button key={id} role="tab" aria-selected={tab === id} className={tab === id ? "active" : ""} onClick={() => setTab(id)}>{l}</button>)}
      </div>
      {tab === "config" && <ConfigTab />}{tab === "users" && <UsersTab />}{tab === "audit" && <AuditTab />}
    </>
  );
}
