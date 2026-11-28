import { useState } from "react";
import { useAuth } from "../App.jsx";
import { ErrorNote } from "../components/ui.jsx";

export default function Login({ notice }) {
  const { login } = useAuth();
  const [username, setU] = useState("");
  const [password, setP] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try { await login(username, password); } catch (x) { setError(x); } finally { setBusy(false); }
  }

  return (
    <main className="login">
      <form className="card" onSubmit={submit} aria-labelledby="login-h">
        <h1 id="login-h">DDoS Observatory</h1>
        <p className="muted">Sign in to the traffic flood detection dashboard.</p>
        {notice && <div className="note" role="status">{notice}</div>}
        <label>Username
          <input value={username} onChange={(e) => setU(e.target.value)} autoComplete="username" maxLength={64} required autoFocus />
        </label>
        <label>Password
          <input type="password" value={password} onChange={(e) => setP(e.target.value)} autoComplete="current-password" maxLength={256} required />
        </label>
        <ErrorNote error={error} />
        <button type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>
    </main>
  );
}
