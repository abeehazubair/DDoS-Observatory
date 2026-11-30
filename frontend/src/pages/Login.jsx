import { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../App.jsx";
import { ErrorNote } from "../components/ui.jsx";

function readAuthLink() {
  const [route, query = ""] = location.hash.slice(1).split("?");
  const params = new URLSearchParams(query);
  if (route === "/signup") return { mode: "signup", token: "" };
  if (route === "/forgot") return { mode: "forgot", token: "" };
  if (route === "/verify") return { mode: "verify", token: params.get("token") || "" };
  if (route === "/reset-password") return { mode: "reset", token: params.get("token") || "" };
  return { mode: "login", token: "" };
}

export default function Login({ notice }) {
  const { login } = useAuth();
  const [username, setU] = useState("");
  const [password, setP] = useState("");
  const [email, setEmail] = useState("");
  const [signupUsername, setSignupUsername] = useState("");
  const [signupEmail, setSignupEmail] = useState("");
  const [signupPassword, setSignupPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [link, setLink] = useState(readAuthLink);
  const verifiedToken = useRef("");

  useEffect(() => {
    const update = () => { setLink(readAuthLink()); setError(null); setMessage(""); };
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);

  useEffect(() => {
    if (link.mode !== "verify") return;
    if (!link.token) {
      setError(new Error("The verification link is missing its token."));
      return;
    }
    if (verifiedToken.current === link.token) return;
    verifiedToken.current = link.token;
    setBusy(true);
    setError(null);
    api.verifyEmail(link.token)
      .then((result) => setMessage(result.message))
      .catch(setError)
      .finally(() => setBusy(false));
  }, [link]);

  function changeMode(mode) {
    if (mode !== "verify" && mode !== "reset" && mode !== "signup") location.hash = mode === "login" ? "#/login" : `#/${mode}`;
    setLink({ mode, token: "" });
    setError(null);
    setMessage("");
  }

  async function submitLogin(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setMessage("");
    try { await login(username, password); } catch (requestError) { setError(requestError); } finally { setBusy(false); }
  }

  async function resendVerification() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.resendVerification(username);
      setMessage(result.message);
    } catch (requestError) { setError(requestError); } finally { setBusy(false); }
  }

  async function submitForgotPassword(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setMessage("");
    try {
      const result = await api.forgotPassword(email);
      setMessage(result.message);
    } catch (requestError) { setError(requestError); } finally { setBusy(false); }
  }

  async function submitSignup(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setMessage("");
    try {
      const result = await api.register(signupUsername, signupEmail, signupPassword);
      setMessage(result.message);
      setSignupPassword("");
    } catch (requestError) { setError(requestError); } finally { setBusy(false); }
  }

  async function submitResetPassword(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setMessage("");
    try {
      const result = await api.resetPassword(link.token, newPassword);
      setMessage(result.message);
      setNewPassword("");
    } catch (requestError) { setError(requestError); } finally { setBusy(false); }
  }

  const headings = {
    login: ["Welcome back", "Sign in to monitor traffic and review detection activity."],
    signup: ["Create your account", "Sign up for a read-only account. An email verification link is required before sign-in."],
    forgot: ["Reset your password", "We’ll email a secure link if an account matches that address."],
    verify: ["Verify your email", "Confirming your email address for secure sign-in."],
    reset: ["Choose a new password", "Use at least 10 characters, including letters and numbers."],
  };
  const [heading, description] = headings[link.mode];

  return (
    <main className="login">
      <section className="login-card" aria-labelledby="login-h">
        <div className="login-brand">
          <span className="brand-mark"><span /></span>
          <span className="brand-copy"><strong>Observatory</strong><small>THREAT MONITOR</small></span>
        </div>
        <p className="eyebrow">SECURE WORKSPACE</p>
        <h1 id="login-h">{heading}</h1>
        <p className="login-description">{description}</p>
        {notice && link.mode === "login" && <div className="note" role="status">{notice}</div>}
        {message && <div className="note ok-note" role="status">{message}</div>}
        <ErrorNote error={error} />

        {link.mode === "login" && (
          <form onSubmit={submitLogin}>
            <label>Username
              <input value={username} onChange={(event) => setU(event.target.value)} autoComplete="username" maxLength={64} required autoFocus />
            </label>
            <label>Password
              <input type="password" value={password} onChange={(event) => setP(event.target.value)} autoComplete="current-password" maxLength={256} required />
            </label>
            <button className="button-primary login-submit" type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"} <span aria-hidden="true">→</span></button>
            {error?.code === "EMAIL_NOT_VERIFIED" && (
              <button className="text-button login-secondary-action" type="button" onClick={resendVerification} disabled={busy}>
                Resend verification email
              </button>
            )}
            <button className="text-button login-secondary-action" type="button" onClick={() => changeMode("forgot")}>Forgot password?</button>
            <p className="signup-prompt">New here? <button className="text-button" type="button" onClick={() => changeMode("signup")}>Create an account</button></p>
          </form>
        )}

        {link.mode === "signup" && (
          <form onSubmit={submitSignup}>
            <label>Username
              <input value={signupUsername} onChange={(event) => setSignupUsername(event.target.value)} autoComplete="username" minLength={3} maxLength={32} pattern="[A-Za-z0-9_.-]+" required autoFocus />
            </label>
            <label>Email address
              <input type="email" value={signupEmail} onChange={(event) => setSignupEmail(event.target.value)} autoComplete="email" maxLength={254} required />
            </label>
            <label>Password (10+ characters, letters &amp; numbers)
              <input type="password" value={signupPassword} onChange={(event) => setSignupPassword(event.target.value)} autoComplete="new-password" minLength={10} maxLength={256} required />
            </label>
            <button className="button-primary login-submit" type="submit" disabled={busy}>{busy ? "Creating account…" : "Sign up"} <span aria-hidden="true">→</span></button>
            <p className="signup-role-note">New accounts start with viewer access. An administrator can grant additional access.</p>
            <button className="text-button login-secondary-action" type="button" onClick={() => changeMode("login")}>Already have an account? Sign in</button>
          </form>
        )}

        {link.mode === "forgot" && (
          <form onSubmit={submitForgotPassword}>
            <label>Email address
              <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} autoComplete="email" maxLength={254} required autoFocus />
            </label>
            <button className="button-primary login-submit" type="submit" disabled={busy}>{busy ? "Sending…" : "Send reset link"} <span aria-hidden="true">→</span></button>
            <button className="text-button login-secondary-action" type="button" onClick={() => changeMode("login")}>Back to sign in</button>
          </form>
        )}

        {link.mode === "verify" && (
          <div className="auth-link-actions">
            {busy && <p className="muted small">Checking your verification link…</p>}
            <button className="text-button" type="button" onClick={() => changeMode("login")}>Back to sign in</button>
          </div>
        )}

        {link.mode === "reset" && (
          <form onSubmit={submitResetPassword}>
            <label>New password
              <input type="password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} autoComplete="new-password" minLength={10} maxLength={256} required autoFocus />
            </label>
            <button className="button-primary login-submit" type="submit" disabled={busy || !link.token}>{busy ? "Updating…" : "Reset password"} <span aria-hidden="true">→</span></button>
            <button className="text-button login-secondary-action" type="button" onClick={() => changeMode("login")}>Back to sign in</button>
          </form>
        )}

        <p className="login-footnote"><span className="environment-dot" />Protected local environment</p>
      </section>
    </main>
  );
}
