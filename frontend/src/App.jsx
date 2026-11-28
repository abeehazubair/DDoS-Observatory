import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, setToken, setUnauthorizedHandler } from "./api.js";
import Login from "./pages/Login.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Generate from "./pages/Generate.jsx";
import Results from "./pages/Results.jsx";
import Alerts from "./pages/Alerts.jsx";
import Admin from "./pages/Admin.jsx";

const AuthCtx = createContext(null);
export const useAuth = () => useContext(AuthCtx);

const NAV = [
  { id: "dashboard", label: "Dashboard", roles: ["admin", "operator", "viewer"], el: Dashboard },
  { id: "generate", label: "Traffic generator", roles: ["admin", "operator"], el: Generate },
  { id: "results", label: "History", roles: ["admin", "operator", "viewer"], el: Results },
  { id: "alerts", label: "Alerts", roles: ["admin", "operator"], el: Alerts },
  { id: "admin", label: "Administration", roles: ["admin"], el: Admin },
];

function useRoute() {
  const read = () => {
    const [page, arg] = (location.hash || "#/dashboard").replace(/^#\//, "").split("/");
    return { page: page || "dashboard", arg };
  };
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const f = () => setRoute(read());
    window.addEventListener("hashchange", f);
    return () => window.removeEventListener("hashchange", f);
  }, []);
  return route;
}

export default function App() {
  const [session, setSession] = useState(null);
  const [notice, setNotice] = useState("");
  const route = useRoute();

  const dropSession = useCallback((msg = "") => { setToken(null); setSession(null); setNotice(msg); }, []);

  useEffect(() => { setUnauthorizedHandler(() => dropSession("Your session expired. Please sign in again.")); }, [dropSession]);
  useEffect(() => {
    if (!session) return undefined;
    const ms = Math.max(new Date(session.expires_at) - Date.now(), 0);
    const id = setTimeout(() => dropSession("Your session expired. Please sign in again."), ms);
    return () => clearTimeout(id);
  }, [session, dropSession]);

  const login = async (u, p) => {
    const r = await api.login(u, p);
    setToken(r.token);
    setSession(r);
    setNotice("");
    location.hash = "#/dashboard";
  };
  const logout = async () => { try { await api.logout(); } catch { /* already invalid */ } dropSession("You have been signed out."); };

  if (!session) return <AuthCtx.Provider value={{ login }}><Login notice={notice} /></AuthCtx.Provider>;

  const user = session.user;
  const items = NAV.filter((n) => n.roles.includes(user.role));
  const current = items.find((n) => n.id === route.page) || items[0]; // UI convenience only; the server enforces access
  const Page = current.el;

  return (
    <AuthCtx.Provider value={{ user, login, logout }}>
      <a className="skip" href="#main">Skip to content</a>
      <header className="top">
        <strong className="brand">DDoS Observatory</strong>
        <nav aria-label="Main">
          {items.map((n) => (
            <a key={n.id} href={`#/${n.id}`} aria-current={n.id === current.id ? "page" : undefined}>{n.label}</a>
          ))}
        </nav>
        <span className="who">{user.username} <span className="badge role">{user.role}</span>
          <button className="ghost" onClick={logout}>Sign out</button></span>
      </header>
      <main id="main"><Page arg={route.arg} /></main>
      <footer className="muted small">Synthetic traffic only · local demo · decisions are logged to the audit trail</footer>
    </AuthCtx.Provider>
  );
}
