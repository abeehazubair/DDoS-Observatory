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
  { id: "dashboard", label: "Dashboard", roles: ["admin", "operator", "viewer"], el: Dashboard, icon: "dashboard" },
  { id: "generate", label: "Analyze traffic", roles: ["admin", "operator"], el: Generate, icon: "activity" },
  { id: "results", label: "History", roles: ["admin", "operator", "viewer"], el: Results, icon: "history" },
  { id: "alerts", label: "Alerts", roles: ["admin", "operator"], el: Alerts, icon: "alerts" },
  { id: "admin", label: "Administration", roles: ["admin"], el: Admin, icon: "settings" },
];

const ICONS = {
  dashboard: <><rect x="3" y="3" width="8" height="8" rx="2" /><rect x="13" y="3" width="8" height="5" rx="2" /><rect x="13" y="10" width="8" height="11" rx="2" /><rect x="3" y="13" width="8" height="8" rx="2" /></>,
  activity: <><path d="M3 12h4l3-8 4 16 3-8h4" /><circle cx="20" cy="12" r="1" /></>,
  history: <><path d="M3 12a9 9 0 1 0 2.64-6.36L3 8" /><path d="M3 3v5h5m4-1v5l3 2" /></>,
  alerts: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9" /><path d="M10 21h4" /></>,
  settings: <><circle cx="12" cy="8" r="3" /><path d="M5 21a7 7 0 0 1 14 0M19 8h2m-1-1v2" /></>,
  logout: <><path d="M10 17l5-5-5-5m5 5H3" /><path d="M12 3h6a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-6" /></>,
};

function Icon({ name }) {
  return <svg className="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{ICONS[name]}</svg>;
}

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
      <div className="app-shell">
        <aside className="sidebar">
          <a className="brand" href="#/dashboard" aria-label="DDoS Observatory home">
            <span className="brand-mark"><span /></span>
            <span className="brand-copy"><strong>Observatory</strong><small>THREAT MONITOR</small></span>
          </a>
          <nav className="sidebar-nav" aria-label="Main">
            <p className="nav-label">Workspace</p>
            {items.map((n) => (
              <a className="nav-link" key={n.id} href={`#/${n.id}`} aria-current={n.id === current.id ? "page" : undefined}>
                <Icon name={n.icon} /><span>{n.label}</span>
                {n.id === "alerts" && <span className="nav-link-indicator" aria-hidden="true" />}
              </a>
            ))}
          </nav>
          <div className="sidebar-bottom">
            <div className="environment-tag"><span className="environment-dot" />Local environment</div>
            <div className="user-panel">
              <div className="user-avatar" aria-hidden="true">{user.username.slice(0, 1).toUpperCase()}</div>
              <div className="user-copy"><strong>{user.username}</strong><span>{user.role}</span></div>
              <button className="icon-button logout-button" onClick={logout} aria-label="Sign out" title="Sign out"><Icon name="logout" /></button>
            </div>
          </div>
        </aside>
        <div className="workspace">
          <header className="topbar">
            <div className="breadcrumb"><span>Observatory</span><span className="breadcrumb-divider">/</span><strong>{current.label}</strong></div>
            <div className="topbar-status"><span className="environment-dot" />Monitoring workspace</div>
          </header>
          <main id="main" className="page-content"><Page arg={route.arg} /></main>
          <footer className="app-footer">Synthetic traffic only <span>·</span> Decisions are recorded in the audit trail</footer>
        </div>
      </div>
    </AuthCtx.Provider>
  );
}
