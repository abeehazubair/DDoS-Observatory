// Thin API client. The token lives in memory only (never localStorage) to limit XSS exposure.
const BASE = "/api";
let token = null;
let onUnauthorized = () => {};

export class ApiError extends Error {
  constructor(status, code, message, details, retryAfter) {
    super(message);
    Object.assign(this, { status, code, details, retryAfter });
  }
}

export const setToken = (t) => { token = t; };
export const setUnauthorizedHandler = (fn) => { onUnauthorized = fn; };

const qs = (p = {}) => {
  const e = Object.entries(p).filter(([, v]) => v !== "" && v != null);
  return e.length ? "?" + new URLSearchParams(e).toString() : "";
};

async function request(method, path, { body, form, raw } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
  let res;
  try {
    res = await fetch(BASE + path, { method, headers, body: payload });
  } catch {
    throw new ApiError(0, "NETWORK_ERROR", "Cannot reach the server. Is the backend running on port 8000?");
  }
  if (raw && res.ok) return res;
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON body */ }
  if (!res.ok) {
    const e = data?.error || {};
    if (res.status === 401 && path !== "/auth/login") onUnauthorized();
    throw new ApiError(res.status, e.code || "HTTP_ERROR", e.message || "Request failed.", e.details, res.headers.get("Retry-After"));
  }
  return data;
}

export const api = {
  login: (username, password) => request("POST", "/auth/login", { body: { username, password } }),
  register: (username, email, password) => request("POST", "/auth/register", { body: { username, email, password } }),
  forgotPassword: (email) => request("POST", "/auth/forgot-password", { body: { email } }),
  resetPassword: (token, password) => request("POST", "/auth/reset-password", { body: { token, password } }),
  verifyEmail: (token) => request("POST", "/auth/verify-email", { body: { token } }),
  resendVerification: (username) => request("POST", "/auth/resend-verification", { body: { username } }),
  logout: () => request("POST", "/auth/logout"),
  submitTraffic: (payload) => request("POST", "/traffic", { body: payload }),
  importCsv: (label, file) => {
    const form = new FormData();
    form.append("scenario_label", label);
    form.append("file", file);
    return request("POST", "/traffic/import", { form });
  },
  getBatch: (id, p) => request("GET", `/traffic/${encodeURIComponent(id)}${qs(p)}`),
  runAnalysis: (batchId) => request("POST", `/analysis/${encodeURIComponent(batchId)}/run`),
  listResults: (p) => request("GET", `/results${qs(p)}`),
  getResult: (id) => request("GET", `/results/${encodeURIComponent(id)}`),
  listAlerts: (p) => request("GET", `/alerts${qs(p)}`),
  ackAlert: (id) => request("POST", `/alerts/${encodeURIComponent(id)}/ack`),
  getConfig: () => request("GET", "/config"),
  updateConfig: (params, reason) => request("PUT", "/config", { body: { params, reason, confirm: true } }),
  configHistory: () => request("GET", "/config/history"),
  listUsers: () => request("GET", "/admin/users"),
  createUser: (u) => request("POST", "/admin/users", { body: u }),
  setUserActive: (id, is_active) => request("PATCH", `/admin/users/${encodeURIComponent(id)}`, { body: { is_active } }),
  setUserEmail: (id, email) => request("PATCH", `/admin/users/${encodeURIComponent(id)}`, { body: { email } }),
  audit: (p) => request("GET", `/admin/audit${qs(p)}`),
  verifyAudit: () => request("GET", "/admin/audit/verify"),
  exportReport: async (format, batchId) => {
    const res = await request("GET", `/reports/export${qs({ format, batch_id: batchId })}`, { raw: true });
    return res.blob();
  },
};
