export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleTimeString() : "—");
export const fmtDateTime = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
export const pct = (x) => `${Math.round(x * 100)}%`;

export function errorText(e) {
  if (!e) return "";
  if (e.code === "VALIDATION_ERROR" && e.details?.length)
    return "Validation failed: " + e.details.map((d) => `${d.field}: ${d.message}`).join("; ");
  if (e.code === "RATE_LIMITED") return `Too many requests${e.retryAfter ? ` — retry in ${e.retryAfter}s` : ""}.`;
  return e.message || "Something went wrong.";
}

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
