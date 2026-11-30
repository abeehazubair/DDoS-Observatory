// Client-side synthetic traffic generator (placeholder until Member 2's generator is wired in).
// Output matches the backend schema: private IPs only, safe paths, <= 5000 events.
export const MAX_EVENTS = 5000;

export const PRESETS = {
  normal: { label: "Normal browsing", rps: 5, sources: 25, duration: 30, desc: "Low-rate traffic from many clients across varied pages." },
  http_flood: { label: "HTTP flood (application layer)", rps: 180, sources: 3, duration: 10, desc: "A few clients hammering one expensive endpoint." },
  volumetric: { label: "Distributed volumetric flood", rps: 400, sources: 150, duration: 10, desc: "Very high rate from a large pool of sources." },
  ramp: { label: "Ramp-up attack", rps: 200, sources: 40, duration: 20, desc: "Starts quiet and escalates; shows detection delay." },
  mixed: { label: "Normal, then flood", rps: 150, sources: 30, duration: 30, desc: "Baseline for 60% of the run, then a burst; tests false alarms vs detection." },
  low_rate: { label: "Low-rate login abuse (ML demo)", rps: 30, sources: 6, duration: 30, desc: "A few clients steadily POST to /login, each below every threshold; only the trained model flags it." },
};

const PAGES = ["/", "/index", "/products", "/about", "/search", "/api/items", "/contact"];
const BASELINE_RPS = 5;

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ip = (i) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;

function expectedCount(preset, rps, duration) {
  if (preset === "mixed") return Math.round(BASELINE_RPS * duration * 0.6 + rps * duration * 0.4);
  if (preset === "low_rate") return Math.round(BASELINE_RPS * duration + rps * duration);
  return Math.round(rps * duration);
}

export function generate({ preset = "normal", rps, sources, duration, seed = 1 }) {
  const base = PRESETS[preset] || PRESETS.normal;
  rps = Math.max(1, Math.floor(rps ?? base.rps));
  sources = Math.max(1, Math.floor(sources ?? base.sources));
  let dur = Math.max(1, Math.floor(duration ?? base.duration));
  const requested = dur;
  while (expectedCount(preset, rps, dur) > MAX_EVENTS && dur > 1) dur -= 1;
  const r = rng(seed);
  const events = [];
  const add = (offset, srcIdx, flood) => {
    events.push({
      offset_ms: Math.min(3_600_000, Math.max(0, Math.floor(offset))),
      source_ip: ip(srcIdx + 1),
      path: flood && preset !== "normal" ? (preset === "http_flood" || preset === "low_rate" ? "/login" : "/search") : PAGES[Math.floor(r() * PAGES.length)],
      method: flood && (preset === "http_flood" || preset === "low_rate") ? "POST" : r() < 0.9 ? "GET" : "POST",
      status: flood && r() < 0.3 ? 503 : 200,
    });
  };
  const n = expectedCount(preset, rps, dur);
  const dms = dur * 1000;
  if (preset === "mixed") {
    const nb = Math.round(BASELINE_RPS * dur * 0.6);
    for (let i = 0; i < nb; i++) add(r() * dms * 0.6, Math.floor(r() * 25), false);
    for (let i = 0; i < n - nb; i++) add(dms * 0.6 + r() * dms * 0.4, 1000 + Math.floor(r() * sources), true);
  } else if (preset === "low_rate") {
    const nb = Math.round(BASELINE_RPS * dur);
    for (let i = 0; i < nb; i++) add(r() * dms, Math.floor(r() * 25), false);
    for (let i = 0; i < n - nb; i++) add(r() * dms, 1000 + Math.floor(r() * sources), true);
  } else {
    for (let i = 0; i < n; i++) {
      const t = preset === "ramp" ? Math.sqrt(r()) * dms : r() * dms; // sqrt => linearly rising rate
      add(t, Math.floor(r() * sources), preset !== "normal");
    }
  }
  events.sort((a, b) => a.offset_ms - b.offset_ms);
  return {
    scenario_label: `${preset} ${rps}rps ${dur}s`,
    events,
    clamped: dur !== requested,
    effective: { rps, sources, duration: dur },
  };
}

export function eventsToCsv(events) {
  const rows = events.map((e) => [e.offset_ms, e.source_ip, e.path, e.method, e.status].join(","));
  return ["offset_ms,source_ip,path,method,status", ...rows].join("\n") + "\n";
}
