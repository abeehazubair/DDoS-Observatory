import { describe, expect, it } from "vitest";
import { MAX_EVENTS, PRESETS, eventsToCsv, generate } from "../src/generator.js";

const PATH_RE = /^\/[A-Za-z0-9\-._~%/]*$/;
const privateIp = (s) => /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s) && s.split(".").every((o) => +o <= 255);

describe("generator", () => {
  for (const k of Object.keys(PRESETS)) {
    it(`${k}: output satisfies the backend schema`, () => {
      const g = generate({ preset: k, seed: 3 });
      expect(g.events.length).toBeGreaterThan(0);
      expect(g.events.length).toBeLessThanOrEqual(MAX_EVENTS);
      expect(g.scenario_label).toMatch(/^[A-Za-z0-9 _\-.]{1,64}$/);
      let prev = 0;
      for (const e of g.events) {
        expect(Number.isInteger(e.offset_ms) && e.offset_ms >= 0 && e.offset_ms <= 3_600_000).toBe(true);
        expect(e.offset_ms).toBeGreaterThanOrEqual(prev);
        prev = e.offset_ms;
        expect(privateIp(e.source_ip)).toBe(true);
        expect(e.path).toMatch(PATH_RE);
        expect(["GET", "POST"]).toContain(e.method);
        expect(e.status).toBeGreaterThanOrEqual(100);
        expect(e.status).toBeLessThanOrEqual(599);
      }
    });
  }
  it("is deterministic for a given seed", () => {
    expect(generate({ preset: "ramp", seed: 9 })).toEqual(generate({ preset: "ramp", seed: 9 }));
  });
  it("clamps oversized requests to 5000 events", () => {
    const g = generate({ preset: "volumetric", rps: 1000, duration: 120, seed: 1 });
    expect(g.events.length).toBeLessThanOrEqual(MAX_EVENTS);
    expect(g.clamped).toBe(true);
  });
  it("flood scenarios have far higher rate than normal", () => {
    const n = generate({ preset: "normal", seed: 1 }), f = generate({ preset: "http_flood", seed: 1 });
    expect(f.events.length / f.effective.duration).toBeGreaterThan(20 * (n.events.length / n.effective.duration));
  });
  it("csv has the header the backend expects", () => {
    expect(eventsToCsv(generate({ seed: 1 }).events).split("\n")[0]).toBe("offset_ms,source_ip,path,method,status");
  });
});
