import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, setToken, setUnauthorizedHandler } from "../src/api.js";
import { errorText } from "../src/format.js";

const resp = (status, body, headers = {}) => ({ ok: status < 400, status, json: async () => body, headers: { get: (k) => headers[k] ?? null } });
afterEach(() => { vi.restoreAllMocks(); setToken(null); });

describe("api client", () => {
  it("sends bearer token and JSON body", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(resp(200, { ok: 1 }));
    setToken("abc");
    await api.submitTraffic({ scenario_label: "x", events: [] });
    const [url, opts] = f.mock.calls[0];
    expect(url).toBe("/api/traffic");
    expect(opts.headers.Authorization).toBe("Bearer abc");
    expect(JSON.parse(opts.body).scenario_label).toBe("x");
  });
  it("maps error envelope to ApiError", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(resp(422, { error: { code: "VALIDATION_ERROR", message: "bad", details: [{ field: "events.0.source_ip", message: "nope" }] } }));
    const e = await api.submitTraffic({}).catch((x) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(errorText(e)).toContain("events.0.source_ip: nope");
  });
  it("calls the unauthorized handler on 401 except for login", async () => {
    const h = vi.fn(); setUnauthorizedHandler(h);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(resp(401, { error: { code: "UNAUTHENTICATED", message: "x" } }));
    await api.listResults().catch(() => {});
    expect(h).toHaveBeenCalledTimes(1);
    await api.login("a", "b").catch(() => {});
    expect(h).toHaveBeenCalledTimes(1);
  });
  it("reports rate limiting and network failure clearly", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(resp(429, { error: { code: "RATE_LIMITED", message: "x" } }, { "Retry-After": "12" }));
    expect(errorText(await api.listResults().catch((x) => x))).toContain("12s");
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new TypeError("fail"));
    expect((await api.listResults().catch((x) => x)).code).toBe("NETWORK_ERROR");
  });
  it("builds query strings without empty filters", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(resp(200, {}));
    await api.listResults({ severity: "high", classification: "", limit: 10 });
    expect(f.mock.calls[0][0]).toBe("/api/results?severity=high&limit=10");
  });
});
