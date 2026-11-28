import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import * as api from "../src/api.js";
import App from "../src/App.jsx";

describe("login screen", () => {
  it("shows a safe error on bad credentials and never stores the token", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({ ok: false, status: 401, headers: { get: () => null },
      json: async () => ({ error: { code: "INVALID_CREDENTIALS", message: "Invalid username or password." } }) });
    render(<App />);
    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText(/password/i), { target: { value: "wrong" } });
    fireEvent.click(screen.getByRole("button", { name: /sign in/i }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("Invalid username or password."));
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(api).toBeTruthy();
  });
});
