import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as api from "../src/api.js";
import App from "../src/App.jsx";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", window.location.pathname);
});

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

  it("requests a password reset without exposing whether the email exists", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true, status: 202, headers: { get: () => null },
      json: async () => ({ message: "If an active account uses that email, a password reset link has been sent." }),
    });
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /forgot password/i }));
    fireEvent.change(screen.getByLabelText(/email address/i), { target: { value: "user@example.test" } });
    fireEvent.click(screen.getByRole("button", { name: /send reset link/i }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("If an active account uses that email"));
    expect(fetch.mock.calls[0][0]).toBe("/api/auth/forgot-password");
  });

  it("registers new users with viewer-only access and explains email verification", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true, status: 202, headers: { get: () => null },
      json: async () => ({ message: "If registration can be completed, a verification link will be sent to that email address." }),
    });
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /create an account/i }));
    fireEvent.change(screen.getByLabelText(/^username$/i), { target: { value: "newviewer" } });
    fireEvent.change(screen.getByLabelText(/email address/i), { target: { value: "viewer@example.test" } });
    fireEvent.change(screen.getByLabelText(/password/i), { target: { value: "ViewerPass123!" } });
    fireEvent.click(screen.getByRole("button", { name: /^sign up/i }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("verification link"));
    expect(fetchMock.mock.calls[0][0]).toBe("/api/auth/register");
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({
      username: "newviewer", email: "viewer@example.test", password: "ViewerPass123!",
    });
    expect(screen.getByText(/start with viewer access/i)).toBeTruthy();
  });

  it("verifies an account from the emailed link", async () => {
    window.location.hash = "#/verify?token=verification-token-value";
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true, status: 200, headers: { get: () => null },
      json: async () => ({ message: "Email verified. You can now sign in." }),
    });
    render(<App />);
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("Email verified"));
    expect(fetch.mock.calls[0][0]).toBe("/api/auth/verify-email");
    expect(JSON.parse(fetch.mock.calls[0][1].body).token).toBe("verification-token-value");
  });

  it("resets a password from the emailed link", async () => {
    window.location.hash = "#/reset-password?token=password-reset-token";
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true, status: 200, headers: { get: () => null },
      json: async () => ({ message: "Password reset. You can now sign in with your new password." }),
    });
    render(<App />);
    fireEvent.change(document.querySelector('input[autocomplete="new-password"]'), { target: { value: "NewStr0ngPass!" } });
    fireEvent.click(screen.getByRole("button", { name: /reset password/i }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("Password reset"));
    expect(fetch.mock.calls[0][0]).toBe("/api/auth/reset-password");
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({ token: "password-reset-token", password: "NewStr0ngPass!" });
  });
});
