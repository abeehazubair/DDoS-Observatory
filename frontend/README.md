# DDoS Observatory — Frontend (Member 3)

React + Vite + Chart.js. Talks to the FastAPI backend through a dev proxy (`/api` → `127.0.0.1:8000`).

## Run (PowerShell)
```powershell
# terminal 1 – backend
cd backend; .venv\Scripts\Activate.ps1
$env:DDOS_ADMIN_PASSWORD = "ChangeMe12345"
uvicorn app.main:create_app --factory --reload --port 8000

# terminal 2 – frontend
cd frontend
npm install
npm run dev          # http://localhost:5173
npm test             # frontend unit tests
npm run build        # production bundle in dist/
```
Sign in as `admin` / your `DDOS_ADMIN_PASSWORD`. Create an operator and a viewer in **Administration → Users**.

When SMTP is configured in the backend, users can sign up as viewer accounts and must verify their email before signing in. The sign-in page includes sign-up, email verification resend, and forgot-password flows; reset and verification links return to the frontend URL configured by `DDOS_AUTH_WEB_URL`.

## Screens by role
| Screen | admin | operator | viewer |
|---|---|---|---|
| Dashboard: live status, req/s chart with thresholds, class mix, latest decision, open alerts, active thresholds | ✔ | ✔ | verdict-only |
| Traffic generator: presets, stream mode, CSV import, invalid-sample test | ✔ | ✔ | – |
| History: filters, evidence panel, traffic sample, CSV/JSON export | ✔ | ✔ | verdicts only |
| Alerts: acknowledge, jump to evidence | ✔ | ✔ | – |
| Administration: thresholds (confirm dialog), users, audit log + chain verify | ✔ | – | – |

Hidden screens are a UX convenience only; the backend enforces every permission.

## Notes
- "Live" = polling every 3 s (backend has no WebSocket yet).
- Token is kept in memory only; a page refresh signs you out. Session expiry is handled automatically.
- Generator is client-side (`src/generator.js`) and mirrors the backend schema. Swap in Member 2's generator there.
- Accessibility: skip link, labelled controls, text+icon badges (not colour alone), `aria-live` status, keyboard-usable dialogs, light/dark themes.

## Demo script (10–15 min)
1. **Login** as operator → Dashboard shows "No data yet".
2. **T1** Generator → *Normal browsing* → Submit: `normal / allow`, reasons + rule table. Then *HTTP flood*: `attack / block`, triggered rule highlighted.
3. **T2** *Ramp-up attack* or *Normal, then flood*: point to `detection_delay_ms` in metrics.
4. **T3** Run *Normal browsing* 5 times from History filters (`class = normal`): zero alerts = no false alarms.
5. **Live** Start live stream → switch to Dashboard, watch chart and status change; Alerts → Acknowledge.
6. **T4** Spam *Submit & analyze*: after ~30/min the UI shows "Too many requests — retry in Ns".
7. **T-final** *Submit invalid sample* → rejected with `VALIDATION_ERROR`; upload a `.exe` renamed or malformed CSV → rejected.
8. **Admin** sign in as admin → Configuration: raise `rps_attack`, confirm → re-run flood → classification changes, result shows `config v2`. Audit log → filter `config.change` → **Verify chain**.
9. **Viewer** sign in as viewer → verdict-only dashboard; try `#/admin` → redirected.
10. Export CSV from History for the report.

T5 (localhost load test) is a backend script task for Member 2/QA, e.g. Postman runner or `hey`/`locust` against `/api/traffic`.
