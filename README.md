# DDoS Observatory — Backend (Member 1)

FastAPI + SQLite. Auth, RBAC, validation, traffic/results/alerts/config APIs, hash-chained audit trail, CSV import, report export.

## Run (VS Code terminal)
```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export DDOS_ADMIN_PASSWORD='ChangeMe12345'              # Windows: set DDOS_ADMIN_PASSWORD=ChangeMe12345
uvicorn app.main:create_app --factory --reload --port 8000
```
Docs: http://localhost:8000/api/docs. If `DDOS_ADMIN_PASSWORD` is unset, a random admin password is printed once on first start.
Tests: `python -m pytest -q`

### SMTP email verification and password reset
Email authentication is enabled when `DDOS_SMTP_HOST` is set. Configure SMTP before starting the backend:

```powershell
$env:DDOS_SMTP_HOST = "smtp.example.com"
$env:DDOS_SMTP_PORT = "587"
$env:DDOS_SMTP_USERNAME = "smtp-user"
$env:DDOS_SMTP_PASSWORD = "smtp-app-password"
$env:DDOS_SMTP_FROM = "observatory@example.com"
$env:DDOS_SMTP_STARTTLS = "true"
$env:DDOS_SMTP_SSL = "false"
$env:DDOS_ADMIN_EMAIL = "admin@example.com"
$env:DDOS_AUTH_WEB_URL = "http://localhost:5173"
```

Use the SMTP provider's app password where required. For implicit TLS (usually port 465), set `DDOS_SMTP_SSL=true` and `DDOS_SMTP_STARTTLS=false`. With SMTP enabled, new accounts require a unique email address and cannot sign in until they follow the emailed verification link. Anyone can self-register as a viewer; registration is rate-limited and requires SMTP-backed email verification before sign-in. Administrators can update existing users' email addresses in **Administration → Users**; the configured administrator email is also used to migrate a legacy installation. Password reset links expire after 60 minutes; verification links expire after 24 hours. If SMTP is not configured, existing password-only sign-in remains available while self-registration and email endpoints return `EMAIL_AUTH_NOT_CONFIGURED`.

### Detection engine (Member 2) — one-time step after `pip install`
```bash
python -m app.detection.train        # trains the ML models on CPU in ~10 s, prints held-out accuracy
```
(If you skip this, the model trains itself automatically on the first analysis request.)

Evidence for the report:
```bash
python scripts/evaluate.py           # T1-T5 tables + charts -> evaluation/  (~30 s)
python scripts/load_test.py --password <admin password>   # with the backend running -> evaluation/load_test.md
```
Docs: `docs/detection.md` (methodology, evaluation, limitations), `docs/threat_model.md` (14 threat/mitigation mappings).

## Roles
| Role | Can |
|---|---|
| admin | everything: config changes, users, audit log + verify |
| operator | submit/import traffic, run analysis, alerts, read config, export |
| viewer | read verdict-only results (no rules/metrics/config) |

## API (all JSON, `Authorization: Bearer <token>`)
| Method & path | Role | Purpose |
|---|---|---|
| POST /api/auth/login · logout · GET /api/auth/me | any | session |
| POST /api/auth/register · /api/auth/verify-email · /api/auth/resend-verification | any | self-register as viewer, then verify or resend account verification |
| POST /api/auth/forgot-password · /api/auth/reset-password | any | request or complete a password reset |
| POST /api/traffic | op/admin | submit `{scenario_label, events:[{offset_ms,source_ip,path,method,status}]}` → `batch_id` |
| POST /api/traffic/import | op/admin | CSV upload (form: `scenario_label`, `file`) |
| GET /api/traffic, /api/traffic/{id} | op/admin | history / events |
| POST /api/analysis/{batch_id}/run | op/admin | run engine → stored result (+alert if ≥ medium) |
| GET /api/results?severity=&classification=&batch_id=&limit=&offset= · /{id} | all | results |
| GET /api/alerts?status= · POST /api/alerts/{id}/ack | op/admin | alerts |
| GET /api/config · PUT /api/config `{params,reason,confirm:true}` · GET /api/config/history | op/admin read, admin write | thresholds (versioned) |
| GET/POST /api/admin/users · PATCH /api/admin/users/{id} | admin | users |
| GET /api/admin/audit · /api/admin/audit/verify | admin | audit trail / chain check |
| GET /api/reports/export?format=json\|csv&batch_id= | op/admin | sanitized report |
| GET /api/health | none | liveness |

Errors: `{"error":{"code","message","request_id","details?"}}`. Codes: UNAUTHENTICATED 401, FORBIDDEN 403, VALIDATION_ERROR 422/400, INVALID_CREDENTIALS 401, EMAIL_NOT_VERIFIED 403, EMAIL_REQUIRED 403/422, EMAIL_AUTH_NOT_CONFIGURED 503, INVALID_OR_EXPIRED_LINK 400, EMAIL_DELIVERY_FAILED 503, RATE_LIMITED 429, PAYLOAD_TOO_LARGE 413, CONFIRMATION_REQUIRED 400, NOT_FOUND 404, INTERNAL_ERROR 500, plus UNSUPPORTED_FILE_TYPE, MALFORMED_FILE, BATCH_TOO_LARGE, USER_EXISTS, CANNOT_DISABLE_SELF.

## Integration contracts
- **Member 2 (done):** `app/engine_adapter.py` calls the hybrid engine in `app/detection/` (threshold rules + Random Forest + Isolation Forest + allow/throttle/block simulation). Thresholds arrive in `params` from the DB config; engine name/version, rules, reasons and config snapshot are stored with every result. See `docs/detection.md`.
- **Member 3:** login → keep token in memory (not localStorage) → submit → `POST /analysis/{id}/run` → render `rules`, `reasons`, `metrics`, `recommended_action`. CORS allows `http://localhost:5173`. WebSocket live feed is not included yet (poll `/api/results`, `/api/alerts`).

## Security controls → where
scrypt password hashing, 10+ char policy · hashed session tokens, 30 min expiry, revocation · lockout after 5 failures + login rate limit · server-side RBAC on every route; denials audited with generic 403 · strict pydantic schemas (extra fields forbidden, private/documentation IPs only) · 1 MB body cap, CSV type/size/structure checks · parameterized SQL only · server-generated IDs · safe errors (no stack traces, no echoed input) · append-only audit (SQLite triggers + SHA-256 chain, `/audit/verify`) with secret redaction · CSV formula-injection escaping on export · security headers · bearer-header auth, so no CSRF surface (no cookies).

## DB schema
`users (including email verification state), auth_tokens (hashed, expiring, single-use), sessions, configurations (versioned), traffic_batches, traffic_events, analysis_results, alerts, audit_events` — see `app/database.py`.

## Known limits
Rate limiter and lockout counters are single-process; no HTTPS (run behind a proxy outside the demo); WebSockets pending.
