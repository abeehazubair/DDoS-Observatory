import json
import logging
import secrets

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import AuditLog
from .config import Settings
from .database import Database
from .deps import AppContext
from .email_service import MailDeliveryError, send_verification_email
from .errors import AppError
from .rate_limit import SlidingWindowLimiter
from .repository import Repository
from .routes import admin, auth, results, traffic
from .schemas import DEFAULT_CONFIG
from .security import hash_password, new_id, now_iso

log = logging.getLogger("ddos_observatory")


class BodyTooLarge(Exception):
    pass


class BodyLimitMiddleware:
    """Rejects oversized request bodies (declared or streamed) with a stable 413."""

    def __init__(self, app, max_bytes):
        self.app, self.max = app, max_bytes

    async def _reject(self, send):
        body = json.dumps({"er7ror": {"code": "PAYLOAD_TOO_LARGE", "message": "Request body too large."}}).encode()
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        cl = dict(scope["headers"]).get(b"content-length")
        if cl and cl.isdigit() and int(cl) > self.max:
            return await self._reject(send)
        seen = 0

        async def limited():
            nonlocal seen
            m = await receive()
            if m["type"] == "http.request":
                seen += len(m.get("body", b""))
                if seen > self.max:
                    raise BodyTooLarge
            return m

        try:
            await self.app(scope, limited, send)
        except BodyTooLarge:
            await self._reject(send)


def _err(status, code, message, request=None, headers=None, details=None):
    body = {"error": {"code": code, "message": message, "request_id": getattr(getattr(request, "state", None), "request_id", None)}}
    if details:
        body["error"]["details"] = details
    return JSONResponse(body, status_code=status, headers=headers)


def bootstrap(ctx: AppContext):
    ctx.db.init_schema()
    if ctx.settings.email_auth_enabled and not (ctx.settings.smtp_from or ctx.settings.smtp_username):
        raise RuntimeError("Set DDOS_SMTP_FROM or DDOS_SMTP_USERNAME before enabling SMTP authentication.")
    if ctx.repo.count_users() == 0:
        pw = ctx.settings.admin_password
        generated = not pw
        pw = pw or secrets.token_urlsafe(12) + "a1"
        if ctx.settings.email_auth_enabled and not ctx.settings.admin_email:
            raise RuntimeError("Set DDOS_ADMIN_EMAIL before enabling SMTP authentication.")
        admin_user = ctx.repo.create_user(
            ctx.settings.admin_username, hash_password(pw), "admin", ctx.settings.admin_email or None,
        )
        ctx.audit.record("system.bootstrap_admin", "success", actor=admin_user)
        if generated:  # shown once on the console, never stored in plaintext
            print(f"\n[ddos-observatory] First-run admin created: username={admin_user['username']} password={pw}\n"
                  f"Change/rotate it by creating another admin and deactivating this one.\n")
    if ctx.settings.email_auth_enabled:
        admins = [u for u in ctx.repo.list_users() if u["role"] == "admin"]
        admin_user = next((ctx.repo.get_user(u["id"]) for u in admins if u["username"] == ctx.settings.admin_username), None)
        admin_user = admin_user or (ctx.repo.get_user(admins[0]["id"]) if admins else None)
        if not admin_user:
            raise RuntimeError("SMTP authentication requires an administrator account.")
        if not admin_user["email"]:
            if not ctx.settings.admin_email:
                raise RuntimeError("Set DDOS_ADMIN_EMAIL to migrate the existing administrator before enabling SMTP authentication.")
            admin_user = ctx.repo.set_user_email(admin_user["id"], ctx.settings.admin_email.lower())
        if not admin_user["email_verified"] and not ctx.repo.has_valid_auth_token(admin_user["id"], "verify_email", now_iso()):
            try:
                send_verification_email(ctx, admin_user)
            except MailDeliveryError:
                log.exception("Unable to send administrator email verification; use resend-verification after SMTP is available.")
                ctx.audit.record("auth.email_delivery", "failure", target="bootstrap_verification")
    if ctx.repo.current_config() is None:
        a = ctx.repo.list_users()[0]
        ctx.repo.add_config(DEFAULT_CONFIG.model_dump(), "initial default configuration", a["id"])


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or Settings()
    db = Database(s.db_path)
    limiters = {n: SlidingWindowLimiter(v, 60, s.rate_limit_enabled) for n, v in
                {"login": s.rate_login, "submit": s.rate_submit, "analysis": s.rate_analysis,
                 "export": s.rate_export, "admin": s.rate_admin, "email": s.rate_email}.items()}
    ctx = AppContext(s, db, Repository(db), AuditLog(db), limiters)

    @asynccontextmanager
    async def lifespan(app):
        bootstrap(ctx)
        yield

    app = FastAPI(title="DDoS Observatory API", version="0.1.0", lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json")
    app.state.ctx = ctx
    app.add_middleware(BodyLimitMiddleware, max_bytes=s.max_body_bytes)
    app.add_middleware(CORSMiddleware, allow_origins=list(s.cors_origins), allow_methods=["GET", "POST", "PUT", "PATCH"],
                       allow_headers=["Authorization", "Content-Type"])

    @app.middleware("http")
    async def headers(request: Request, call_next):
        request.state.request_id = new_id()[:12]
        resp = await call_next(request)
        resp.headers.update({"X-Request-ID": request.state.request_id, "X-Content-Type-Options": "nosniff",
                             "X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
        return resp

    @app.exception_handler(AppError)
    async def _app_error(request, exc: AppError):
        return _err(exc.status, exc.code, exc.message, request, exc.headers, exc.details)

    @app.exception_handler(RequestValidationError)
    async def _validation(request, exc: RequestValidationError):
        # Only field + message: never echo the submitted value (could be a password).
        details = [{"field": ".".join(str(p) for p in e["loc"][1:]) or str(e["loc"][0]), "message": e["msg"]}
                   for e in exc.errors()[:20]]
        return _err(422, "VALIDATION_ERROR", "Request validation failed.", request, details=details)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request, exc):
        code = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}.get(exc.status_code, "HTTP_ERROR")
        return _err(exc.status_code, code, "Request could not be completed.", request)

    @app.exception_handler(Exception)
    async def _unhandled(request, exc):
        log.exception("unhandled error")  # stack trace stays server-side
        return _err(500, "INTERNAL_ERROR", "An internal error occurred.", request)

    @app.get("/api/health", tags=["system"])
    def health():
        return {"status": "ok"}

    for r in (auth.router, traffic.router, results.router, admin.router):
        app.include_router(r)
    return app
