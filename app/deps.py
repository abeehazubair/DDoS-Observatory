"""Shared FastAPI dependencies: auth, role checks, rate limiting."""
from dataclasses import dataclass

from fastapi import Depends, Request

from .errors import AppError
from .security import hash_token, now_iso


@dataclass
class AppContext:
    settings: object
    db: object
    repo: object
    audit: object
    limiters: dict


def ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def current_user(request: Request) -> dict:
    c = ctx(request)
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    user = None
    if scheme.lower() == "bearer" and 0 < len(token) <= 256:
        user = c.repo.get_session_user(hash_token(token), now_iso())
        request.state.token_hash = hash_token(token)
    if not user:
        c.audit.record("authz.unauthenticated", "denied", ip=client_ip(request),
                       target=f"{request.method} {request.url.path}")
        raise AppError(401, "UNAUTHENTICATED", "Authentication required.")
    request.state.user = user
    return user


def require(*roles):
    def dep(request: Request, user: dict = Depends(current_user)):
        if user["role"] not in roles:
            ctx(request).audit.record("authz.denied", "denied", actor=user, ip=client_ip(request),
                                      target=f"{request.method} {request.url.path}")
            raise AppError(403, "FORBIDDEN", "Access denied.")  # generic: reveals nothing about the record
        return user
    return dep


def limit(name: str):
    def dep(request: Request):
        c = ctx(request)
        user = getattr(request.state, "user", None)
        key = user["id"] if user else client_ip(request)
        ok, retry = c.limiters[name].allow(key)
        if not ok:
            c.audit.record("rate_limit.exceeded", "denied", actor=user, ip=client_ip(request), target=name)
            raise AppError(429, "RATE_LIMITED", "Too many requests. Try again later.", {"Retry-After": str(retry)})
    return dep
