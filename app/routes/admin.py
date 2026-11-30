import logging

from fastapi import APIRouter, Depends, Query, Request

from ..deps import client_ip, ctx, limit, require
from ..email_service import MailDeliveryError, send_verification_email
from ..errors import AppError, bad_request, not_found
from ..schemas import ConfigUpdate, UserCreate, UserPatch
from ..security import hash_password

router = APIRouter(prefix="/api", tags=["admin"])
log = logging.getLogger("ddos_observatory.admin")


@router.get("/config")
def get_config(request: Request, user=Depends(require("admin", "operator"))):
    return ctx(request).repo.current_config()


@router.put("/config")
def update_config(body: ConfigUpdate, request: Request, user=Depends(require("admin")), _=Depends(limit("admin"))):
    c = ctx(request)
    if not body.confirm:  # high-impact action needs explicit confirmation
        raise bad_request("CONFIRMATION_REQUIRED", "Set confirm=true to apply this configuration change.")
    old = c.repo.current_config()
    new = c.repo.add_config(body.params.model_dump(), body.reason, user["id"])
    changed = {k: {"old": old["params"].get(k), "new": v} for k, v in new["params"].items() if old["params"].get(k) != v}
    c.audit.record("config.change", "success", actor=user, ip=client_ip(request), target=f"config v{new['version']}",
                   detail={"from_version": old["version"], "to_version": new["version"], "changes": changed,
                           "reason": body.reason})
    return new


@router.get("/config/history")
def config_history(request: Request, user=Depends(require("admin"))):
    return {"items": ctx(request).repo.config_history()}


@router.get("/admin/users")
def list_users(request: Request, user=Depends(require("admin"))):
    c = ctx(request)
    return {"items": c.repo.list_users(), "email_auth_enabled": c.settings.email_auth_enabled}


@router.post("/admin/users", status_code=201)
def create_user(body: UserCreate, request: Request, user=Depends(require("admin")), _=Depends(limit("admin"))):
    c = ctx(request)
    if c.repo.get_user_by_username(body.username):
        raise AppError(409, "USER_EXISTS", "Username already exists.")
    if c.settings.email_auth_enabled and not body.email:
        raise AppError(422, "EMAIL_REQUIRED", "An email address is required while SMTP authentication is enabled.")
    if body.email and c.repo.get_user_by_email(body.email):
        raise AppError(409, "EMAIL_IN_USE", "Email address is already assigned to an account.")
    u = c.repo.create_user(body.username, hash_password(body.password), body.role, body.email)
    c.audit.record("admin.user_create", "success", actor=user, ip=client_ip(request), target=u["id"],
                   detail={"username": u["username"], "role": u["role"], "email": u["email"]})
    if c.settings.email_auth_enabled:
        try:
            send_verification_email(c, u)
        except MailDeliveryError:
            log.exception("Unable to send new user verification email")
            c.audit.record("auth.email_delivery", "failure", actor=user, ip=client_ip(request), target=u["id"])
            raise AppError(503, "EMAIL_DELIVERY_FAILED", "User created, but the verification email could not be sent. Resend it from the user list.")
    return {"id": u["id"], "username": u["username"], "email": u["email"], "email_verified": bool(u["email_verified"]),
            "role": u["role"], "is_active": bool(u["is_active"])}


@router.patch("/admin/users/{user_id}")
def patch_user(user_id: str, body: UserPatch, request: Request, user=Depends(require("admin")), _=Depends(limit("admin"))):
    c = ctx(request)
    target = c.repo.get_user(user_id)
    if not target:
        raise not_found("User")
    if not body.model_fields_set:
        raise bad_request("EMPTY_UPDATE", "Provide an email address or active status to update.")
    if body.is_active is False and target["id"] == user["id"]:
        raise bad_request("CANNOT_DISABLE_SELF", "You cannot deactivate your own account.")
    if "email" in body.model_fields_set:
        if not body.email:
            raise AppError(422, "EMAIL_REQUIRED", "Email address cannot be empty.")
        existing = c.repo.get_user_by_email(body.email)
        if existing and existing["id"] != user_id:
            raise AppError(409, "EMAIL_IN_USE", "Email address is already assigned to an account.")
        target = c.repo.set_user_email(user_id, body.email)
        c.audit.record("admin.user_email_update", "success", actor=user, ip=client_ip(request), target=user_id,
                       detail={"email": target["email"]})
        if c.settings.email_auth_enabled:
            try:
                send_verification_email(c, target)
            except MailDeliveryError:
                log.exception("Unable to send user email verification")
                c.audit.record("auth.email_delivery", "failure", actor=user, ip=client_ip(request), target=user_id)
                raise AppError(503, "EMAIL_DELIVERY_FAILED", "Email address saved, but the verification email could not be sent. Resend it from the user list.")
    if body.is_active is not None:
        c.repo.set_user_active(user_id, body.is_active)
        c.audit.record("admin.user_update", "success", actor=user, ip=client_ip(request), target=user_id,
                       detail={"is_active": body.is_active})
    updated = c.repo.get_user(user_id)
    return {"id": user_id, "is_active": bool(updated["is_active"]), "email": updated["email"],
            "email_verified": bool(updated["email_verified"])}


@router.get("/admin/audit")
def audit_list(request: Request, action: str | None = Query(None, max_length=64), outcome: str | None = Query(None, max_length=16),
               actor_id: str | None = Query(None, max_length=64), limit_: int = Query(100, alias="limit", ge=1, le=500),
               offset: int = Query(0, ge=0), user=Depends(require("admin"))):
    return {"items": ctx(request).audit.list(action, outcome, actor_id, limit_, offset)}


@router.get("/admin/audit/verify")
def audit_verify(request: Request, user=Depends(require("admin"))):
    return ctx(request).audit.verify()
