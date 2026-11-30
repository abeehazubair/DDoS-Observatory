import logging
import sqlite3

from fastapi import APIRouter, Depends, Request

from ..deps import client_ip, ctx, current_user, limit
from ..errors import AppError
from ..email_service import MailDeliveryError, send_password_reset_email, send_verification_email
from ..schemas import EmailRequest, LoginRequest, RegisterRequest, ResetPasswordRequest, ResendVerificationRequest, VerifyTokenRequest
from ..security import DUMMY_HASH, hash_password, hash_token, in_minutes, new_token, now_iso, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])
INVALID = AppError(401, "INVALID_CREDENTIALS", "Invalid username or password.")
log = logging.getLogger("ddos_observatory.auth")


def _require_email_auth(c):
    if not c.settings.email_auth_enabled:
        raise AppError(503, "EMAIL_AUTH_NOT_CONFIGURED", "Email authentication is not configured.")


def _log_delivery_failure(c, action, ip):
    log.exception("SMTP delivery failed during %s", action)
    c.audit.record("auth.email_delivery", "failure", ip=ip, target=action)


@router.post("/register", status_code=202)
def register(body: RegisterRequest, request: Request, _=Depends(limit("email"))):
    c, ip = ctx(request), client_ip(request)
    _require_email_auth(c)
    try:
        user = c.repo.create_user(body.username, hash_password(body.password), "viewer", body.email)
    except sqlite3.IntegrityError:
        if c.repo.get_user_by_username(body.username) or c.repo.get_user_by_email(body.email):
            return {"message": "If registration can be completed, a verification link will be sent to that email address."}
        raise

    c.audit.record("auth.registration", "success", ip=ip, target=user["id"],
                   detail={"username": user["username"], "role": user["role"]})
    try:
        send_verification_email(c, user)
    except MailDeliveryError as exc:
        log.exception("Unable to send new account verification email")
        c.audit.record("auth.email_delivery", "failure", ip=ip, target=user["id"])
        raise AppError(503, "EMAIL_DELIVERY_FAILED", "Account created, but the verification email could not be sent. Contact an administrator.") from exc
    return {"message": "If registration can be completed, a verification link will be sent to that email address."}


@router.post("/forgot-password", status_code=202)
def forgot_password(body: EmailRequest, request: Request, _=Depends(limit("email"))):
    c, ip = ctx(request), client_ip(request)
    _require_email_auth(c)
    user = c.repo.get_user_by_email(body.email)
    if user and user["is_active"]:
        try:
            send_password_reset_email(c, user)
            c.audit.record("auth.password_reset_request", "success", ip=ip, target=user["id"])
        except MailDeliveryError:
            _log_delivery_failure(c, "password reset", ip)
    return {"message": "If an active account uses that email, a password reset link has been sent."}


@router.post("/reset-password")
def reset_password(body: ResetPasswordRequest, request: Request, _=Depends(limit("email"))):
    c, ip = ctx(request), client_ip(request)
    _require_email_auth(c)
    user = c.repo.reset_password_with_token(hash_token(body.token), now_iso(), hash_password(body.password))
    if not user:
        raise AppError(400, "INVALID_OR_EXPIRED_LINK", "This password reset link is invalid or has expired.")
    c.audit.record("auth.password_reset", "success", actor=user, ip=ip)
    return {"message": "Password reset. You can now sign in with your new password."}


@router.post("/verify-email")
def verify_email(body: VerifyTokenRequest, request: Request, _=Depends(limit("email"))):
    c, ip = ctx(request), client_ip(request)
    _require_email_auth(c)
    user = c.repo.verify_email_token(hash_token(body.token), now_iso())
    if not user:
        raise AppError(400, "INVALID_OR_EXPIRED_LINK", "This verification link is invalid or has expired.")
    c.audit.record("auth.email_verification", "success", actor=user, ip=ip)
    return {"message": "Email verified. You can now sign in."}


@router.post("/resend-verification", status_code=202)
def resend_verification(body: ResendVerificationRequest, request: Request, _=Depends(limit("email"))):
    c, ip = ctx(request), client_ip(request)
    _require_email_auth(c)
    user = c.repo.get_user_by_username(body.username)
    if user and user["is_active"] and user["email"] and not user["email_verified"]:
        try:
            send_verification_email(c, user)
            c.audit.record("auth.email_verification_request", "success", ip=ip, target=user["id"])
        except MailDeliveryError:
            _log_delivery_failure(c, "email verification", ip)
    return {"message": "If the account needs verification, a link has been sent to its email address."}


@router.post("/login")
def login(body: LoginRequest, request: Request, _=Depends(limit("login"))):
    c, ip = ctx(request), client_ip(request)
    user = c.repo.get_user_by_username(body.username)
    locked = bool(user and user["locked_until"] and user["locked_until"] > now_iso())
    ok = verify_password(body.password, user["password_hash"] if user else DUMMY_HASH)
    if not user or locked or not ok or not user["is_active"]:
        just_locked = False
        if user and not locked and not ok:
            just_locked = c.repo.record_failed_login(user, c.settings.login_max_failures, c.settings.lockout_minutes)
        c.audit.record("auth.login", "failure", actor=None, ip=ip, target=body.username[:64],
                       detail={"reason": "locked" if locked else "bad_credentials", "account_locked_now": just_locked})
        raise INVALID  # same response for unknown user, wrong password, locked, disabled
    c.repo.reset_failed_logins(user["id"])
    if c.settings.email_auth_enabled and not user["email"]:
        c.audit.record("auth.login", "failure", actor=None, ip=ip, target=user["username"][:64],
                       detail={"reason": "email_missing"})
        raise AppError(403, "EMAIL_REQUIRED", "Ask an administrator to add an email address to your account.")
    if c.settings.email_auth_enabled and not user["email_verified"]:
        c.audit.record("auth.login", "failure", actor=None, ip=ip, target=user["username"][:64],
                       detail={"reason": "email_not_verified"})
        raise AppError(403, "EMAIL_NOT_VERIFIED", "Verify your email address before signing in.")
    token = new_token()
    expires = in_minutes(c.settings.session_ttl_minutes)
    c.repo.create_session(user["id"], hash_token(token), expires)
    safe = {"id": user["id"], "username": user["username"], "role": user["role"]}
    c.audit.record("auth.login", "success", actor=safe, ip=ip)
    return {"token": token, "token_type": "Bearer", "expires_at": expires, "user": safe}


@router.post("/logout")
def logout(request: Request, user=Depends(current_user)):
    c = ctx(request)
    c.repo.revoke_session(request.state.token_hash)
    c.audit.record("auth.logout", "success", actor=user, ip=client_ip(request))
    return {"status": "logged_out"}


@router.get("/me")
def me(user=Depends(current_user)):
    return user
