from fastapi import APIRouter, Depends, Request

from ..deps import client_ip, ctx, current_user, limit
from ..errors import AppError
from ..schemas import LoginRequest
from ..security import DUMMY_HASH, hash_token, in_minutes, new_token, now_iso, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])
INVALID = AppError(401, "INVALID_CREDENTIALS", "Invalid username or password.")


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
