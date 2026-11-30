"""Input schemas. Unknown fields are rejected; everything is length/range bounded."""
import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .security import password_ok

PATH_RE = re.compile(r"^/[A-Za-z0-9\-._~%/]*$")
LABEL_RE = re.compile(r"^[A-Za-z0-9 _\-.]{1,64}$")
USER_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
Role = Literal["admin", "operator", "viewer"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class EmailRequest(Strict):
    email: str = Field(min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def _email(cls, value):
        if not EMAIL_RE.fullmatch(value):
            raise ValueError("enter a valid email address")
        return value.lower()


class RegisterRequest(EmailRequest):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(max_length=256)

    @field_validator("username")
    @classmethod
    def _username(cls, value):
        if not USER_RE.fullmatch(value):
            raise ValueError("3-32 chars: letters, digits, _ - .")
        return value

    @field_validator("password")
    @classmethod
    def _password(cls, value):
        if not password_ok(value):
            raise ValueError("password must be 10+ chars with letters and digits")
        return value


class ResendVerificationRequest(Strict):
    username: str = Field(min_length=3, max_length=32)


class VerifyTokenRequest(Strict):
    token: str = Field(min_length=20, max_length=256)


class ResetPasswordRequest(VerifyTokenRequest):
    password: str = Field(max_length=256)

    @field_validator("password")
    @classmethod
    def _password(cls, value):
        if not password_ok(value):
            raise ValueError("password must be 10+ chars with letters and digits")
        return value


class TrafficEvent(Strict):
    offset_ms: int = Field(ge=0, le=3_600_000)
    source_ip: str = Field(max_length=45)
    path: str = Field(max_length=200)
    method: Literal["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"]
    status: int = Field(default=200, ge=100, le=599)

    @field_validator("source_ip")
    @classmethod
    def _ip(cls, v):
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("must be a valid IP address")
        # Scope boundary: synthetic traffic only (private / loopback / documentation ranges).
        if not ip.is_private:
            raise ValueError("only private or documentation address ranges are allowed")
        return str(ip)

    @field_validator("path")
    @classmethod
    def _path(cls, v):
        if not PATH_RE.match(v):
            raise ValueError("invalid path characters")
        return v


class TrafficSubmission(Strict):
    scenario_label: str
    events: list[TrafficEvent] = Field(min_length=1, max_length=5000)

    @field_validator("scenario_label")
    @classmethod
    def _label(cls, v):
        if not LABEL_RE.match(v):
            raise ValueError("1-64 chars: letters, digits, space, _ - .")
        return v


class ConfigParams(Strict):
    window_seconds: int = Field(ge=1, le=60)
    rps_suspicious: int = Field(ge=1, le=1_000_000)
    rps_attack: int = Field(ge=1, le=1_000_000)
    per_source_rps_limit: int = Field(ge=1, le=1_000_000)
    min_events: int = Field(ge=1, le=10_000)

    @model_validator(mode="after")
    def _order(self):
        if self.rps_suspicious >= self.rps_attack:
            raise ValueError("rps_suspicious must be lower than rps_attack")
        return self


DEFAULT_CONFIG = ConfigParams(window_seconds=5, rps_suspicious=50, rps_attack=150, per_source_rps_limit=30, min_events=20)


class ConfigUpdate(Strict):
    params: ConfigParams
    reason: str = Field(min_length=3, max_length=200)
    confirm: bool = False


class UserCreate(Strict):
    username: str
    password: str = Field(max_length=256)
    email: str | None = Field(default=None, max_length=254)
    role: Role

    @field_validator("username")
    @classmethod
    def _u(cls, v):
        if not USER_RE.match(v):
            raise ValueError("3-32 chars: letters, digits, _ - .")
        return v

    @field_validator("password")
    @classmethod
    def _p(cls, v):
        if not password_ok(v):
            raise ValueError("password must be 10+ chars with letters and digits")
        return v

    @field_validator("email")
    @classmethod
    def _email(cls, value):
        if value is not None and not EMAIL_RE.fullmatch(value):
            raise ValueError("enter a valid email address")
        return value.lower() if value is not None else None


class UserPatch(Strict):
    is_active: bool | None = None
    email: str | None = Field(default=None, max_length=254)

    @field_validator("email")
    @classmethod
    def _email(cls, value):
        if value is not None and not EMAIL_RE.fullmatch(value):
            raise ValueError("enter a valid email address")
        return value.lower() if value is not None else None
