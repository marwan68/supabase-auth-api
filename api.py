import re
from collections.abc import Callable
from datetime import datetime
from typing import Annotated, TypeVar

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, SecretStr, field_validator
from supabase import Client
from supabase_auth.errors import AuthApiError, AuthError

from provider import get_supabase

router = APIRouter()
Supabase = Annotated[Client, Depends(get_supabase)]
T = TypeVar("T")


class Credentials(BaseModel):
    email: str
    password: SecretStr

    @field_validator("email", "password")
    @classmethod
    def reject_blank(cls, value):
        text = value.get_secret_value() if isinstance(value, SecretStr) else value
        if not text.strip():
            raise ValueError("Field cannot be blank")
        return value

    def as_payload(self) -> dict[str, str]:
        return {"email": self.email.strip(), "password": self.password.get_secret_value()}


class Profile(BaseModel):
    id: str
    email: str
    created_at: datetime


class Tokens(BaseModel):
    access_token: str
    refresh_token: str


def auth_call(operation: Callable[[], T], status: int, error: str) -> T:
    """Keep provider diagnostics private and distinguish outages from bad input."""
    try:
        return operation()
    except AuthApiError as exc:
        if exc.status == 429:
            raise HTTPException(429, "Too many requests") from None
        if 400 <= exc.status < 500:
            raise HTTPException(status, error) from None
        raise HTTPException(503, "Authentication service unavailable") from None
    except AuthError:
        raise HTTPException(503, "Authentication service unavailable") from None


@router.post("/auth/signup", status_code=201, response_model=Profile)
def signup(body: Credentials, client: Supabase):
    result = auth_call(
        lambda: client.auth.sign_up(body.as_payload()), 400, "Unable to sign up"
    )
    if not result.user:
        raise HTTPException(400, "Unable to sign up")
    return result.user


@router.post("/auth/login", response_model=Tokens)
def login(body: Credentials, client: Supabase):
    result = auth_call(
        lambda: client.auth.sign_in_with_password(body.as_payload()),
        401,
        "Invalid login credentials",
    )
    if not result.session:
        raise HTTPException(401, "Invalid login credentials")
    return result.session


@router.get("/public/info")
def public_info():
    return {"message": "Welcome stranger! This info is public."}


@router.get("/protected/profile", response_model=Profile)
def profile(request: Request, client: Supabase):
    headers = request.headers.getlist("authorization")
    match = re.fullmatch(r"Bearer +([a-zA-Z0-9._~+/-]+=*)", headers[0], re.I) if len(headers) == 1 else None
    if not match:
        raise HTTPException(401, "Access token required", headers={"WWW-Authenticate": "Bearer"})
    token = match.group(1)
    result = auth_call(
        lambda: client.auth.get_user(token), 401, "Invalid or expired token"
    )
    if not result or not result.user:
        raise HTTPException(401, "Invalid or expired token")
    return result.user
