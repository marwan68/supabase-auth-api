import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, TypeVar

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, SecretStr, field_validator
from supabase import Client
from supabase_auth.errors import AuthApiError, AuthError

from provider import get_supabase

router = APIRouter()
Supabase = Annotated[Client, Depends(get_supabase)]
T = TypeVar("T")


class Error(BaseModel):
    error: str


auth_errors = {
    429: {"model": Error, "description": "Supabase rate limit reached"},
    503: {"model": Error, "description": "Authentication service unavailable"},
}
credential_errors = {
    **auth_errors,
    400: {"model": Error, "description": "Missing or invalid credentials"},
    "4XX": {"model": Error, "description": "Request rejected"},
}
protected_errors = {
    **auth_errors,
    401: {"model": Error, "description": "Access token required or invalid"},
}


class Credentials(BaseModel):
    email: str = Field(examples=["reader@example.com"])
    password: SecretStr = Field(description="Use a unique test password.")

    @field_validator("email", "password")
    @classmethod
    def reject_blank(cls, value):
        text = value.get_secret_value() if isinstance(value, SecretStr) else value
        if not text.strip():
            raise ValueError("Field cannot be blank")
        return value

    def as_payload(self) -> dict[str, str]:
        return {
            "email": self.email.strip(),
            "password": self.password.get_secret_value(),
        }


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


@router.post(
    "/auth/signup",
    status_code=201,
    response_model=Profile,
    tags=["Authentication"],
    summary="Create an account",
    responses=credential_errors,
)
def signup(body: Credentials, client: Supabase):
    result = auth_call(
        lambda: client.auth.sign_up(body.as_payload()), 400, "Unable to sign up"
    )
    if not result.user:
        raise HTTPException(400, "Unable to sign up")
    return result.user


@router.post(
    "/auth/login",
    response_model=Tokens,
    tags=["Authentication"],
    summary="Log in and get tokens",
    responses={
        **credential_errors,
        401: {"model": Error, "description": "Invalid login credentials"},
    },
)
def login(body: Credentials, client: Supabase):
    result = auth_call(
        lambda: client.auth.sign_in_with_password(body.as_payload()),
        401,
        "Invalid login credentials",
    )
    if not result.session:
        raise HTTPException(401, "Invalid login credentials")
    return result.session


@router.get("/public/info", tags=["Public"], summary="Read the public welcome message")
def public_info() -> dict[str, str]:
    return {"message": "Welcome stranger! This info is public."}


@dataclass(frozen=True)
class VerifiedSession:
    user: Profile
    token: str


bearer = HTTPBearer(
    scheme_name="AccessToken",
    bearerFormat="JWT",
    description="Paste only the access_token returned by /auth/login.",
    auto_error=False,
)


def require_session(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    client: Supabase,
) -> VerifiedSession:
    # HTTPBearer handles the scheme. Reject duplicate headers and extra fields.
    if (
        len(request.headers.getlist("authorization")) != 1
        or not credentials
        or not re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", credentials.credentials)
    ):
        raise HTTPException(401, "Access token required")
    token = credentials.credentials
    result = auth_call(
        lambda: client.auth.get_user(token), 401, "Invalid or expired token"
    )
    if not result or not result.user:
        raise HTTPException(401, "Invalid or expired token")
    user = Profile.model_validate(result.user, from_attributes=True)
    return VerifiedSession(user, token)


CurrentSession = Annotated[VerifiedSession, Depends(require_session)]


@router.get(
    "/protected/profile",
    tags=["Protected"],
    summary="View your profile",
    responses=protected_errors,
)
def profile(session: CurrentSession) -> Profile:
    return session.user


@router.get(
    "/protected/dashboard",
    tags=["Protected"],
    summary="Open your dashboard",
    responses=protected_errors,
)
def dashboard(session: CurrentSession) -> dict[str, str]:
    return {"message": "Welcome to your dashboard!", "user_id": session.user.id}


@router.post(
    "/auth/logout",
    status_code=204,
    tags=["Authentication"],
    summary="Sign out of this session",
    responses=protected_errors,
)
def logout(session: CurrentSession, client: Supabase) -> Response:
    # The stateless SDK client has no stored session. Pass this caller's JWT
    # explicitly and leave their other devices signed in.
    auth_call(
        lambda: client.auth.admin.sign_out(session.token, scope="local"),
        401,
        "Invalid or expired token",
    )
    return Response(status_code=204)
