"""Exercise the HTTP contract without credentials or a network connection."""

from unittest.mock import Mock

import httpx
import pytest
from supabase_auth.errors import AuthApiError, AuthRetryableError

from main import app
from provider import get_supabase

pytestmark = pytest.mark.anyio
PROFILE = {
    "id": "test-id",
    "email": "reader@example.com",
    "created_at": "2026-01-01T00:00:00Z",
}
PROTECTED = [
    ("GET", "/protected/profile"),
    ("GET", "/protected/dashboard"),
    ("POST", "/auth/logout"),
]
HEADER = {"Authorization": "Bearer example.token.value"}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def auth(monkeypatch):
    provider = Mock()
    provider.auth.get_user.return_value.user = PROFILE
    monkeypatch.setitem(app.dependency_overrides, get_supabase, lambda: provider)
    return provider.auth


@pytest.fixture
async def client(auth):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as http:
        yield http


async def test_public(client, auth):
    response = await client.get("/public/info")
    assert response.status_code == 200
    assert response.json() == {"message": "Welcome stranger! This info is public."}
    assert not auth.mock_calls


@pytest.mark.parametrize("path", ["/auth/signup", "/auth/login"])
@pytest.mark.parametrize(
    "body",
    [
        {},
        {"email": "reader@example.com"},
        {"password": "test"},
        {"email": " ", "password": "test"},
        {"email": "a", "password": "  "},
    ],
)
async def test_missing_credentials(client, auth, path, body):
    response = await client.post(path, json=body)
    assert response.status_code == 400 and "error" in response.json()
    assert not auth.mock_calls


async def test_signup_and_login(client, auth):
    body = {"email": PROFILE["email"], "password": " test input "}
    auth.sign_up.return_value.user = {**PROFILE, "private": "hidden"}
    signup = await client.post("/auth/signup", json=body)
    assert signup.status_code == 201 and signup.json() == PROFILE
    auth.sign_up.assert_called_once_with(body)
    tokens = {"access_token": "access", "refresh_token": "refresh"}
    auth.sign_in_with_password.return_value.session = tokens
    login = await client.post("/auth/login", json=body)
    assert login.status_code == 200 and login.json() == tokens
    assert login.headers["cache-control"] == "no-store"
    auth.sign_in_with_password.assert_called_once_with(body)


async def test_wrong_password(client, auth):
    auth.sign_in_with_password.side_effect = AuthApiError(
        "private details", 400, "invalid_credentials"
    )
    result = await client.post(
        "/auth/login", json={"email": PROFILE["email"], "password": "wrong"}
    )
    assert result.status_code == 401
    assert result.json() == {"error": "Invalid login credentials"}


@pytest.mark.parametrize("method,path", PROTECTED)
@pytest.mark.parametrize(
    "value", [None, "Basic token", "Bearer", "Bearer   ", "Bearer a b", "Bearer a,b"]
)
async def test_missing_or_malformed_token(client, auth, method, path, value):
    headers = {"Authorization": value} if value else {}
    response = await client.request(method, path, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"error": "Access token required"}
    assert not auth.mock_calls


async def test_duplicate_authorization_headers(client, auth):
    response = await client.get("/protected/profile", headers=list(HEADER.items()) * 2)
    assert response.status_code == 401
    assert not auth.mock_calls


@pytest.mark.parametrize("method,path", PROTECTED)
async def test_invalid_jwt(client, auth, method, path):
    auth.get_user.side_effect = AuthApiError("invalid JWT", 403, "bad_jwt")
    response = await client.request(method, path, headers=HEADER)
    assert response.status_code == 401
    assert response.json() == {"error": "Invalid or expired token"}
    auth.get_user.assert_called_once_with("example.token.value")
    auth.admin.sign_out.assert_not_called()


async def test_valid_session(client, auth):
    profile = await client.get(
        "/protected/profile", headers={"Authorization": "bearer example.token.value"}
    )
    assert profile.status_code == 200 and profile.json() == PROFILE
    dashboard = await client.get("/protected/dashboard", headers=HEADER)
    assert dashboard.status_code == 200 and dashboard.json()["user_id"] == PROFILE["id"]
    logout = await client.post("/auth/logout", headers=HEADER)
    assert logout.status_code == 204 and logout.content == b""
    auth.admin.sign_out.assert_called_once_with("example.token.value", scope="local")
    assert auth.get_user.call_count == 3


async def test_logout_failure_is_not_success(client, auth):
    auth.admin.sign_out.side_effect = AuthRetryableError("private details", 503)
    response = await client.post("/auth/logout", headers=HEADER)
    assert response.status_code == 503 and "private details" not in response.text


async def test_swagger(client):
    assert (await client.get("/docs")).status_code == 200
    spec = (await client.get("/openapi.json")).json()
    scheme = spec["components"]["securitySchemes"]["AccessToken"]
    assert (scheme["type"], scheme["scheme"], scheme["bearerFormat"]) == (
        "http",
        "bearer",
        "JWT",
    )
    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            protected = (method.upper(), path) in PROTECTED
            assert operation.get("security", []) == (
                [{"AccessToken": []}] if protected else []
            )
            assert "422" not in operation["responses"]
