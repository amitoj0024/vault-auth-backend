"""Integration tests for the VaultAuth OIDC provider.

Each test seeds a uniquely named demo client in the live database and removes it
(including its codes/tokens/sessions) on teardown.
"""

import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

import pytest

from main import app
from api import oidc_service as oidc
from api import auth_middleware

TEST_UID = 987651


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def fake_user(monkeypatch):
    """Provide a stable fake user record without touching the users table."""
    user = {
        "uid": TEST_UID, "username": "oidc_test_user", "email": "oidc_test@example.com",
        "full_name": "OIDC Test User", "role": "user", "is_active": True,
    }
    monkeypatch.setattr(oidc, "get_user_record", lambda uid: dict(user))
    monkeypatch.setattr(auth_middleware, "resolve_user_from_token", lambda token: dict(user))
    monkeypatch.setattr("main.resolve_user_from_token", lambda token: dict(user))
    return user


@pytest.fixture
def oidc_client():
    suffix = secrets.token_hex(6)
    app_key = f"test_{suffix}"
    spec = {
        "app_key": app_key,
        "app_name": "OIDC Test App",
        "client_id": f"vault-test-{suffix}",
        "redirect_uris": f"http://127.0.0.1:5100/test/callback",
        "post_logout_redirect_uris": "http://127.0.0.1:5100/test/logged-out",
        "backchannel_logout_uri": None,
        "token_endpoint_auth_method": "client_secret_post",
        "scopes": "openid profile email offline_access",
        "require_pkce": True,
    }
    created, secret = oidc.register_client(spec)
    assert created is not None, secret
    yield created, secret
    oidc.delete_client(app_key)


def _pkce(verifier):
    digest = hashlib.sha256(verifier.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _authorize(client, oidc_client, verifier, state="state-123", nonce="nonce-123"):
    registered, _ = oidc_client
    response = client.get(
        "/api/oidc/authorize",
        query_string={
            "client_id": registered["client_id"],
            "redirect_uri": registered["redirect_uris"],
            "response_type": "code",
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": nonce,
            "code_challenge": _pkce(verifier),
            "code_challenge_method": "S256",
        },
        headers={"Authorization": "Bearer portal-session-token"},
    )
    assert response.status_code == 302
    params = parse_qs(urlparse(response.headers["Location"]).query)
    assert params["state"] == [state]
    return params["code"][0]


def _token_request(client, oidc_client, code, verifier, **extra):
    registered, secret = oidc_client
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": registered["redirect_uris"],
        "client_id": registered["client_id"],
        "client_secret": secret,
        "code_verifier": verifier,
    }
    data.update(extra)
    return client.post("/api/oidc/token", data=data)


def test_discovery_and_jwks(client):
    res = client.get("/.well-known/openid-configuration")
    assert res.status_code == 200
    doc = res.get_json()
    assert doc["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert doc["code_challenge_methods_supported"] == ["S256"]
    assert doc["id_token_signing_alg_values_supported"] == ["RS256"]

    jwks = client.get("/api/oidc/jwks")
    assert jwks.status_code == 200
    keys = jwks.get_json()["keys"]
    assert len(keys) == 1 and keys[0]["kty"] == "RSA" and keys[0]["alg"] == "RS256"


def test_authorize_requires_portal_session(client, oidc_client):
    registered, _ = oidc_client
    res = client.get("/api/oidc/authorize", query_string={
        "client_id": registered["client_id"],
        "redirect_uri": registered["redirect_uris"],
        "response_type": "code",
        "scope": "openid",
        "code_challenge": _pkce("verifier"),
        "code_challenge_method": "S256",
    })
    assert res.status_code == 401
    assert res.get_json()["error"] == "login_required"


def test_authorize_rejects_unregistered_redirect(client, oidc_client):
    registered, _ = oidc_client
    res = client.get("/api/oidc/authorize", query_string={
        "client_id": registered["client_id"],
        "redirect_uri": "http://evil.example/callback",
        "response_type": "code",
        "scope": "openid",
        "code_challenge": _pkce("verifier"),
        "code_challenge_method": "S256",
    }, headers={"Authorization": "Bearer portal-session-token"})
    assert res.status_code == 400
    assert res.get_json()["error"] == "invalid_request"
    assert not res.headers.get("Location")


def test_authorize_requires_pkce(client, oidc_client):
    registered, _ = oidc_client
    res = client.get("/api/oidc/authorize", query_string={
        "client_id": registered["client_id"],
        "redirect_uri": registered["redirect_uris"],
        "response_type": "code",
        "scope": "openid",
    }, headers={"Authorization": "Bearer portal-session-token"})
    assert res.status_code == 302  # OIDC errors are redirected to the validated RP
    params = parse_qs(urlparse(res.headers["Location"]).query)
    assert params["error"] == ["invalid_request"]
    assert "code_challenge" in params["error_description"][0]


def test_code_exchange_id_token_userinfo_refresh_and_reuse(client, oidc_client, fake_user, monkeypatch):
    monkeypatch.setattr(oidc, "perform_backchannel_logout", lambda uid, client_id=None: [])
    registered, _ = oidc_client
    verifier = secrets.token_urlsafe(48)
    code = _authorize(client, oidc_client, verifier)

    res = _token_request(client, oidc_client, code, verifier)
    assert res.status_code == 200, res.get_json()
    tokens = res.get_json()
    claims = oidc.decode_id_token(tokens["id_token"], audience=registered["client_id"])
    assert claims["sub"] == str(TEST_UID)
    assert claims["nonce"] == "nonce-123"
    assert claims["email"] == "oidc_test@example.com"
    assert claims["preferred_username"] == "oidc_test_user"

    # Code is single use.
    replay = _token_request(client, oidc_client, code, verifier)
    assert replay.status_code == 400 and replay.get_json()["error"] == "invalid_grant"

    # Access token works for UserInfo.
    userinfo = client.get("/api/oidc/userinfo", headers={
        "Authorization": f"Bearer {tokens['access_token']}"
    })
    assert userinfo.status_code == 200
    assert userinfo.get_json()["sub"] == str(TEST_UID)
    assert userinfo.get_json()["role"] == "user"

    # Refresh token rotates and old token reuse is rejected.
    refreshed = client.post("/api/oidc/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": registered["client_id"],
        "client_secret": oidc_client[1],
    })
    assert refreshed.status_code == 200, refreshed.get_json()
    new_tokens = refreshed.get_json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]
    reuse = client.post("/api/oidc/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": registered["client_id"],
        "client_secret": oidc_client[1],
    })
    assert reuse.status_code == 400 and reuse.get_json()["error"] == "invalid_grant"

    # Logout revokes all tokens for the client.
    logout = client.get("/api/oidc/logout", query_string={
        "id_token_hint": tokens["id_token"],
        "client_id": registered["client_id"],
    })
    assert logout.status_code == 200
    revoked = client.get("/api/oidc/userinfo", headers={
        "Authorization": f"Bearer {new_tokens['access_token']}"
    })
    assert revoked.status_code == 401


def test_token_requires_valid_client_secret(client, oidc_client, fake_user):
    registered, _ = oidc_client
    verifier = secrets.token_urlsafe(48)
    code = _authorize(client, oidc_client, verifier)
    res = _token_request(client, oidc_client, code, verifier, client_secret="wrong-secret")
    assert res.status_code == 401
    assert res.get_json()["error"] == "invalid_client"


def test_pkce_wrong_verifier_rejected(client, oidc_client, fake_user):
    verifier = secrets.token_urlsafe(48)
    code = _authorize(client, oidc_client, verifier)
    res = _token_request(client, oidc_client, code, "an-entirely-different-verifier-value")
    assert res.status_code == 400
    assert res.get_json()["error"] == "invalid_grant"


def test_revoke_app_session_revokes_tokens(client, oidc_client, fake_user):
    verifier = secrets.token_urlsafe(48)
    code = _authorize(client, oidc_client, verifier)
    tokens = _token_request(client, oidc_client, code, verifier).get_json()
    sessions = client.get("/api/oidc/sessions", headers={
        "Authorization": "Bearer portal-session-token"
    }).get_json()
    session_id = next(s["client_session_id"] for s in sessions
                      if s["app_key"] == oidc_client[0]["app_key"])
    response = client.delete(f"/api/oidc/sessions/{session_id}", headers={
        "Authorization": "Bearer portal-session-token"
    })
    assert response.status_code == 200
    assert response.get_json()["success"] is True
    revoked = client.get("/api/oidc/userinfo", headers={
        "Authorization": f"Bearer {tokens['access_token']}"
    })
    assert revoked.status_code == 401


def test_userinfo_rejects_invalid_access_token(client):
    res = client.get("/api/oidc/userinfo", headers={"Authorization": "Bearer not-a-token"})
    assert res.status_code == 401
    assert res.get_json()["error"] == "invalid_token"


def test_admin_revoke_user_app_sessions_scopes_to_user_and_app(monkeypatch):
    """Per-user revoke must not flip the client's global is_active flag."""
    queries = []

    def fake_query(sql, params=None):
        queries.append((" ".join(sql.split()), params))
        if "SELECT client_id FROM oidc_clients" in sql:
            return [{"client_id": "client-1"}]
        if "UPDATE app_sessions" in sql:
            return [{"client_session_id": "sess-1"}]
        return []

    monkeypatch.setattr(oidc, "execute_query", fake_query)
    monkeypatch.setattr(oidc, "log_security_event", lambda *args, **kwargs: None)

    assert oidc.admin_revoke_user_app_sessions("app-1", 42) == 1
    assert not any("is_active" in sql for sql, _ in queries)
    assert any(
        "UPDATE app_sessions" in sql and params == (42, "app-1")
        for sql, params in queries
    )
    assert any(
        "oidc_access_tokens" in sql and params == (42, "client-1")
        for sql, params in queries
    )
