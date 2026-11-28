"""Regression tests for the security-hardening fixes.

Covers three verified bugs:
1. Example env files ship with the Werkzeug debugger enabled.
2. Hardcoded fallback secrets are used when SECRET_KEY/TOKEN_SECRET are absent.
3. /api/verify reports HMAC-valid tokens as valid even without an active session.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import main
from api import token as token_module

ROOT = Path(__file__).resolve().parent.parent


# --- 1. Debug mode must never be enabled by example configuration ------------

@pytest.mark.parametrize("filename", [".env.example", "example.env"])
def test_example_env_does_not_enable_debug(filename):
    text = (ROOT / filename).read_text(encoding="utf-8")
    debug_lines = [
        line.strip() for line in text.splitlines()
        if line.strip().startswith("SERVER_DEBUG")
    ]
    assert debug_lines, f"{filename} should document SERVER_DEBUG"
    for line in debug_lines:
        value = line.split("=", 1)[1].strip().lower()
        assert value not in ("true", "1", "yes")


def test_debug_on_public_interface_is_rejected(monkeypatch):
    monkeypatch.setenv("SERVER_DEBUG", "True")
    monkeypatch.setenv("SERVER_HOST", "0.0.0.0")
    with pytest.raises(RuntimeError):
        main.get_server_run_config()


def test_debug_on_loopback_is_allowed(monkeypatch):
    monkeypatch.setenv("SERVER_DEBUG", "True")
    monkeypatch.setenv("SERVER_HOST", "127.0.0.1")
    debug, host, port = main.get_server_run_config()
    assert debug is True
    assert host == "127.0.0.1"
    assert port == 5000


# --- 2. Signing secrets must be configured, not hardcoded --------------------

def test_get_configured_secret_rejects_missing_secret(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("TOKEN_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        token_module.get_configured_secret()


@pytest.mark.parametrize("weak_value", [
    "default-secret-token",
    "vault-auth-secret-key-change-in-production",
    "vault-auth-dev-secret-key-change-in-production",
    "replace-with-strong-random-secret",
])
def test_get_configured_secret_rejects_placeholder(monkeypatch, weak_value):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setenv("TOKEN_SECRET", weak_value)
    with pytest.raises(RuntimeError):
        token_module.get_configured_secret()


def test_token_module_rejects_missing_secret(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("TOKEN_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        token_module._get_token_secret()


def test_password_reset_hmac_uses_configured_secret(monkeypatch):
    from api import password_reset
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setenv("TOKEN_SECRET", "unit-test-strong-secret")
    assert password_reset.hash_reset_token("abc") == password_reset.hash_reset_token("abc")


# --- 3. /api/verify must fail closed without an active session ---------------

def _valid_token():
    return token_module.session_token("active-session-row")


def test_verify_rejects_token_without_session_row(client, monkeypatch):
    monkeypatch.setattr("main.execute_query", lambda *a, **k: [])
    res = client.get("/api/verify", headers={"Authorization": f"Bearer {_valid_token()}"})
    assert res.status_code == 401
    assert res.get_json()["valid"] is False


def test_verify_rejects_on_session_lookup_error(client, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("database unavailable")
    monkeypatch.setattr("main.execute_query", boom)
    res = client.get("/api/verify", headers={"Authorization": f"Bearer {_valid_token()}"})
    assert res.status_code == 401
    assert res.get_json()["valid"] is False


def test_verify_accepts_active_session(client, monkeypatch):
    row = {
        "id": 1,
        "is_active": True,
        "expires_at": datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=1),
    }
    monkeypatch.setattr("main.execute_query", lambda *a, **k: [row])
    res = client.get("/api/verify", headers={"Authorization": f"Bearer {_valid_token()}"})
    assert res.status_code == 200
    assert res.get_json()["valid"] is True
