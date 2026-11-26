"""Minimal local OIDC relying party for VaultAuth SSO (port 5100).

Run:  python demo_client/app.py
It uses the demo clients seeded by seed_oidc_clients.py and exercises
authorization code + PKCE, ID token verification, UserInfo and logout.
"""

import base64
import hashlib
import json
import os
import secrets
import urllib.parse
import urllib.request
from pathlib import Path

import jwt
from flask import Flask, redirect, request, session, jsonify

app = Flask(__name__)
app.secret_key = os.getenv("DEMO_SESSION_SECRET") or secrets.token_hex(32)

ISSUER = (os.getenv("OIDC_ISSUER") or "http://127.0.0.1:5000").rstrip("/")
BASE = "http://127.0.0.1:5100"
AUTHORIZE_URL = f"{ISSUER}/api/oidc/authorize"
TOKEN_URL = f"{ISSUER}/api/oidc/token"
USERINFO_URL = f"{ISSUER}/api/oidc/userinfo"
JWKS_URL = f"{ISSUER}/api/oidc/jwks"
LOGOUT_URL = f"{ISSUER}/api/oidc/logout"

# Load generated secrets from demo_client/.env (simple KEY=VALUE parser).
ENV_FILE = Path(__file__).resolve().parent / ".env"
DEMO_CONFIG = {}
if ENV_FILE.is_file():
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            DEMO_CONFIG[key.strip()] = value.strip()

APPS = {
    "portal": ("COMPANY_PORTAL", "Company Portal"),
    "github": ("GITHUB_DEMO", "GitHub Demo"),
    "slack": ("SLACK_DEMO", "Slack Demo"),
}


def _client(app_key):
    prefix = APPS[app_key][0]
    client_id = DEMO_CONFIG.get(f"OIDC_CLIENT_ID_{prefix}", f"vault-{app_key}-demo")
    client_secret = DEMO_CONFIG.get(f"OIDC_CLIENT_SECRET_{prefix}", "")
    redirect_uri = f"{BASE}/{app_key}/callback"
    return client_id, client_secret, redirect_uri


def _pkce(verifier):
    digest = hashlib.sha256(verifier.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _http_post_json(url, data, headers=None):
    body = urllib.parse.urlencode(data).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded", **(headers or {})}
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def _verify_id_token(id_token, client_id):
    jwks_client = jwt.PyJWKClient(JWKS_URL)
    signing_key = jwks_client.get_signing_key_from_jwt(id_token)
    return jwt.decode(
        id_token, signing_key.key, algorithms=["RS256"],
        audience=client_id, issuer=ISSUER,
    )


def _render(title, body):
    return f"""<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>
<style>body{{font-family:system-ui;background:#0b0b0f;color:#f4f4f5;margin:0;padding:3rem}}
.card{{max-width:640px;margin:auto;background:#17171d;border:1px solid #2a2a33;border-radius:14px;padding:2rem}}
a{{color:#facc15}}code{{word-break:break-all;color:#a1a1aa}}button{{background:#facc15;border:0;padding:.6rem 1rem;border-radius:8px;cursor:pointer}}</style>
</head><body><div class='card'><h1>{title}</h1>{body}</div></body></html>"""


@app.route("/")
def index():
    links = "".join(
        f"<p><a href='/{key}/login'>Sign in to {name} with VaultAuth SSO</a></p>"
        for key, (_, name) in APPS.items()
    )
    return _render("VaultAuth SSO demo clients", links)


@app.route("/<app_key>/login")
def login(app_key):
    if app_key not in APPS:
        return "Unknown demo app", 404
    client_id, _, redirect_uri = _client(app_key)
    verifier = secrets.token_urlsafe(48)
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)
    session.update({"verifier": verifier, "state": state, "nonce": nonce, "app_key": app_key})
    params = urllib.parse.urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid profile email offline_access",
        "state": state,
        "nonce": nonce,
        "code_challenge": _pkce(verifier),
        "code_challenge_method": "S256",
    })
    return redirect(f"{AUTHORIZE_URL}?{params}")


@app.route("/<app_key>/callback")
def callback(app_key):
    if app_key not in APPS:
        return "Unknown demo app", 404
    if request.args.get("state") != session.get("state"):
        return _render("Login failed", "<p>Invalid state (possible CSRF).</p>"), 400
    client_id, client_secret, redirect_uri = _client(app_key)
    status, tokens = _http_post_json(TOKEN_URL, {
        "grant_type": "authorization_code",
        "code": request.args.get("code", ""),
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "client_secret": client_secret,
        "code_verifier": session.get("verifier", ""),
    })
    if status != 200 or "id_token" not in tokens:
        return _render("Token exchange failed", f"<p>{tokens}</p>"), 400

    claims = _verify_id_token(tokens["id_token"], client_id)
    req = urllib.request.Request(
        USERINFO_URL,
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=10) as response:
        userinfo = json.loads(response.read().decode("utf-8"))

    session["user"] = userinfo
    session["id_token"] = tokens["id_token"]
    session["refresh_token"] = tokens.get("refresh_token")
    session.pop("verifier", None)
    session.pop("state", None)
    session.pop("nonce", None)
    return _render(
        f"Signed in to {APPS[app_key][1]}",
        "<p>SSO login successful. Identity from VaultAuth:</p>"
        f"<pre>{json.dumps({'id_token_claims': claims, 'userinfo': userinfo}, indent=2)}</pre>"
        f"<p><a href='/{app_key}/logout'>Sign out</a></p>",
    )


@app.route("/<app_key>/logout")
def logout(app_key):
    client_id, _, _ = _client(app_key)
    params = urllib.parse.urlencode({
        "id_token_hint": session.get("id_token", ""),
        "client_id": client_id,
        "post_logout_redirect_uri": f"{BASE}/{app_key}/logged-out",
    })
    session.clear()
    return redirect(f"{LOGOUT_URL}?{params}")


@app.route("/<app_key>/logged-out")
def logged_out(app_key):
    return _render("Signed out", f"<p>You have been signed out of {APPS.get(app_key, ('','demo'))[1]}.</p><p><a href='/'>Back</a></p>")


@app.route("/<app_key>/backchannel-logout", methods=["POST"])
def backchannel_logout(app_key):
    payload = request.get_json(silent=True) or {}
    logout_token = payload.get("logout_token")
    if not logout_token:
        return jsonify({"error": "missing logout_token"}), 400
    client_id, _, _ = _client(app_key)
    claims = _verify_id_token(logout_token, client_id)
    if "http://schemas.openid.net/event/backchannel-logout" not in claims.get("events", {}):
        return jsonify({"error": "invalid logout token"}), 400
    session.clear()
    return jsonify({"success": True}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5100, debug=True)
