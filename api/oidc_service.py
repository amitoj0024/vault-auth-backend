"""OpenID Connect Provider service for VaultAuth SSO.

Implements the server side of the authorization-code flow (with PKCE),
opaque access/refresh tokens, signed ID tokens, userinfo, discovery/JWKS
and OIDC back-channel logout.

All codes and tokens are stored in PostgreSQL as SHA-256 hashes only.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from api.db import execute_query
from api.security import log_security_event
from api.utils import safe_print

_SCOPES = ("openid", "profile", "email", "offline_access")
_GRANT_TYPES = ("authorization_code", "refresh_token")
_RESPONSE_TYPES = ("code",)

_key_cache = {}


# ─── Small helpers ─────────────────────────────────────────────────────────────

def _rows(result):
    """Normalize execute_query results into a list of dict-like rows."""
    if isinstance(result, list):
        return result
    return []


def _now():
    """Naive UTC datetime matching Postgres NOW() storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse_dt(value):
    if isinstance(value, datetime):
        return value.replace(tzinfo=None) if value.tzinfo else value
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            return parsed.replace(tzinfo=None) if parsed.tzinfo else parsed
        except ValueError:
            return None
    return None


def _hash(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _new_token(nbytes=32):
    return secrets.token_urlsafe(nbytes)


def _ttl(name, default):
    try:
        return int(os.getenv(name, str(default)) or default)
    except (TypeError, ValueError):
        return default


def _issuer():
    return (os.getenv("OIDC_ISSUER") or "http://127.0.0.1:5000").rstrip("/")


# ─── Signing keys (RS256) ──────────────────────────────────────────────────────

def _pem_from_env(name):
    raw = os.getenv(name)
    if not raw:
        return None
    return raw.replace("\\n", "\n").strip()


def _read_pem_path(name, default):
    path = Path(os.getenv(name) or default).expanduser()
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8")
    except OSError as e:
        safe_print(f"[OIDC] Could not read {name}: {e}")
    return None


def _load_keys():
    """Load (or generate for local dev) the RS256 signing key pair."""
    if "private" in _key_cache:
        return _key_cache["private"], _key_cache["public"], _key_cache["kid"]

    private_pem = _pem_from_env("OIDC_JWT_PRIVATE_KEY") or _read_pem_path(
        "OIDC_JWT_PRIVATE_KEY_PATH", "oidc_keys/private.pem"
    )
    public_pem = _pem_from_env("OIDC_JWT_PUBLIC_KEY") or _read_pem_path(
        "OIDC_JWT_PUBLIC_KEY_PATH", "oidc_keys/public.pem"
    )

    if private_pem and not public_pem:
        public_pem = serialization.load_pem_private_key(
            private_pem.encode("utf-8"), password=None
        ).public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    if not private_pem:
        # Development/test fallback: ephemeral key pair, valid for this process only.
        # Production deployments should set OIDC_JWT_PRIVATE_KEY / _PUBLIC_KEY.
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        safe_print("[OIDC] Ephemeral RS256 key generated (set OIDC_JWT_* for stable keys)")

    private_key = serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)
    public_key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
    kid = hashlib.sha256(
        public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).hexdigest()[:16]

    _key_cache.update(private=private_key, public=public_key, kid=kid)
    return private_key, public_key, kid


def jwks_document():
    """Return the public JWKS for ID token verification by clients."""
    _, public_key, kid = _load_keys()
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return {"keys": [jwk]}


def sign_id_token(claims, kid=None):
    """Sign an ID token with RS256 and the configured key id."""
    private_key, _, key_id = _load_keys()
    return jwt.encode(
        claims, private_key, algorithm="RS256",
        headers={"kid": kid or key_id, "typ": "JWT"},
    )


def decode_id_token(token, audience=None):
    """Verify an ID token signature (used by logout / demo client helpers)."""
    _, public_key, _ = _load_keys()
    options = {"verify_aud": audience is not None}
    return jwt.decode(token, public_key, algorithms=["RS256"], audience=audience, options=options)


def discovery_document():
    """OIDC discovery metadata."""
    base = _issuer()
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/api/oidc/authorize",
        "token_endpoint": f"{base}/api/oidc/token",
        "userinfo_endpoint": f"{base}/api/oidc/userinfo",
        "jwks_uri": f"{base}/api/oidc/jwks",
        "end_session_endpoint": f"{base}/api/oidc/logout",
        "response_types_supported": list(_RESPONSE_TYPES),
        "grant_types_supported": list(_GRANT_TYPES),
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": list(_SCOPES),
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce",
                             "email", "email_verified", "name", "preferred_username", "role"],
        "claims_parameter_supported": False,
        "request_parameter_supported": False,
    }


# ─── Schema ────────────────────────────────────────────────────────────────────

def init_oidc_db():
    """Create OIDC provider tables (idempotent)."""
    statements = [
        """
        CREATE TABLE IF NOT EXISTS oidc_clients (
            app_key VARCHAR(50) PRIMARY KEY,
            app_name VARCHAR(100) NOT NULL,
            app_desc VARCHAR(255) NOT NULL DEFAULT '',
            logo_char VARCHAR(5) NOT NULL DEFAULT '',
            logo_bg VARCHAR(20) NOT NULL DEFAULT '#2563eb',
            client_id VARCHAR(128) NOT NULL UNIQUE,
            client_secret_hash VARCHAR(128) NOT NULL,
            redirect_uris TEXT NOT NULL,
            post_logout_redirect_uris TEXT NOT NULL DEFAULT '',
            backchannel_logout_uri TEXT,
            backchannel_logout_session_required BOOLEAN NOT NULL DEFAULT TRUE,
            grant_types TEXT NOT NULL DEFAULT 'authorization_code refresh_token',
            response_types TEXT NOT NULL DEFAULT 'code',
            token_endpoint_auth_method VARCHAR(40) NOT NULL DEFAULT 'client_secret_basic',
            scopes TEXT NOT NULL DEFAULT 'openid profile email',
            require_pkce BOOLEAN NOT NULL DEFAULT TRUE,
            is_active BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMP NOT NULL DEFAULT NOW()
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS oidc_auth_codes (
            code_hash VARCHAR(64) PRIMARY KEY,
            uid INT NOT NULL,
            app_key VARCHAR(50) NOT NULL,
            client_id VARCHAR(128) NOT NULL,
            redirect_uri TEXT NOT NULL,
            nonce VARCHAR(255),
            scope TEXT NOT NULL,
            code_challenge VARCHAR(128),
            code_challenge_method VARCHAR(10),
            device_name VARCHAR(100) DEFAULT 'Web Device',
            device_type VARCHAR(50) DEFAULT 'desktop',
            browser VARCHAR(50) DEFAULT 'Web Browser',
            os VARCHAR(50) DEFAULT 'Unknown',
            ip_address VARCHAR(50) DEFAULT '127.0.0.1',
            location VARCHAR(100) DEFAULT 'Bengaluru, India',
            expires_at TIMESTAMP NOT NULL,
            used BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMP NOT NULL DEFAULT NOW()
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS oidc_access_tokens (
            token_hash VARCHAR(64) PRIMARY KEY,
            uid INT NOT NULL,
            app_key VARCHAR(50) NOT NULL,
            client_id VARCHAR(128) NOT NULL,
            scope TEXT NOT NULL,
            client_session_id VARCHAR(128),
            expires_at TIMESTAMP NOT NULL,
            revoked BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMP NOT NULL DEFAULT NOW()
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
            token_hash VARCHAR(64) PRIMARY KEY,
            uid INT NOT NULL,
            app_key VARCHAR(50) NOT NULL,
            client_id VARCHAR(128) NOT NULL,
            scope TEXT NOT NULL,
            access_token_hash VARCHAR(64),
            rotated_to_hash VARCHAR(64),
            expires_at TIMESTAMP NOT NULL,
            revoked BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMP NOT NULL DEFAULT NOW()
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS app_sessions (
            id SERIAL PRIMARY KEY,
            uid INT NOT NULL,
            app_key VARCHAR(50) NOT NULL,
            client_session_id VARCHAR(128) NOT NULL UNIQUE,
            session_token_hash VARCHAR(64) NOT NULL,
            refresh_token_hash VARCHAR(64),
            device_name VARCHAR(100) NOT NULL DEFAULT 'Web Device',
            device_type VARCHAR(50) NOT NULL DEFAULT 'desktop',
            browser VARCHAR(50) NOT NULL DEFAULT 'Web Browser',
            os VARCHAR(50) NOT NULL DEFAULT 'Unknown',
            ip_address VARCHAR(50) NOT NULL DEFAULT '127.0.0.1',
            location VARCHAR(100) NOT NULL DEFAULT 'Bengaluru, India',
            status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
            created_at TIMESTAMP NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMP NOT NULL,
            revoked_at TIMESTAMP,
            last_used_at TIMESTAMP NOT NULL DEFAULT NOW()
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_oidc_codes_user ON oidc_auth_codes(uid)",
        "CREATE INDEX IF NOT EXISTS idx_oidc_access_user ON oidc_access_tokens(uid)",
        "CREATE INDEX IF NOT EXISTS idx_oidc_refresh_user ON oidc_refresh_tokens(uid)",
        "CREATE INDEX IF NOT EXISTS idx_app_sessions_uid_app ON app_sessions(uid, app_key)",
        "CREATE INDEX IF NOT EXISTS idx_app_sessions_refresh ON app_sessions(refresh_token_hash)",
    ]
    try:
        for statement in statements:
            result = execute_query(statement)
            if isinstance(result, str) and result.startswith("Error:"):
                raise RuntimeError(result)
        return True
    except Exception as e:
        safe_print(f"[OIDC] Schema init error: {e}")
        return False


# ─── Client registry ───────────────────────────────────────────────────────────

def _client_from_row(row):
    if not row:
        return None
    return {
        "app_key": row["app_key"],
        "app_name": row["app_name"],
        "app_desc": row.get("app_desc") or "",
        "logo_char": row.get("logo_char") or "",
        "logo_bg": row.get("logo_bg") or "#2563eb",
        "client_id": row["client_id"],
        "client_secret_hash": row["client_secret_hash"],
        "redirect_uris": row.get("redirect_uris") or "",
        "post_logout_redirect_uris": row.get("post_logout_redirect_uris") or "",
        "backchannel_logout_uri": row.get("backchannel_logout_uri"),
        "backchannel_logout_session_required": bool(row.get("backchannel_logout_session_required", True)),
        "grant_types": row.get("grant_types") or "authorization_code refresh_token",
        "response_types": row.get("response_types") or "code",
        "token_endpoint_auth_method": row.get("token_endpoint_auth_method") or "client_secret_basic",
        "scopes": row.get("scopes") or "openid profile email",
        "require_pkce": bool(row.get("require_pkce", True)),
        "is_active": bool(row.get("is_active", True)),
        "created_at": row.get("created_at"),
    }


def get_client(client_id=None, app_key=None):
    """Look up an OIDC client by client_id or app_key."""
    if not client_id and not app_key:
        return None
    try:
        if client_id:
            rows = _rows(execute_query("SELECT * FROM oidc_clients WHERE client_id = %s", (client_id,)))
        else:
            rows = _rows(execute_query("SELECT * FROM oidc_clients WHERE app_key = %s", (app_key,)))
        return _client_from_row(rows[0]) if rows else None
    except Exception as e:
        safe_print(f"[OIDC] Client lookup error: {e}")
        return None


def list_clients():
    """Return public metadata for all registered clients (secrets never included)."""
    try:
        rows = _rows(execute_query("SELECT * FROM oidc_clients ORDER BY app_key"))
    except Exception as e:
        safe_print(f"[OIDC] Client list error: {e}")
        return []
    result = []
    for row in rows:
        client = _client_from_row(row)
        client.pop("client_secret_hash", None)
        client["has_backchannel_logout"] = bool(client["backchannel_logout_uri"])
        result.append(client)
    return result


def _uri_list(value):
    return [u.strip() for u in str(value or "").replace("\n", ",").split(",") if u.strip()]


def validate_redirect_uri(client, uri):
    """Exact string match against the client's registered redirect URIs."""
    return bool(uri) and uri in _uri_list(client.get("redirect_uris"))


def validate_post_logout_redirect_uri(client, uri):
    return bool(uri) and uri in _uri_list(client.get("post_logout_redirect_uris"))


def generate_client_secret():
    return _new_token(36)


def register_client(data):
    """Create a client; returns (public_client, plaintext_secret)."""
    app_key = str(data.get("app_key") or "").strip().lower()
    client_id = str(data.get("client_id") or "").strip()
    if not app_key or not client_id:
        return None, "app_key and client_id are required"
    redirect_uris = data.get("redirect_uris")
    if isinstance(redirect_uris, list):
        redirect_uris = "\n".join(redirect_uris)
    redirect_uris = str(redirect_uris or "").strip()
    if not redirect_uris:
        return None, "At least one redirect_uri is required"

    secret = str(data.get("client_secret") or generate_client_secret())
    try:
        execute_query(
            """INSERT INTO oidc_clients (
                app_key, app_name, app_desc, logo_char, logo_bg, client_id, client_secret_hash,
                redirect_uris, post_logout_redirect_uris, backchannel_logout_uri,
                backchannel_logout_session_required, grant_types, response_types,
                token_endpoint_auth_method, scopes, require_pkce, is_active
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                app_key,
                str(data.get("app_name") or app_key)[:100],
                str(data.get("app_desc") or "")[:255],
                str(data.get("logo_char") or app_key[:1].upper())[:5],
                str(data.get("logo_bg") or "#2563eb")[:20],
                client_id,
                _hash(secret),
                redirect_uris,
                str(data.get("post_logout_redirect_uris") or "")[:2000],
                data.get("backchannel_logout_uri") or None,
                bool(data.get("backchannel_logout_session_required", True)),
                str(data.get("grant_types") or "authorization_code refresh_token"),
                str(data.get("response_types") or "code"),
                str(data.get("token_endpoint_auth_method") or "client_secret_basic"),
                str(data.get("scopes") or "openid profile email"),
                bool(data.get("require_pkce", True)),
                bool(data.get("is_active", True)),
            ),
        )
    except Exception as e:
        safe_print(f"[OIDC] Client registration error: {e}")
        return None, f"Could not register client: {e}"

    client = get_client(client_id=client_id)
    client.pop("client_secret_hash", None) if client else None
    log_security_event("OIDC_CLIENT_REGISTERED", details=f"app_key={app_key}")
    return client, secret


def update_client(app_key, data):
    """Update mutable client fields. Returns (client|None, error|None)."""
    client = get_client(app_key=app_key)
    if not client:
        return None, "Client not found"
    allowed = {
        "app_name", "app_desc", "logo_char", "logo_bg", "redirect_uris",
        "post_logout_redirect_uris", "backchannel_logout_uri",
        "backchannel_logout_session_required", "grant_types", "response_types",
        "token_endpoint_auth_method", "scopes", "require_pkce", "is_active",
    }
    updates = {k: v for k, v in data.items() if k in allowed}
    if not updates:
        return client, None
    if "redirect_uris" in updates and isinstance(updates["redirect_uris"], list):
        updates["redirect_uris"] = "\n".join(updates["redirect_uris"])
    try:
        set_sql = ", ".join(f"{column} = %s" for column in updates)
        execute_query(
            f"UPDATE oidc_clients SET {set_sql} WHERE app_key = %s",
            tuple(updates.values()) + (app_key,),
        )
    except Exception as e:
        safe_print(f"[OIDC] Client update error: {e}")
        return None, f"Could not update client: {e}"
    return get_client(app_key=app_key), None


def rotate_client_secret(app_key):
    """Rotate a client secret; returns (plaintext_secret, error)."""
    client = get_client(app_key=app_key)
    if not client:
        return None, "Client not found"
    secret = generate_client_secret()
    try:
        execute_query(
            "UPDATE oidc_clients SET client_secret_hash = %s WHERE app_key = %s",
            (_hash(secret), app_key),
        )
    except Exception as e:
        safe_print(f"[OIDC] Secret rotation error: {e}")
        return None, f"Could not rotate secret: {e}"
    log_security_event("OIDC_CLIENT_SECRET_ROTATED", details=f"app_key={app_key}")
    return secret, None


def delete_client(app_key):
    """Delete a client and cascade its tokens/sessions. Returns success bool."""
    try:
        for table in ("oidc_auth_codes", "oidc_access_tokens", "oidc_refresh_tokens", "app_sessions"):
            execute_query(f"DELETE FROM {table} WHERE app_key = %s", (app_key,))
        result = execute_query("DELETE FROM oidc_clients WHERE app_key = %s", (app_key,))
        return not (isinstance(result, str) and result.startswith("Error:"))
    except Exception as e:
        safe_print(f"[OIDC] Client delete error: {e}")
        return False


def authenticate_client(client, client_secret=None, authorization_header=None):
    """Validate client credentials. Returns (bool, error)."""
    method = client.get("token_endpoint_auth_method")
    if method == "none":
        return True, None
    supplied = client_secret
    if authorization_header and authorization_header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(authorization_header.split(None, 1)[1]).decode("utf-8")
            basic_id, supplied = decoded.split(":", 1)
            if basic_id != client["client_id"]:
                return False, "invalid_client"
        except Exception:
            return False, "invalid_client"
    if not supplied:
        return False, "invalid_client"
    if not hmac.compare_digest(_hash(supplied), client["client_secret_hash"]):
        return False, "invalid_client"
    return True, None


# ─── Authorization codes ───────────────────────────────────────────────────────

def create_authorization_code(uid, client, redirect_uri, scope, nonce=None,
                              code_challenge=None, code_challenge_method=None,
                              device=None, client_ip=None):
    """Create a single-use authorization code; returns the raw code."""
    code = _new_token(36)
    device = device or {}
    expires = _now() + timedelta(seconds=_ttl("OIDC_CODE_TTL", 60))
    execute_query(
        """INSERT INTO oidc_auth_codes (
            code_hash, uid, app_key, client_id, redirect_uri, nonce, scope,
            code_challenge, code_challenge_method, device_name, device_type, browser,
            os, ip_address, location, expires_at
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            _hash(code), uid, client["app_key"], client["client_id"], redirect_uri,
            nonce, scope, code_challenge, code_challenge_method,
            device.get("device_name", "Web Device"), device.get("device_type", "desktop"),
            device.get("browser", "Web Browser"), device.get("os", "Unknown"),
            client_ip or device.get("ip_address", "127.0.0.1"),
            device.get("location", "Bengaluru, India"), expires,
        ),
    )
    log_security_event("OIDC_CODE_ISSUED", uid=uid, ip=client_ip,
                       details=f"client_id={client['client_id']}")
    return code


def consume_authorization_code(code, client_id, redirect_uri, code_verifier=None):
    """Atomically consume a code. Returns (record, error)."""
    if not code:
        return None, "invalid_grant"
    record = _rows(execute_query(
        """UPDATE oidc_auth_codes SET used = TRUE
           WHERE code_hash = %s AND used = FALSE AND expires_at >= %s
           RETURNING uid, app_key, client_id, redirect_uri, nonce, scope,
                     code_challenge, code_challenge_method, device_name, device_type,
                     browser, os, ip_address, location""",
        (_hash(code), _now()),
    ))
    if not record:
        return None, "invalid_grant"
    row = record[0]
    if row["client_id"] != client_id or row["redirect_uri"] != redirect_uri:
        return None, "invalid_grant"

    challenge = row.get("code_challenge")
    if challenge:
        if not code_verifier:
            return None, "invalid_grant"
        computed = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode("utf-8")).digest()
        ).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(computed, challenge):
            return None, "invalid_grant"
    return dict(row), None


def verify_pkce_challenge(code_verifier, challenge):
    if not code_verifier or not challenge:
        return False
    computed = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("utf-8")).digest()
    ).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, challenge)


# ─── Users / claims ────────────────────────────────────────────────────────────

def get_user_record(uid):
    rows = _rows(execute_query(
        "SELECT uid, username, email, full_name, role, is_active FROM users WHERE uid = %s",
        (uid,),
    ))
    if not rows or rows[0].get("is_active") is False:
        return None
    return dict(rows[0])


def userinfo_claims(uid, scope):
    """Build UserInfo claims according to granted scopes."""
    user = get_user_record(uid)
    if not user:
        return None
    scopes = set(str(scope or "").split())
    claims = {"sub": str(user["uid"])}
    if "profile" in scopes:
        claims["name"] = user.get("full_name") or user.get("username")
        claims["preferred_username"] = user.get("username")
        claims["role"] = user.get("role") or "user"
    if "email" in scopes:
        claims["email"] = user.get("email")
        claims["email_verified"] = bool(user.get("email"))
    return claims


def build_id_token(uid, client_id, scope="openid", nonce=None, auth_time=None):
    """Create a signed RS256 ID token."""
    user = get_user_record(uid)
    if not user:
        return None
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {
        "iss": _issuer(),
        "sub": str(user["uid"]),
        "aud": client_id,
        "iat": now,
        "exp": now + _ttl("OIDC_ID_TOKEN_TTL", 3600),
        "auth_time": auth_time or now,
    }
    if nonce:
        claims["nonce"] = nonce
    claims.update(userinfo_claims(uid, scope) or {})
    return sign_id_token(claims)


# ─── Access / refresh tokens and app sessions ──────────────────────────────────

def issue_tokens(uid, client, scope, nonce=None, device=None, client_ip=None,
                 auth_time=None, refresh_token=None):
    """Issue an access token, refresh token and ID token for a client session."""
    device = device or {}
    access_token = _new_token(32)
    refresh_token = refresh_token or _new_token(48)
    client_session_id = f"oidc_{uuid.uuid4().hex[:16]}"
    now = _now()
    access_expiry = now + timedelta(seconds=_ttl("OIDC_ACCESS_TOKEN_TTL", 3600))
    refresh_expiry = now + timedelta(seconds=_ttl("OIDC_REFRESH_TOKEN_TTL", 30 * 24 * 3600))

    execute_query(
        """INSERT INTO oidc_access_tokens (
            token_hash, uid, app_key, client_id, scope, client_session_id, expires_at
        ) VALUES (%s,%s,%s,%s,%s,%s,%s)""",
        (_hash(access_token), uid, client["app_key"], client["client_id"],
         scope, client_session_id, access_expiry),
    )
    execute_query(
        """INSERT INTO oidc_refresh_tokens (
            token_hash, uid, app_key, client_id, scope, access_token_hash, expires_at
        ) VALUES (%s,%s,%s,%s,%s,%s,%s)""",
        (_hash(refresh_token), uid, client["app_key"], client["client_id"],
         scope, _hash(access_token), refresh_expiry),
    )
    execute_query(
        """INSERT INTO app_sessions (
            uid, app_key, client_session_id, session_token_hash, refresh_token_hash,
            device_name, device_type, browser, os, ip_address, location, expires_at
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            uid, client["app_key"], client_session_id, _hash(access_token),
            _hash(refresh_token), device.get("device_name", "Web Device"),
            device.get("device_type", "desktop"), device.get("browser", "Web Browser"),
            device.get("os", "Unknown"), client_ip or device.get("ip_address", "127.0.0.1"),
            device.get("location", "Bengaluru, India"), access_expiry,
        ),
    )

    id_token = build_id_token(uid, client["client_id"], scope, nonce=nonce, auth_time=auth_time)
    log_security_event("OIDC_TOKENS_ISSUED", uid=uid, ip=client_ip,
                       details=f"client_id={client['client_id']}")
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": _ttl("OIDC_ACCESS_TOKEN_TTL", 3600),
        "refresh_token": refresh_token,
        "id_token": id_token,
        "scope": scope,
        "client_session_id": client_session_id,
    }


def resolve_access_token(token):
    """Resolve an opaque access token, enforcing expiry/revocation."""
    if not token:
        return None
    rows = _rows(execute_query(
        """SELECT uid, app_key, client_id, scope, client_session_id, expires_at, revoked
           FROM oidc_access_tokens WHERE token_hash = %s ORDER BY created_at DESC LIMIT 1""",
        (_hash(token),),
    ))
    if not rows:
        return None
    row = rows[0]
    expires = _parse_dt(row.get("expires_at"))
    if row.get("revoked") or (expires and expires <= _now()):
        return None
    return dict(row)


def refresh_access_token(refresh_token, client, device=None, client_ip=None):
    """Rotate a refresh token and issue new tokens. Returns (tokens, error)."""
    if not refresh_token:
        return None, "invalid_grant"
    rows = _rows(execute_query(
        """SELECT token_hash, uid, app_key, client_id, scope, access_token_hash,
                  rotated_to_hash, expires_at, revoked
           FROM oidc_refresh_tokens WHERE token_hash = %s""",
        (_hash(refresh_token),),
    ))
    if not rows:
        return None, "invalid_grant"
    row = rows[0]
    if (row.get("client_id") != client["client_id"] or row.get("revoked")
            or row.get("rotated_to_hash")):
        # Reuse of a rotated/revoked refresh token invalidates the whole chain.
        execute_query(
            "UPDATE oidc_refresh_tokens SET revoked = TRUE WHERE uid = %s AND client_id = %s",
            (row.get("uid"), client["client_id"]),
        )
        log_security_event("OIDC_REFRESH_REUSE_DETECTED", uid=row.get("uid"),
                           ip=client_ip, details=f"client_id={client['client_id']}")
        return None, "invalid_grant"
    expires = _parse_dt(row.get("expires_at"))
    if expires and expires <= _now():
        return None, "invalid_grant"

    # Rotate in a single conditional statement to prevent double use.
    new_refresh = _new_token(48)
    updated = _rows(execute_query(
        """UPDATE oidc_refresh_tokens
           SET revoked = TRUE, rotated_to_hash = %s
           WHERE token_hash = %s AND revoked = FALSE AND rotated_to_hash IS NULL
           RETURNING uid, scope""",
        (_hash(new_refresh), row["token_hash"]),
    ))
    if not updated:
        return None, "invalid_grant"

    tokens = issue_tokens(updated[0]["uid"], client, updated[0]["scope"],
                          device=device, client_ip=client_ip, refresh_token=new_refresh)
    execute_query(
        """UPDATE oidc_refresh_tokens SET access_token_hash = %s
           WHERE token_hash = %s""",
        (_hash(tokens["access_token"]), _hash(tokens["refresh_token"])),
    )
    execute_query(
        """UPDATE app_sessions SET status = 'REVOKED', revoked_at = NOW()
           WHERE uid = %s AND app_key = %s AND client_session_id != %s""",
        (updated[0]["uid"], client["app_key"], tokens["client_session_id"]),
    )
    return tokens, None


def revoke_user_tokens(uid, client_id=None):
    """Revoke all OIDC tokens and app sessions for a user (optional client filter)."""
    params = [uid]
    where = "uid = %s"
    if client_id:
        where += " AND client_id = %s"
        params.append(client_id)
    try:
        for table in ("oidc_access_tokens", "oidc_refresh_tokens"):
            execute_query(f"UPDATE {table} SET revoked = TRUE WHERE {where}", tuple(params))
        session_where = "uid = %s" + (" AND app_key IN (SELECT app_key FROM oidc_clients WHERE client_id = %s)" if client_id else "")
        execute_query(
            f"UPDATE app_sessions SET status = 'REVOKED', revoked_at = NOW() WHERE {session_where}",
            tuple(params),
        )
        return True
    except Exception as e:
        safe_print(f"[OIDC] Token revocation error: {e}")
        return False


def revoke_app_session(uid, client_session_id):
    """Revoke one OIDC app session (and its tokens) for its owner."""
    try:
        rows = _rows(execute_query(
            """UPDATE app_sessions SET status = 'REVOKED', revoked_at = NOW()
               WHERE uid = %s AND client_session_id = %s AND status = 'ACTIVE'
               RETURNING id, session_token_hash, refresh_token_hash""",
            (uid, client_session_id),
        ))
        if not rows:
            return False
        row = rows[0]
        execute_query(
            "UPDATE oidc_access_tokens SET revoked = TRUE WHERE token_hash = %s",
            (row.get("session_token_hash"),),
        )
        if row.get("refresh_token_hash"):
            execute_query(
                "UPDATE oidc_refresh_tokens SET revoked = TRUE WHERE token_hash = %s",
                (row.get("refresh_token_hash"),),
            )
        log_security_event("OIDC_APP_SESSION_REVOKED", uid=uid,
                           details=f"client_session_id={client_session_id}")
        return True
    except Exception as e:
        safe_print(f"[OIDC] App session revoke error: {e}")
        return False


def admin_client_overview():
    """Client registry enriched with active app-session counts and users."""
    clients = list_clients()
    total_active_grants = 0
    total_inactive_grants = 0
    for client in clients:
        rows = _rows(execute_query(
            """SELECT s.uid, s.status, s.last_used_at, u.username, u.email, u.full_name
               FROM app_sessions s LEFT JOIN users u ON u.uid = s.uid
               WHERE s.app_key = %s ORDER BY s.last_used_at DESC""",
            (client["app_key"],),
        ))
        active = [r for r in rows if r.get("status") == "ACTIVE"]
        inactive = [r for r in rows if r.get("status") != "ACTIVE"]
        total_active_grants += len(active)
        total_inactive_grants += len(inactive)
        client["active_sessions_count"] = len(active)
        client["inactive_sessions_count"] = len(inactive)
        grouped_users = {}
        for r in rows:
            uid = r.get("uid")
            entry = grouped_users.setdefault(uid, {
                "uid": uid,
                "username": r.get("username"),
                "email": r.get("email"),
                "full_name": r.get("full_name") or r.get("username"),
                "is_active": False,
                "last_used_at": "",
                "login_count": 0,
            })
            entry["login_count"] += 1
            if r.get("status") == "ACTIVE":
                entry["is_active"] = True
            last_used = str(r.get("last_used_at") or "")
            if last_used > entry["last_used_at"]:
                entry["last_used_at"] = last_used
        client["connected_users"] = list(grouped_users.values())
    active_apps = sum(1 for c in clients if c.get("is_active"))
    return {
        "apps": clients,
        "summary": {
            "total_apps": len(clients),
            "active_apps": active_apps,
            "inactive_apps": len(clients) - active_apps,
            "total_active_grants": total_active_grants,
            "total_inactive_grants": total_inactive_grants,
        },
    }


def admin_revoke_user_app_sessions(app_key, uid):
    """Admin: revoke all OIDC app sessions and tokens for one user on one app.

    Returns the number of revoked sessions, or -1 on error. The client's global
    is_active flag is deliberately left untouched.
    """
    try:
        client_rows = _rows(execute_query(
            "SELECT client_id FROM oidc_clients WHERE app_key = %s", (app_key,)
        ))
        client_id = client_rows[0].get("client_id") if client_rows else None
        if client_id:
            for table in ("oidc_access_tokens", "oidc_refresh_tokens"):
                execute_query(
                    f"UPDATE {table} SET revoked = TRUE WHERE uid = %s AND client_id = %s",
                    (uid, client_id),
                )
        rows = _rows(execute_query(
            """UPDATE app_sessions SET status = 'REVOKED', revoked_at = NOW()
               WHERE uid = %s AND app_key = %s AND status = 'ACTIVE'
               RETURNING client_session_id""",
            (uid, app_key),
        ))
        for row in rows:
            log_security_event(
                "OIDC_APP_SESSION_REVOKED",
                uid=uid,
                details=f"app_key={app_key} (admin revoke) "
                        f"client_session_id={row.get('client_session_id')}",
            )
        return len(rows)
    except Exception as e:
        safe_print(f"[OIDC] Admin app-session revoke error: {e}")
        return -1


def list_user_sessions(uid):
    """List active OIDC app sessions for a user."""
    rows = _rows(execute_query(
        """SELECT s.id, s.app_key, c.app_name, s.client_session_id, s.device_name,
                  s.device_type, s.browser, s.os, s.ip_address, s.location,
                  s.created_at, s.expires_at, s.status, s.last_used_at
           FROM app_sessions s LEFT JOIN oidc_clients c ON c.app_key = s.app_key
           WHERE s.uid = %s AND s.status = 'ACTIVE' AND s.expires_at > NOW()
           ORDER BY s.last_used_at DESC""",
        (uid,),
    ))
    return [dict(r) for r in rows]


# ─── Back-channel logout ───────────────────────────────────────────────────────

def _build_logout_token(client, uid, subject):
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {
        "iss": _issuer(),
        "aud": client["client_id"],
        "iat": now,
        "jti": uuid.uuid4().hex,
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        "sub": str(uid),
    }
    return sign_id_token(claims)


def perform_backchannel_logout(uid, client_id=None):
    """Notify registered clients via OIDC back-channel logout (best effort)."""
    import urllib.request

    clients = [c for c in list_clients()
               if c.get("backchannel_logout_uri") and (not client_id or c["client_id"] == client_id)]
    results = []
    for client in clients:
        body = json.dumps({"logout_token": _build_logout_token(client, uid, str(uid))}).encode("utf-8")
        request = urllib.request.Request(
            client["backchannel_logout_uri"],
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                results.append({"client_id": client["client_id"], "success": response.status < 300})
                log_security_event("OIDC_BACKCHANNEL_LOGOUT_SENT", uid=uid,
                                   details=f"client_id={client['client_id']}")
        except Exception as e:
            safe_print(f"[OIDC] Back-channel logout failed for {client['client_id']}: {e}")
            results.append({"client_id": client["client_id"], "success": False})
    return results
