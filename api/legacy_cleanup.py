"""Cleanup for retired WebAuthn/FIDO2 and connected-apps artifacts.

VaultAuth SSO is a portal with password/OTP login and an OIDC provider.
Obsolete passkey, connected-app and pre-OIDC tables are dropped on startup.
"""

from api.db import execute_query
from api.utils import safe_print

LEGACY_TABLES = (
    "webauthn_credentials",
    "webauthn_challenges",
    "connected_apps",
)


def drop_legacy_sso_tables():
    """Drop retired passkey and connected-app tables if present (idempotent)."""
    try:
        for table in LEGACY_TABLES:
            execute_query(f"DROP TABLE IF EXISTS {table}")
        return True
    except Exception as e:
        safe_print(f"Legacy SSO table cleanup notice: {e}")
        return False
