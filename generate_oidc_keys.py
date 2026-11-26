"""Generate a stable RS256 key pair for the VaultAuth OIDC provider.

Usage:
    python generate_oidc_keys.py

Writes oidc_keys/private.pem and oidc_keys/public.pem. The private key must
never be committed; production deployments can instead provide the PEM via
OIDC_JWT_PRIVATE_KEY / OIDC_JWT_PUBLIC_KEY environment variables.
"""

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEY_DIR = Path(__file__).resolve().parent / "oidc_keys"


def main():
    KEY_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path = KEY_DIR / "private.pem"
    public_path = KEY_DIR / "public.pem"
    private_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    private_path.chmod(0o600)
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    print(f"Generated {private_path} (mode 600) and {public_path}")


if __name__ == "__main__":
    main()
