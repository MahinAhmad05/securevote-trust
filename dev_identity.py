"""Local test Identity: stands in for Group B on your own PC.

Only for tests and demos. It makes its own key pair in the folder
dev-identity/ (ignored by git) and signs vote tokens in the same format as
Group B's create_voting_token(): ES256 with the claims jti, iat and exp.
Its public key is written as dev-identity/jwks.json, in the same format as
Group B's /api/v1/jwks.

With IDENTITY_JWKS=dev-identity/jwks.json in .env, Trust accepts these tokens.
With Group B's URL in IDENTITY_JWKS, Trust rejects them, as it should: they
are not signed by Group B.

    python dev_identity.py                 print one token
    python dev_identity.py --jti my-token  print a token with a chosen jti
"""

import argparse
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

DEFAULT_KEY_DIR = Path(__file__).with_name("dev-identity")
PRIVATE_KEY_FILE = "private_key.pem"
JWKS_FILE = "jwks.json"
TOKEN_LIFETIME = timedelta(minutes=5)  # same as Group B (VOTE_TOKEN_EXPIRE_MINUTES)


def public_jwks(public_key: ec.EllipticCurvePublicKey) -> dict:
    """The JWKS for one EC P-256 key, built like Group B's build_jwks() in src/api/jwks.py."""
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    jwk = ECAlgorithm.to_jwk(public_key, as_dict=True)  # kty, crv, x, y
    jwk.update({"use": "sig", "alg": "ES256", "kid": hashlib.sha256(der).hexdigest()[:16]})
    return {"keys": [jwk]}


def ensure_keys(key_dir: Path | None = None) -> Path:
    """Make the key pair and jwks.json in key_dir if they do not exist. Returns the path of jwks.json."""
    key_dir = Path(key_dir or DEFAULT_KEY_DIR)
    private_path, jwks_path = key_dir / PRIVATE_KEY_FILE, key_dir / JWKS_FILE
    if not private_path.exists():
        key_dir.mkdir(parents=True, exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        private_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        jwks_path.write_text(json.dumps(public_jwks(key.public_key()), indent=2), encoding="utf-8")
    return jwks_path


def private_key(key_dir: Path | None = None) -> ec.EllipticCurvePrivateKey:
    """The private key of the local test Identity (made on first use)."""
    key_dir = Path(key_dir or DEFAULT_KEY_DIR)
    ensure_keys(key_dir)
    return serialization.load_pem_private_key((key_dir / PRIVATE_KEY_FILE).read_bytes(), password=None)


def make_token(jti: str | None = None, election_id: str | None = None,
               issued_at: datetime | None = None, key_dir: Path | None = None) -> str:
    """A signed vote token like Group B's. election_id is only added if given (Group B adds none)."""
    now = issued_at or datetime.now(timezone.utc)
    claims = {"jti": jti or str(uuid.uuid4()), "iat": now, "exp": now + TOKEN_LIFETIME}
    if election_id is not None:
        claims["election_id"] = election_id
    return jwt.encode(claims, private_key(key_dir), algorithm="ES256")


def main(argv: list[str] | None = None) -> int:
    """Print one token from the local test Identity."""
    parser = argparse.ArgumentParser(description="Print a vote token from the local test Identity.")
    parser.add_argument("--jti", help="token id; a random UUID is used if left out")
    args = parser.parse_args(argv)
    print(make_token(jti=args.jti))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
