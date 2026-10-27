"""Reads and checks the token and the ballot that Trust receives.

Token: the real vote token from Group B (Identity). It is a JWT signed with
ES256 that holds only jti (a UUID), iat and exp (5 minutes). Trust checks the
signature with Group B's public key (JWKS, see IDENTITY_JWKS in .env), checks
that it has not expired, and uses only jti. iat and exp are never stored.

Ballot: MOCK until Group E (Core) decides the ballot format and which options
are valid. Then parse_ballot() and MOCK_OPTIONS are replaced.

The functions reject bad input. They never change the data (no trimming,
no lowercasing), because the stored data must be exactly what was hashed.
"""

import functools
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

import db

# MOCK until Group E delivers elections and options.
# election-1 uses the same ids as Group A's mock (VoteRequest).
MOCK_OPTIONS = {
    "election-1": ["candidate-a", "candidate-b"],
    "referendum-1": ["yes", "no", "blank"],
    "test-æøå": ["blåbær", "rødgrøt", "ærfugl"],  # checks that æøå survive end to end
}

MAX_ID_LENGTH = 128       # election ids and token ids
MAX_CHOICE_LENGTH = 200
MAX_TOKEN_LENGTH = 4096   # Group B's tokens are about 250 characters

# Vote tokens from Group B (Identity).
TOKEN_ALGORITHM = "ES256"            # the only algorithm accepted (never "none" or HS256)
REQUIRED_CLAIMS = ["jti", "iat", "exp"]
CLOCK_SKEW_SECONDS = 30              # Identity and Trust may run on machines with slightly different clocks
JWKS_CACHE_SECONDS = 300             # a fetched key set is reused for 5 minutes
JWKS_TIMEOUT_SECONDS = 5


class InvalidInput(ValueError):
    """The token or the ballot is malformed or not allowed."""


class IdentityKeysUnavailable(RuntimeError):
    """Group B's public key could not be loaded. Nothing is stored and the token is not used up."""


def _require_text(value, name: str, max_length: int) -> str:
    """Return value if it is non-empty text within max_length, else raise InvalidInput."""
    if not isinstance(value, str):
        raise InvalidInput(f"{name} must be text")
    if value == "" or len(value) > max_length:
        raise InvalidInput(f"{name} must be 1-{max_length} characters")
    if "\x00" in value:
        raise InvalidInput(f"{name} contains a NUL character")
    return value


@functools.lru_cache(maxsize=4)
def _jwks_client(url: str) -> jwt.PyJWKClient:
    """One client per URL. It keeps the fetched key set for JWKS_CACHE_SECONDS."""
    return jwt.PyJWKClient(url, cache_jwk_set=True, lifespan=JWKS_CACHE_SECONDS, timeout=JWKS_TIMEOUT_SECONDS)


def load_identity_keys() -> list[jwt.PyJWK]:
    """Group B's ES256 public keys, from the URL or file in the setting IDENTITY_JWKS.

    A URL (http:// or https://) is Group B's JWKS endpoint, e.g.
    http://localhost:8080/api/v1/jwks. Anything else is a JSON file with the
    same content; a relative path is read from this folder.
    """
    source = db.get_setting("IDENTITY_JWKS")
    try:
        if source.startswith(("http://", "https://")):
            jwk_set = _jwks_client(source).get_jwk_set()
        else:
            path = Path(source)
            if not path.is_absolute():
                path = Path(__file__).parent / path
            jwk_set = jwt.PyJWKSet.from_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, jwt.PyJWTError) as error:
        raise IdentityKeysUnavailable(f"cannot load Group B's public key from {source}: {error}") from error
    keys = [
        key for key in jwk_set.keys
        if isinstance(key.key, ec.EllipticCurvePublicKey)
        and key.key.curve.name == "secp256r1"            # P-256, the curve ES256 uses
        and key.public_key_use in (None, "sig")
    ]
    if not keys:
        raise IdentityKeysUnavailable(f"no ES256 (EC P-256) signing key in {source}")
    return keys


def _signing_key(header: dict) -> jwt.PyJWK:
    """Pick the key that signed the token. Group B sends no kid today, and has one key."""
    keys = load_identity_keys()
    kid = header.get("kid")
    if kid is not None:
        matching = [key for key in keys if key.key_id == kid]
        if not matching:
            raise InvalidInput("token is signed with an unknown key")
        return matching[0]
    if len(keys) != 1:
        raise InvalidInput("token has no kid and Group B publishes several keys")
    return keys[0]


def parse_token(raw_token) -> tuple[str, str | None]:
    """Check a vote token from Group B; return (jti, election_id or None).

    election_id is None for Group B's current tokens, which do not say which
    election they are for. If a token ever has an election_id claim,
    submit_ballot() checks that it matches the ballot.
    """
    if not isinstance(raw_token, str):
        raise InvalidInput("token must be text (a signed JWT from Group B)")
    if raw_token == "" or len(raw_token) > MAX_TOKEN_LENGTH:
        raise InvalidInput(f"token must be 1-{MAX_TOKEN_LENGTH} characters")
    try:
        header = jwt.get_unverified_header(raw_token)
    except jwt.InvalidTokenError:
        raise InvalidInput("token is not a valid JWT") from None
    key = _signing_key(header)
    try:
        claims = jwt.decode(
            raw_token,
            key=key.key,
            algorithms=[TOKEN_ALGORITHM],
            options={"require": REQUIRED_CLAIMS},
            leeway=CLOCK_SKEW_SECONDS,
        )
    except jwt.ExpiredSignatureError:
        raise InvalidInput("token has expired") from None
    except jwt.ImmatureSignatureError:
        raise InvalidInput("token is not valid yet") from None
    except jwt.MissingRequiredClaimError as error:
        raise InvalidInput(f"token has no {error.claim}") from None
    except jwt.InvalidTokenError:
        raise InvalidInput("token signature or format is invalid") from None
    if "sub" in claims:
        # A vote token must never say who the voter is (agreed with Group B).
        raise InvalidInput("token must not identify the voter (sub)")
    token_id = _require_text(claims["jti"], "token jti", MAX_ID_LENGTH)
    election_id = claims.get("election_id")
    if election_id is not None:
        election_id = _require_text(election_id, "token election_id", MAX_ID_LENGTH)
    return token_id, election_id


def parse_ballot(raw_ballot) -> tuple[str, str]:
    """MOCK: read a ballot like {"election_id": "...", "choice": "..."}; return (election_id, choice)."""
    if not isinstance(raw_ballot, dict):
        raise InvalidInput("ballot must be an object")
    if set(raw_ballot) != {"election_id", "choice"}:
        raise InvalidInput("ballot must have exactly the fields election_id and choice")
    election_id = _require_text(raw_ballot["election_id"], "ballot election_id", MAX_ID_LENGTH)
    choice = _require_text(raw_ballot["choice"], "choice", MAX_CHOICE_LENGTH)
    if election_id not in MOCK_OPTIONS:
        raise InvalidInput("unknown election")
    if choice not in MOCK_OPTIONS[election_id]:
        raise InvalidInput("choice is not an option in this election")
    return election_id, choice
