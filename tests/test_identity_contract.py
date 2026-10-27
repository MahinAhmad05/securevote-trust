"""Contract test: tokens made by Group B's own code are accepted by Trust.

This loads create_voting_token() from Group B's real file
../securevote-identity/src/core/token_manager.py (not a copy). Group B's code
takes its key pair from VOTE_PRIVATE_KEY_PEM and VOTE_PUBLIC_KEY_PEM, so the
test gives it a fresh test key and no key files are written.

If Group B changes the token format, these tests fail and adapters.py,
README.md and tests/test_limitations.py must be checked. They are skipped if
the securevote-identity folder is not next to securevote-trust.
"""

import importlib.util
import json
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import dev_identity
from adapters import parse_token
from submit import submit_ballot

GROUP_B_TOKEN_MANAGER = (
    Path(__file__).resolve().parents[2] / "securevote-identity" / "src" / "core" / "token_manager.py"
)


@pytest.fixture
def group_b(tmp_path, monkeypatch):
    """Group B's token_manager module, with a test key pair that Trust trusts."""
    if not GROUP_B_TOKEN_MANAGER.exists():
        pytest.skip("Group B's folder securevote-identity is not next to securevote-trust")
    key = ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setenv("VOTE_PRIVATE_KEY_PEM", key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode())
    monkeypatch.setenv("VOTE_PUBLIC_KEY_PEM", key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode())
    spec = importlib.util.spec_from_file_location("group_b_token_manager", GROUP_B_TOKEN_MANAGER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    jwks_path = tmp_path / "group-b-jwks.json"
    jwks_path.write_text(json.dumps(dev_identity.public_jwks(key.public_key())), encoding="utf-8")
    monkeypatch.setenv("IDENTITY_JWKS", str(jwks_path))
    return module


def test_group_b_token_has_the_agreed_format(group_b):
    token = group_b.create_voting_token()
    assert jwt.get_unverified_header(token)["alg"] == "ES256"
    assert set(jwt.decode(token, options={"verify_signature": False})) == {"jti", "iat", "exp"}


def test_group_b_token_is_accepted(group_b):
    token = group_b.create_voting_token()
    jti = jwt.decode(token, options={"verify_signature": False})["jti"]
    assert parse_token(token) == (jti, None)


def test_group_b_token_can_vote_once(group_b, app_conn, ballot):
    token = group_b.create_voting_token()
    assert submit_ballot(app_conn, token, ballot()) == {"status": "RECORDED"}
    assert submit_ballot(app_conn, token, ballot("candidate-b")) == {"status": "ALREADY_VOTED"}
