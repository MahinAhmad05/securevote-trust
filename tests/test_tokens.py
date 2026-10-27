"""Tests for the vote token check (adapters.parse_token) with Group B's token format.

Tokens are signed with the test key from conftest.py (test_identity), which
stands in for Group B. Only the last test needs PostgreSQL.
"""

import base64
import hashlib
import hmac
import json
import os
import socket
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

import adapters
import dev_identity
from adapters import IdentityKeysUnavailable, InvalidInput, parse_token
from submit import submit_ballot


def claims(**changes) -> dict:
    """Claims like Group B's token. A change set to None removes that claim."""
    now = datetime.now(timezone.utc)
    result = {"jti": "token-1", "iat": now, "exp": now + timedelta(minutes=5)}
    result.update(changes)
    return {name: value for name, value in result.items() if value is not None}


def sign(token_claims: dict, key=None, headers: dict | None = None) -> str:
    """Sign with ES256, by default with the test Identity's key."""
    return jwt.encode(token_claims, key or dev_identity.private_key(), algorithm="ES256", headers=headers)


def b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def write_jwks(path: Path, keys: list[dict]) -> Path:
    path.write_text(json.dumps({"keys": keys}), encoding="utf-8")
    return path


def test_token_in_group_b_format_is_accepted():
    assert parse_token(sign(claims())) == ("token-1", None)


def test_token_from_the_local_test_identity_is_accepted():
    assert parse_token(dev_identity.make_token(jti="t1")) == ("t1", None)


def test_election_id_claim_is_returned():
    assert parse_token(sign(claims(election_id="election-1"))) == ("token-1", "election-1")


def test_token_just_past_expiry_is_accepted_within_clock_skew():
    now = datetime.now(timezone.utc)
    token = sign(claims(iat=now - timedelta(minutes=5, seconds=10), exp=now - timedelta(seconds=10)))
    assert parse_token(token) == ("token-1", None)


def test_expired_token_is_rejected():
    now = datetime.now(timezone.utc)
    token = sign(claims(iat=now - timedelta(minutes=7), exp=now - timedelta(minutes=2)))
    with pytest.raises(InvalidInput, match="token has expired"):
        parse_token(token)


def test_token_from_the_future_is_rejected():
    now = datetime.now(timezone.utc)
    token = sign(claims(iat=now + timedelta(minutes=10), exp=now + timedelta(minutes=15)))
    with pytest.raises(InvalidInput, match="token is not valid yet"):
        parse_token(token)


@pytest.mark.parametrize("claim", ["jti", "iat", "exp"])
def test_token_without_a_required_claim_is_rejected(claim):
    with pytest.raises(InvalidInput, match=f"token has no {claim}"):
        parse_token(sign(claims(**{claim: None})))


def test_token_signed_with_another_key_is_rejected():
    other_key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(InvalidInput, match="signature or format is invalid"):
        parse_token(sign(claims(), key=other_key))


def test_changed_token_is_rejected():
    header, payload, signature = sign(claims(jti="token-1")).split(".")
    changed = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    changed["jti"] = "token-2"  # same signature, different token id
    forged = f"{header}.{b64(changed)}.{signature}"
    with pytest.raises(InvalidInput, match="signature or format is invalid"):
        parse_token(forged)


def test_unsigned_token_is_rejected():
    unsigned = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({'jti': 'x', 'iat': 1, 'exp': 2**40})}."
    with pytest.raises(InvalidInput, match="signature or format is invalid"):
        parse_token(unsigned)


def test_hs256_token_signed_with_the_public_key_is_rejected():
    # Algorithm confusion: use the public key (which everyone has) as an HMAC secret.
    public_pem = dev_identity.private_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    body = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'jti': 'x', 'iat': 1, 'exp': 2**40})}"
    mac = hmac.new(public_pem, body.encode(), hashlib.sha256).digest()
    forged = body + "." + base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
    with pytest.raises(InvalidInput, match="signature or format is invalid"):
        parse_token(forged)


def test_token_that_identifies_the_voter_is_rejected():
    with pytest.raises(InvalidInput, match="must not identify the voter"):
        parse_token(sign(claims(sub="user-42")))


@pytest.mark.parametrize("bad_jti", [123, "", "t" * 129, "t\x00"])
def test_bad_jti_is_rejected(bad_jti):
    with pytest.raises(InvalidInput):
        parse_token(sign(claims(jti=bad_jti)))


@pytest.mark.parametrize("bad_election", [123, "", "e" * 129])
def test_bad_election_id_claim_is_rejected(bad_election):
    with pytest.raises(InvalidInput):
        parse_token(sign(claims(election_id=bad_election)))


@pytest.mark.parametrize("raw_token", [None, 123, {"jti": "t"}, b"bytes", "", "x" * 5000])
def test_token_that_is_not_jwt_text_is_rejected(raw_token):
    with pytest.raises(InvalidInput):
        parse_token(raw_token)


@pytest.mark.parametrize("raw_token", ["not-a-token", "a.b", "a.b.c"])
def test_garbage_is_rejected(raw_token):
    with pytest.raises(InvalidInput):
        parse_token(raw_token)


def test_kid_in_the_header_must_match_a_published_key():
    kid = json.loads(Path(os.environ["IDENTITY_JWKS"]).read_text())["keys"][0]["kid"]
    assert parse_token(sign(claims(), headers={"kid": kid})) == ("token-1", None)
    with pytest.raises(InvalidInput, match="unknown key"):
        parse_token(sign(claims(), headers={"kid": "not-a-published-kid"}))


def test_several_keys_need_a_kid(tmp_path, monkeypatch):
    test_jwk = json.loads(Path(os.environ["IDENTITY_JWKS"]).read_text())["keys"][0]
    other_jwk = dev_identity.public_jwks(ec.generate_private_key(ec.SECP256R1()).public_key())["keys"][0]
    monkeypatch.setenv("IDENTITY_JWKS", str(write_jwks(tmp_path / "jwks.json", [other_jwk, test_jwk])))
    with pytest.raises(InvalidInput, match="no kid"):
        parse_token(sign(claims()))
    assert parse_token(sign(claims(), headers={"kid": test_jwk["kid"]})) == ("token-1", None)


@pytest.mark.parametrize("make_jwk", [
    lambda: RSAAlgorithm.to_jwk(rsa.generate_private_key(65537, 2048).public_key(), as_dict=True),
    lambda: ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP384R1()).public_key(), as_dict=True),  # wrong curve
], ids=["rsa", "ec-p384"])
def test_key_set_without_an_es256_key_cannot_be_used(tmp_path, monkeypatch, make_jwk):
    monkeypatch.setenv("IDENTITY_JWKS", str(write_jwks(tmp_path / "jwks.json", [make_jwk()])))
    with pytest.raises(IdentityKeysUnavailable, match="no ES256"):
        parse_token(sign(claims()))


def test_missing_key_file_is_reported(tmp_path, monkeypatch):
    monkeypatch.setenv("IDENTITY_JWKS", str(tmp_path / "does-not-exist.json"))
    with pytest.raises(IdentityKeysUnavailable, match="cannot load Group B's public key"):
        parse_token(sign(claims()))


@pytest.fixture
def jwks_server(monkeypatch):
    """Serve the test key set over HTTP, like Group B's /api/v1/jwks. Returns (url, requests seen)."""
    body = Path(os.environ["IDENTITY_JWKS"]).read_bytes()
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # keep the test output quiet
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")  # never send a local request through a proxy
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    adapters._jwks_client.cache_clear()
    yield f"http://127.0.0.1:{server.server_port}/api/v1/jwks", requests
    server.shutdown()
    server.server_close()
    adapters._jwks_client.cache_clear()


def test_keys_are_fetched_from_a_url_and_cached(jwks_server, monkeypatch):
    url, requests = jwks_server
    monkeypatch.setenv("IDENTITY_JWKS", url)
    assert parse_token(sign(claims(jti="a"))) == ("a", None)
    assert parse_token(sign(claims(jti="b"))) == ("b", None)
    assert requests == ["/api/v1/jwks"]  # fetched once, then reused for JWKS_CACHE_SECONDS


def test_unreachable_url_is_reported(monkeypatch):
    with socket.socket() as probe:  # find a port where nothing listens
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    monkeypatch.setenv("IDENTITY_JWKS", f"http://127.0.0.1:{port}/api/v1/jwks")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    adapters._jwks_client.cache_clear()
    with pytest.raises(IdentityKeysUnavailable):
        parse_token(sign(claims()))
    adapters._jwks_client.cache_clear()


def test_expired_token_stores_nothing(app_conn, counts, ballot):
    now = datetime.now(timezone.utc)
    expired = sign(claims(iat=now - timedelta(minutes=7), exp=now - timedelta(minutes=2)))
    assert submit_ballot(app_conn, expired, ballot()) == {"status": "REJECTED", "reason": "token has expired"}
    assert counts() == {"used_token": 0, "ballot": 0, "audit_log": 0}
