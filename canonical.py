"""Hash rules for SecureVote Trust.

Both the writer (submit.py) and the checker (verify_chain.py) import these
functions, so they can never disagree about how a row is turned into a hash.

Rules (format version 1):
  - SHA-256, written as 64 lowercase hex characters.
  - Canonical JSON: sorted keys, no spaces, UTF-8, non-ASCII kept as is.
  - Only text and integers as values. Floats, booleans, None and nested
    objects are rejected, so the same data always gives the same text.
  - Data is never changed before hashing (no trimming, no lowercasing).
  - row_hash(N) = SHA-256( prev_hash(N) || canonical_json(log_row_N) ),
    where prev_hash(1) = GENESIS_HASH and prev_hash(N) = row_hash(N-1).
"""

import hashlib
import json

GENESIS_HASH = "0" * 64      # agreed start value for every chain
HASH_FORMAT_VERSION = 1      # bump if the rules in this file ever change


def canonical_json(data: dict) -> str:
    """Return the one and only text form of a flat dict of text and integers."""
    for key, value in data.items():
        if not isinstance(key, str):
            raise TypeError(f"key {key!r} is not text")
        # bool is a subclass of int in Python, so it must be rejected explicitly
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise TypeError(f"value of {key!r} must be text or an integer, got {type(value).__name__}")
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    """SHA-256 of the UTF-8 bytes of text, as 64 lowercase hex characters."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def make_ballot_row(ballot_id: str, election_id: str, choice: str) -> dict:
    """The fields of a ballot that are covered by payload_hash."""
    return {"ballot_id": ballot_id, "election_id": election_id, "choice": choice}


def make_log_row(election_id: str, seq: int, event_type: str, period: str, payload_hash: str) -> dict:
    """The fields of an audit_log row that are covered by row_hash."""
    return {
        "v": HASH_FORMAT_VERSION,
        "election_id": election_id,
        "seq": seq,
        "event_type": event_type,
        "period": period,
        "payload_hash": payload_hash,
    }


def compute_payload_hash(ballot_row: dict) -> str:
    """Hash of one ballot, stored in the audit log instead of the ballot itself."""
    return sha256_hex(canonical_json(ballot_row))


def compute_row_hash(prev_hash: str, log_row: dict) -> str:
    """Hash of one audit_log row, chained to the row before it."""
    if len(prev_hash) != 64:
        raise ValueError("prev_hash must be 64 hex characters")
    return sha256_hex(prev_hash + canonical_json(log_row))


def compute_token_hash(token_id: str) -> str:
    """Hash of a token id (jti). Only this hash is stored, never the token."""
    return sha256_hex(token_id)
