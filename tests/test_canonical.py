"""Tests for the hash rules in canonical.py. Most need no database."""

import hashlib

import pytest

from canonical import (
    GENESIS_HASH,
    HASH_FORMAT_VERSION,
    canonical_json,
    compute_payload_hash,
    compute_row_hash,
    compute_token_hash,
    make_ballot_row,
    make_log_row,
    sha256_hex,
)

# Fixed example ("golden values"). The hashes were also checked with the
# independent command-line tool sha256sum. If any rule in canonical.py
# changes, these tests fail, which is a reminder to bump HASH_FORMAT_VERSION.
GOLDEN_BALLOT = make_ballot_row("3f1c9a44-0000-4000-8000-000000000001", "election-1", "candidate-a")
GOLDEN_BALLOT_JSON = '{"ballot_id":"3f1c9a44-0000-4000-8000-000000000001","choice":"candidate-a","election_id":"election-1"}'
GOLDEN_PAYLOAD_HASH = "7a5bb85a2464b17b6db4ebeee4af69a7975ffab5dadf2ee873c9d82c720557e5"
GOLDEN_ROW_HASH = "1e8cf0d29340a10325f5fc0cf82798ba184c6d68ec28c1a175ad4fbd7a7706fb"


def test_sha256_matches_the_standard_test_vector():
    # SHA-256("abc") from the examples for FIPS 180-4 (NIST).
    assert sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_key_order_does_not_matter():
    assert canonical_json({"b": 1, "a": "x"}) == canonical_json({"a": "x", "b": 1}) == '{"a":"x","b":1}'


def test_no_whitespace():
    assert " " not in canonical_json({"election_id": "election-1", "seq": 12})


def test_norwegian_letters_are_kept_as_utf8():
    text = canonical_json({"choice": "blåbær"})
    assert text == '{"choice":"blåbær"}'
    assert sha256_hex(text) == hashlib.sha256('{"choice":"blåbær"}'.encode("utf-8")).hexdigest()


def test_spaces_inside_values_are_not_changed():
    # No trimming: the hash covers exactly what is stored.
    assert canonical_json({"choice": " a "}) == '{"choice":" a "}'
    assert canonical_json({"choice": "a"}) != canonical_json({"choice": " a "})


@pytest.mark.parametrize("bad_value", [0.1, True, None, ["a"], {"x": 1}])
def test_only_text_and_integers_are_allowed(bad_value):
    with pytest.raises(TypeError):
        canonical_json({"value": bad_value})


def test_golden_ballot_json_and_payload_hash():
    assert canonical_json(GOLDEN_BALLOT) == GOLDEN_BALLOT_JSON
    assert compute_payload_hash(GOLDEN_BALLOT) == GOLDEN_PAYLOAD_HASH


def test_golden_row_hash():
    log_row = make_log_row("election-1", 1, "BALLOT_CAST", "2026-10-19", GOLDEN_PAYLOAD_HASH)
    assert log_row["v"] == HASH_FORMAT_VERSION == 1
    assert compute_row_hash(GENESIS_HASH, log_row) == GOLDEN_ROW_HASH


def test_genesis_is_64_zeros():
    assert GENESIS_HASH == "0" * 64


@pytest.mark.parametrize("field, new_value", [("ballot_id", "3f1c9a44-0000-4000-8000-000000000002"),
                                              ("election_id", "election-2"),
                                              ("choice", "candidate-b")])
def test_changing_any_ballot_field_changes_the_hash(field, new_value):
    changed = dict(GOLDEN_BALLOT, **{field: new_value})
    assert compute_payload_hash(changed) != GOLDEN_PAYLOAD_HASH


@pytest.mark.parametrize("field, new_value", [("seq", 2), ("event_type", "OTHER"), ("period", "2026-10-20"),
                                              ("payload_hash", "f" * 64), ("election_id", "election-2")])
def test_changing_any_log_field_changes_the_row_hash(field, new_value):
    log_row = make_log_row("election-1", 1, "BALLOT_CAST", "2026-10-19", GOLDEN_PAYLOAD_HASH)
    log_row[field] = new_value
    assert compute_row_hash(GENESIS_HASH, log_row) != GOLDEN_ROW_HASH


def test_row_hash_depends_on_the_previous_row():
    log_row = make_log_row("election-1", 1, "BALLOT_CAST", "2026-10-19", GOLDEN_PAYLOAD_HASH)
    assert compute_row_hash("1" * 64, log_row) != compute_row_hash(GENESIS_HASH, log_row)


def test_prev_hash_must_have_the_right_length():
    with pytest.raises(ValueError):
        compute_row_hash("abc", {"seq": 1})


def test_token_hash_is_sha256_of_the_token_id():
    assert compute_token_hash("abc") == sha256_hex("abc")
    assert len(compute_token_hash("any-token-id")) == 64


def test_postgresql_computes_the_same_hash(admin_conn):
    """An auditor could recompute the hashes with SQL alone, without our Python code."""
    pg_hash = admin_conn.execute(
        "SELECT encode(sha256(convert_to(%s, 'UTF8')), 'hex')", (GOLDEN_BALLOT_JSON,)
    ).fetchone()[0]
    assert pg_hash == GOLDEN_PAYLOAD_HASH
    pg_hash = admin_conn.execute(
        "SELECT encode(sha256(convert_to(%s, 'UTF8')), 'hex')", ('{"choice":"blåbær"}',)
    ).fetchone()[0]
    assert pg_hash == sha256_hex('{"choice":"blåbær"}')
