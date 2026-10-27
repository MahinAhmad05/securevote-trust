"""Tests for submit.py: storing votes, double voting, bad input and the chain."""

import threading

import pytest

import db
import submit
from canonical import (
    GENESIS_HASH,
    compute_payload_hash,
    compute_row_hash,
    compute_token_hash,
    make_ballot_row,
    make_log_row,
)
from submit import submit_ballot

RECORDED = {"status": "RECORDED"}
VALID = "valid-token"  # replaced by a freshly signed token inside the test


def test_valid_vote_gives_one_row_in_each_table(vote, counts):
    assert vote("candidate-a") == RECORDED
    assert counts() == {"used_token": 1, "ballot": 1, "audit_log": 1}


def test_answer_contains_only_the_status(vote):
    # No ballot id or hash: the voter must not be able to prove the vote to others.
    assert vote("candidate-a") == {"status": "RECORDED"}


def test_same_token_twice_is_refused_and_stores_nothing(vote, counts):
    assert vote("candidate-a", jti="token-1") == RECORDED
    assert vote("candidate-b", jti="token-1") == {"status": "ALREADY_VOTED"}
    assert counts() == {"used_token": 1, "ballot": 1, "audit_log": 1}


def test_same_token_in_another_election_is_refused(vote, counts):
    # Group B's tokens do not say which election they are for, so one token gives one vote in total.
    assert vote("candidate-a", jti="token-1") == RECORDED
    assert vote("yes", election_id="referendum-1", jti="token-1") == {"status": "ALREADY_VOTED"}
    assert counts() == {"used_token": 1, "ballot": 1, "audit_log": 1}


def test_token_for_another_election_is_rejected(app_conn, counts, token, ballot):
    # If a token ever carries an election_id, it must match the ballot.
    result = submit_ballot(app_conn, token(election_id="election-1"), ballot("yes", "referendum-1"))
    assert result == {"status": "REJECTED", "reason": "token and ballot are for different elections"}
    assert counts() == {"used_token": 0, "ballot": 0, "audit_log": 0}


def test_token_for_the_same_election_is_accepted(app_conn, token, ballot):
    assert submit_ballot(app_conn, token(election_id="election-1"), ballot()) == RECORDED


def test_only_a_hash_of_the_token_is_stored(vote, admin_conn):
    vote("candidate-a", jti="secret-token-id")
    stored = admin_conn.execute("SELECT token_hash FROM trust.used_token").fetchone()[0]
    assert stored == compute_token_hash("secret-token-id")
    dump = admin_conn.execute(
        "SELECT string_agg(t::text, ' ') FROM (SELECT u::text FROM trust.used_token u"
        " UNION ALL SELECT b::text FROM trust.ballot b UNION ALL SELECT a::text FROM trust.audit_log a) AS t"
    ).fetchone()[0]
    assert "secret-token-id" not in dump


def test_ballot_table_has_no_time_and_no_link_columns(admin_conn):
    columns = [row[0] for row in admin_conn.execute(
        "SELECT column_name FROM information_schema.columns"
        " WHERE table_schema = 'trust' AND table_name = 'ballot' ORDER BY ordinal_position"
    )]
    assert columns == ["ballot_id", "election_id", "choice"]
    foreign_keys = admin_conn.execute(
        "SELECT count(*) FROM information_schema.table_constraints"
        " WHERE table_schema = 'trust' AND constraint_type = 'FOREIGN KEY'"
    ).fetchone()[0]
    assert foreign_keys == 0


@pytest.mark.parametrize("raw_token, raw_ballot", [
    (VALID, {"election_id": "election-1", "choice": "candidate-x"}),  # bad choice
    (VALID, {"election_id": "nope", "choice": "candidate-a"}),  # unknown election
    (VALID, {"election_id": "election-1", "choice": " candidate-a"}),  # no trimming
    (VALID, {"election_id": "election-1", "choice": "candidate-a", "x": 1}),  # extra field
    (VALID, None),  # no ballot
    ({"jti": "t", "election_id": "election-1"}, {"election_id": "election-1", "choice": "candidate-a"}),  # old mock
    ("not-a-token", {"election_id": "election-1", "choice": "candidate-a"}),
    ("", {"election_id": "election-1", "choice": "candidate-a"}),
    (None, {"election_id": "election-1", "choice": "candidate-a"}),
])
def test_bad_input_is_rejected_and_stores_nothing(app_conn, counts, token, raw_token, raw_ballot):
    if raw_token == VALID:
        raw_token = token()
    result = submit_ballot(app_conn, raw_token, raw_ballot)
    assert result["status"] == "REJECTED"
    assert counts() == {"used_token": 0, "ballot": 0, "audit_log": 0}


def test_two_votes_make_a_chain(vote, admin_conn):
    vote("candidate-a")
    vote("candidate-b")
    rows = admin_conn.execute(
        "SELECT seq, event_type, period, payload_hash, prev_hash, row_hash FROM trust.audit_log ORDER BY seq"
    ).fetchall()
    assert [row[0] for row in rows] == [1, 2]
    assert rows[0][4] == GENESIS_HASH
    assert rows[1][4] == rows[0][5]  # row 2 points to row 1
    for seq, event_type, period, payload_hash, prev_hash, row_hash in rows:
        assert event_type == "BALLOT_CAST"
        assert len(period) == 10  # whole UTC day, e.g. 2026-10-19
        assert compute_row_hash(prev_hash, make_log_row("election-1", seq, event_type, period, payload_hash)) == row_hash


def test_payload_hash_matches_the_stored_ballot(vote, admin_conn):
    vote("candidate-b")
    ballot_id, election_id, choice = admin_conn.execute("SELECT ballot_id, election_id, choice FROM trust.ballot").fetchone()
    payload_hash = admin_conn.execute("SELECT payload_hash FROM trust.audit_log").fetchone()[0]
    assert payload_hash == compute_payload_hash(make_ballot_row(str(ballot_id), election_id, choice))


def test_each_election_has_its_own_chain(vote, admin_conn):
    vote("candidate-a")
    vote("yes", election_id="referendum-1")
    vote("candidate-b")
    rows = admin_conn.execute("SELECT election_id, seq, prev_hash FROM trust.audit_log ORDER BY election_id, seq").fetchall()
    assert rows == [("election-1", 1, GENESIS_HASH), ("election-1", 2, rows[1][2]), ("referendum-1", 1, GENESIS_HASH)]


def test_norwegian_letters_survive_the_whole_way(vote, admin_conn):
    assert vote("blåbær", election_id="test-æøå") == RECORDED
    assert admin_conn.execute("SELECT election_id, choice FROM trust.ballot").fetchone() == ("test-æøå", "blåbær")


def test_ballot_ids_are_random_uuid_v4(vote, admin_conn):
    for _ in range(5):
        vote("candidate-a")
    versions = {row[0].version for row in admin_conn.execute("SELECT ballot_id FROM trust.ballot")}
    assert versions == {4}


def test_votes_at_the_same_time_keep_the_chain_intact(test_db, admin_conn, counts, token):
    """8 voters x 10 votes in parallel threads: no lost votes, no duplicate seq, valid links."""
    errors = []

    def voter():
        try:
            with db.connect("app", dbname=test_db) as conn:
                for _ in range(10):
                    result = submit_ballot(conn, token(), {"election_id": "election-1", "choice": "candidate-a"})
                    assert result == RECORDED
        except Exception as error:  # collected and checked below
            errors.append(error)

    threads = [threading.Thread(target=voter) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert counts() == {"used_token": 80, "ballot": 80, "audit_log": 80}
    rows = admin_conn.execute("SELECT seq, prev_hash, row_hash FROM trust.audit_log ORDER BY seq").fetchall()
    assert [row[0] for row in rows] == list(range(1, 81))
    assert all(rows[i][1] == rows[i - 1][2] for i in range(1, len(rows)))


def test_same_token_at_the_same_time_counts_only_once(test_db, admin_conn, counts, token):
    """8 parallel attempts with one token: exactly one vote is stored (no ballot stuffing)."""
    results, errors = [], []

    def voter():
        try:
            with db.connect("app", dbname=test_db) as conn:
                results.append(submit_ballot(conn, token(jti="one-token"), {"election_id": "election-1", "choice": "candidate-b"}))
        except Exception as error:  # collected and checked below
            errors.append(error)

    threads = [threading.Thread(target=voter) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert sorted(result["status"] for result in results) == ["ALREADY_VOTED"] * 7 + ["RECORDED"]
    assert counts() == {"used_token": 1, "ballot": 1, "audit_log": 1}


def test_a_failure_halfway_stores_nothing(vote, counts, monkeypatch):
    """All or nothing: if the last step fails, the token and the ballot are rolled back too."""
    def broken(*args):
        raise RuntimeError("simulated crash before the log row is written")
    monkeypatch.setattr(submit, "compute_row_hash", broken)
    with pytest.raises(RuntimeError):
        vote("candidate-a", jti="token-1")
    assert counts() == {"used_token": 0, "ballot": 0, "audit_log": 0}
    monkeypatch.undo()
    assert vote("candidate-a", jti="token-1") == RECORDED  # the token was not used up


def test_command_line_stores_one_vote(test_db, admin_conn, counts, monkeypatch, capsys, token):
    # Point the command line at the test database, so it cannot touch the dev database.
    monkeypatch.setattr(db, "database_name", lambda test=False: test_db)
    assert submit.main(["--election", "election-1", "--choice", "candidate-a"]) == 0
    assert submit.main(["--election", "election-1", "--choice", "candidate-b", "--token-id", "t1"]) == 0
    assert submit.main(["--election", "election-1", "--choice", "candidate-b", "--token-id", "t1"]) == 1
    assert submit.main(["--election", "election-1", "--choice", "candidate-a", "--token", token()]) == 0
    output = capsys.readouterr().out
    assert '{"status": "RECORDED"}' in output and '{"status": "ALREADY_VOTED"}' in output
    assert counts()["ballot"] == 3
