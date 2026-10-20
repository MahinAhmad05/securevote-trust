"""Tests for verify_chain.py.

Part 1 calls the check functions directly with rows built in memory (no database).
Part 2 simulates attacks by a superuser on the test database, the way a real
superuser could: switch the append-only triggers off and change the tables.
Part 3 tests the command line, the anchor and the read snapshot.
"""

import json

import psycopg
import pytest

import db
import verify_chain
from canonical import GENESIS_HASH, compute_payload_hash, compute_row_hash, make_ballot_row, make_log_row
from verify_chain import FAIL, OK, SKIP, WARN, load_data, run_checks

ELECTION = "election-1"


def statuses(results) -> dict:
    """{check number: status} from run_checks()."""
    return {num: status for num, status, *_ in results}


def failed(results) -> set:
    """The numbers of the checks that failed."""
    return {num for num, status, *_ in results if status == FAIL}


# ---------------------------------------------------------------------------
# Part 1: the check functions on data built in memory
# ---------------------------------------------------------------------------

def build_chain(n: int) -> tuple[list[dict], list[dict]]:
    """n ballots and their correct log rows, built with the same rules as submit.py."""
    log_rows, ballots, prev_hash = [], [], GENESIS_HASH
    for seq in range(1, n + 1):
        ballot = make_ballot_row(f"00000000-0000-4000-8000-{seq:012d}", ELECTION, "candidate-a")
        payload_hash = compute_payload_hash(ballot)
        log_row = make_log_row(ELECTION, seq, "BALLOT_CAST", "2026-10-19", payload_hash)
        row_hash = compute_row_hash(prev_hash, log_row)
        log_rows.append({"election_id": ELECTION, "seq": seq, "event_type": "BALLOT_CAST", "period": "2026-10-19",
                         "payload_hash": payload_hash, "prev_hash": prev_hash, "row_hash": row_hash})
        ballots.append(ballot)
        prev_hash = row_hash
    return log_rows, ballots


def data_for(log_rows, ballots, token_count=None, log_statement="none") -> dict:
    """The dict load_data() would return."""
    count = len(ballots) if token_count is None else token_count
    return {"log_rows": log_rows, "ballots": ballots, "token_count": count, "app_log_statement": log_statement}


def test_correct_chain_passes():
    log_rows, ballots = build_chain(5)
    results = run_checks(data_for(log_rows, ballots), None, ELECTION)
    assert statuses(results) == {1: OK, 2: OK, 3: OK, 4: OK, 5: OK, 6: OK, 7: SKIP, 8: OK}


def test_empty_election_passes():
    assert failed(run_checks(data_for([], []), None, ELECTION)) == set()


def test_gap_in_the_sequence_is_found():
    log_rows, _ = build_chain(5)
    del log_rows[2]
    assert verify_chain.check_sequence(log_rows) == ["1 missing seq number: 3"]


def test_wrong_genesis_is_found():
    log_rows, _ = build_chain(2)
    log_rows[0]["prev_hash"] = "1" * 64
    assert verify_chain.check_genesis(log_rows) != []


def test_changed_period_is_found_by_the_row_hash():
    log_rows, _ = build_chain(3)
    log_rows[1]["period"] = "2026-10-20"
    assert "at seq 2" in verify_chain.check_row_hashes(log_rows)[0]


def test_unsafe_log_setting_is_only_a_warning():
    log_rows, ballots = build_chain(2)
    results = run_checks(data_for(log_rows, ballots, log_statement="all"), None, ELECTION)
    assert statuses(results)[8] == WARN
    assert failed(results) == set()


def test_effective_log_setting_follows_postgresql_precedence():
    role = {"this_db_only": False, "setconfig": ["log_statement=none"]}
    role_in_db = {"this_db_only": True, "setconfig": ["log_statement=all"]}
    assert verify_chain.effective_app_log_statement([role], "all") == "none"
    assert verify_chain.effective_app_log_statement([role, role_in_db], "none") == "all"
    assert verify_chain.effective_app_log_statement([], "mod") == "mod"


def test_anchor_for_another_election_fails():
    log_rows, ballots = build_chain(2)
    anchor = {"election_id": "other", "seq": 2, "row_hash": log_rows[1]["row_hash"]}
    assert failed(run_checks(data_for(log_rows, ballots), anchor, ELECTION)) == {7}


# ---------------------------------------------------------------------------
# Part 2: attacks on the test database
# ---------------------------------------------------------------------------

@pytest.fixture
def five_votes(vote):
    """Five stored votes in election-1."""
    for choice in ["candidate-a", "candidate-b", "candidate-a", "candidate-a", "candidate-b"]:
        assert vote(choice)["status"] == "RECORDED"


@pytest.fixture
def verify(test_db):
    """Run the checks as sv_auditor, the way verify_chain.py does."""
    def _verify(anchor=None):
        with db.connect("auditor", dbname=test_db) as conn:
            return run_checks(load_data(conn, ELECTION), anchor, ELECTION)
    return _verify


def anchor_now(admin_conn) -> dict:
    """An anchor for the current last row, as --write-anchor would save it."""
    seq, row_hash = admin_conn.execute(
        "SELECT seq, row_hash FROM trust.audit_log WHERE election_id = %s ORDER BY seq DESC LIMIT 1", (ELECTION,)
    ).fetchone()
    return {"election_id": ELECTION, "seq": seq, "row_hash": row_hash}


def test_untouched_chain_passes(five_votes, verify):
    results = verify()
    assert failed(results) == set()
    assert statuses(results)[7] == SKIP


def test_changed_vote_is_found(five_votes, tamper, verify):
    tamper("UPDATE trust.ballot SET choice = 'candidate-b' WHERE ballot_id = "
           "(SELECT ballot_id FROM trust.ballot WHERE choice = 'candidate-a' LIMIT 1)")
    assert failed(verify()) == {5}


def test_changed_payload_hash_in_the_log_is_found(five_votes, tamper, verify):
    tamper("UPDATE trust.audit_log SET payload_hash = %s WHERE seq = 2", ("f" * 64,))
    assert failed(verify()) == {4, 5}


def test_deleted_log_row_is_found(five_votes, tamper, verify):
    tamper("DELETE FROM trust.audit_log WHERE seq = 3")
    assert failed(verify()) == {1, 3, 5, 6}


def test_smuggled_ballot_without_token_and_log_is_found(five_votes, tamper, verify):
    tamper("INSERT INTO trust.ballot VALUES (gen_random_uuid(), %s, 'candidate-b')", (ELECTION,))
    assert failed(verify()) == {5, 6}


def test_deleted_ballot_is_found(five_votes, tamper, verify):
    tamper("DELETE FROM trust.ballot WHERE ballot_id = (SELECT ballot_id FROM trust.ballot LIMIT 1)")
    assert failed(verify()) == {5, 6}


def test_deleted_token_is_found(five_votes, tamper, verify):
    tamper("DELETE FROM trust.used_token WHERE token_hash = (SELECT token_hash FROM trust.used_token LIMIT 1)")
    assert failed(verify()) == {6}


def test_rewritten_chain_passes_without_anchor_but_fails_with_it(five_votes, admin_conn, tamper, verify):
    anchor = anchor_now(admin_conn)
    # The attacker changes one vote and then recomputes the whole chain.
    ballot_id, election_id, choice = admin_conn.execute(
        "SELECT ballot_id, election_id, choice FROM trust.ballot WHERE choice = 'candidate-a' LIMIT 1"
    ).fetchone()
    old_hash = compute_payload_hash(make_ballot_row(str(ballot_id), election_id, choice))
    new_hash = compute_payload_hash(make_ballot_row(str(ballot_id), election_id, "candidate-b"))
    tamper("UPDATE trust.ballot SET choice = 'candidate-b' WHERE ballot_id = %s", (ballot_id,))
    tamper("UPDATE trust.audit_log SET payload_hash = %s WHERE payload_hash = %s", (new_hash, old_hash))
    rows = admin_conn.execute(
        "SELECT seq, period, payload_hash FROM trust.audit_log WHERE election_id = %s ORDER BY seq", (ELECTION,)
    ).fetchall()
    prev_hash = GENESIS_HASH
    for seq, period, payload_hash in rows:
        row_hash = compute_row_hash(prev_hash, make_log_row(ELECTION, seq, "BALLOT_CAST", period, payload_hash))
        tamper("UPDATE trust.audit_log SET prev_hash = %s, row_hash = %s WHERE seq = %s", (prev_hash, row_hash, seq))
        prev_hash = row_hash

    assert failed(verify()) == set()       # every internal check is fooled
    assert failed(verify(anchor)) == {7}   # the anchor outside the database is not


def test_cut_off_tail_passes_without_anchor_but_fails_with_it(five_votes, admin_conn, tamper, verify):
    anchor = anchor_now(admin_conn)
    # The attacker removes the last two votes and two token rows, so all counts still match.
    last_two = admin_conn.execute("SELECT payload_hash FROM trust.audit_log WHERE seq > 3").fetchall()
    for ballot_id, election_id, choice in admin_conn.execute("SELECT * FROM trust.ballot").fetchall():
        if (compute_payload_hash(make_ballot_row(str(ballot_id), election_id, choice)),) in last_two:
            tamper("DELETE FROM trust.ballot WHERE ballot_id = %s", (ballot_id,))
    tamper("DELETE FROM trust.audit_log WHERE seq > 3")
    tamper("DELETE FROM trust.used_token WHERE token_hash IN (SELECT token_hash FROM trust.used_token LIMIT 2)")

    assert failed(verify()) == set()
    assert failed(verify(anchor)) == {7}


def test_anchor_still_holds_when_the_election_grows(five_votes, admin_conn, vote, verify):
    anchor = anchor_now(admin_conn)
    vote("candidate-a")
    vote("candidate-b")
    assert failed(verify(anchor)) == set()


# ---------------------------------------------------------------------------
# Part 3: command line, anchor files and the read snapshot
# ---------------------------------------------------------------------------

@pytest.fixture
def cli(test_db, monkeypatch, capsys):
    """Run verify_chain.main() against the test database; returns (exit code, printed text)."""
    monkeypatch.setattr(db, "database_name", lambda test=False: test_db)

    def _cli(*args):
        code = verify_chain.main(["--election", ELECTION, *args])
        return code, capsys.readouterr().out
    return _cli


def test_cli_ok_gives_exit_code_0(five_votes, cli):
    code, out = cli()
    assert code == 0
    assert "RESULT: PASSED" in out and "[FAIL]" not in out


def test_cli_failure_gives_exit_code_1(five_votes, tamper, cli):
    tamper("UPDATE trust.audit_log SET period = '2000-01-01' WHERE seq = 1")
    code, out = cli()
    assert code == 1
    assert "[FAIL] 4 row hashes\n" in out and "RESULT: FAILED" in out


def test_cli_writes_and_checks_an_anchor(five_votes, cli, tmp_path):
    path = tmp_path / "anchor.json"
    code, out = cli("--write-anchor", str(path))
    assert code == 0 and "Anchor written" in out
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["election_id"] == ELECTION and saved["seq"] == 5 and len(saved["row_hash"]) == 64
    code, out = cli("--anchor", str(path))
    assert code == 0 and "[OK]   7 anchor: row 5 unchanged since the anchor was saved" in out


def test_cli_does_not_write_an_anchor_for_a_broken_chain(five_votes, tamper, cli, tmp_path):
    tamper("DELETE FROM trust.audit_log WHERE seq = 2")
    path = tmp_path / "anchor.json"
    code, out = cli("--write-anchor", str(path))
    assert code == 1 and "Anchor not written" in out
    assert not path.exists()


def test_cli_checks_the_old_anchor_before_replacing_it(five_votes, admin_conn, tamper, cli, tmp_path):
    path = tmp_path / "anchor.json"
    assert cli("--write-anchor", str(path))[0] == 0
    tamper("DELETE FROM trust.audit_log WHERE seq > 3")
    tamper("DELETE FROM trust.ballot WHERE ballot_id IN (SELECT ballot_id FROM trust.ballot LIMIT 2)")
    tamper("DELETE FROM trust.used_token WHERE token_hash IN (SELECT token_hash FROM trust.used_token LIMIT 2)")
    code, out = cli("--write-anchor", str(path))
    assert code == 1 and "[FAIL] 7" in out
    assert json.loads(path.read_text(encoding="utf-8"))["seq"] == 5  # the old anchor is kept


def test_cli_rejects_a_broken_anchor_file(five_votes, cli, tmp_path):
    path = tmp_path / "anchor.json"
    path.write_text('{"seq": "five"}', encoding="utf-8")
    assert cli("--anchor", str(path))[0] == 2


def test_verifier_reads_one_read_only_snapshot(auditor_conn):
    with verify_chain.read_snapshot(auditor_conn):
        isolation = auditor_conn.execute("SELECT current_setting('transaction_isolation')").fetchone()[0]
        read_only = auditor_conn.execute("SELECT current_setting('transaction_read_only')").fetchone()[0]
    assert (isolation, read_only) == ("repeatable read", "on")


def test_votes_during_verification_do_not_change_what_it_sees(five_votes, auditor_conn, vote):
    with verify_chain.read_snapshot(auditor_conn):
        before = auditor_conn.execute("SELECT count(*) FROM trust.v_audit_log").fetchone()[0]
        vote("candidate-a")  # committed by another connection in the middle of the check
        after = auditor_conn.execute("SELECT count(*) FROM trust.v_audit_log").fetchone()[0]
    assert before == after == 5
