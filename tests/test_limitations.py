"""Known limitations, written as tests so the claims in the report are checked.

These tests PASS when the limitation is still there. If one starts to fail,
the design has changed and the README section "What the design does not
protect against" must be updated.
"""

from canonical import compute_payload_hash, compute_token_hash, make_ballot_row
from submit import submit_ballot

VOTES = {"token-1": "candidate-a", "token-2": "candidate-b", "token-3": "candidate-b", "token-4": "candidate-a"}


def test_superuser_can_link_token_hash_and_ballot_via_xmin(vote, admin_conn):
    """Finding 1: token and ballot are stored in the same transaction, so they share xmin.

    A database superuser can therefore link a ballot to a token HASH. This is
    not a link to a person, as long as Group B does not store which token was
    issued to which voter.
    """
    for jti, choice in VOTES.items():
        vote(choice, jti=jti)
    linked = dict(admin_conn.execute(
        "SELECT t.token_hash, b.choice FROM trust.used_token t JOIN trust.ballot b ON t.xmin = b.xmin"
    ).fetchall())
    assert linked == {compute_token_hash(jti): choice for jti, choice in VOTES.items()}


def test_auditor_can_see_the_order_of_ballots_through_the_chain(vote, auditor_conn):
    """Finding 2: integrity needs an order. seq + payload_hash tell the auditor which ballot came N-th.

    This is harmless alone, but dangerous next to any list of who voted when
    (such as a per-voter voted_time in Group B's tables).
    """
    order = ["candidate-b", "candidate-a", "candidate-a", "candidate-b"]
    for choice in order:
        vote(choice)
    by_hash = {
        compute_payload_hash(make_ballot_row(str(ballot_id), election_id, choice)): choice
        for ballot_id, election_id, choice in auditor_conn.execute("SELECT * FROM trust.v_ballot").fetchall()
    }
    log = auditor_conn.execute("SELECT payload_hash FROM trust.v_audit_log ORDER BY seq").fetchall()
    assert [by_hash[payload_hash] for (payload_hash,) in log] == order


def test_superuser_can_switch_off_the_triggers(vote, tamper, admin_conn):
    """The triggers are a safety net, not a wall: replica mode skips them. Only an anchor reveals this."""
    vote("candidate-a")
    assert tamper("UPDATE trust.ballot SET choice = 'candidate-b'") == 1
    assert admin_conn.execute("SELECT choice FROM trust.ballot").fetchone()[0] == "candidate-b"


def test_a_token_is_not_bound_to_an_election(app_conn, token, ballot):
    """Group B's tokens hold only jti, iat and exp: they do not say which election they are for.

    So a token that Group B issued for election-1 is also accepted in
    referendum-1, and a voter who may vote in one election can vote in
    another. One token still gives only one vote in total, because used_token
    is unique across elections. If Group B adds an election_id claim,
    submit_ballot() checks it and this test must be updated.
    """
    issued_for_election_1 = token()  # Group B knows the election, but the token does not say it
    assert submit_ballot(app_conn, issued_for_election_1, ballot("yes", "referendum-1")) == {"status": "RECORDED"}
    assert submit_ballot(app_conn, issued_for_election_1, ballot()) == {"status": "ALREADY_VOTED"}
