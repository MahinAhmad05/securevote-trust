"""Receives and stores one authorised vote.

The core is submit_ballot(conn, raw_token, raw_ballot). Later it will be called
by Group E's backend (or wrapped in a small HTTP endpoint); today it is called
by the tests, or from the terminal with a random mock token:

    python submit.py --election election-1 --choice candidate-a
    python submit.py --election election-1 --choice candidate-b --token-id my-test-token

What happens, all in one transaction (everything is stored, or nothing):
  1. The token and the ballot are checked (adapters.py).
  2. A lock per election makes votes for the same election take turns, so two
     votes can never get the same place in the hash chain.
  3. The token hash goes into used_token. If it is already there, the vote is
     refused as ALREADY_VOTED and nothing is stored.
  4. The ballot goes into ballot, with a random id and no time.
  5. A new row is added to the hash chain in audit_log.
The answer is only a status. No ballot id or hash is returned, so a voter
cannot prove to anyone else what they voted (protects against vote buying).
"""

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone

import psycopg

import db
from adapters import InvalidInput, parse_ballot, parse_token
from canonical import (
    GENESIS_HASH,
    compute_payload_hash,
    compute_row_hash,
    compute_token_hash,
    make_ballot_row,
    make_log_row,
)

EVENT_BALLOT_CAST = "BALLOT_CAST"
# Time resolution of audit_log.period. The group chose a whole UTC day.
# A whole hour would be "%Y-%m-%dT%H": more precise audit, weaker secrecy in small elections.
PERIOD_FORMAT = "%Y-%m-%d"


def current_period() -> str:
    """The current UTC period as text, e.g. '2026-10-19'."""
    return datetime.now(timezone.utc).strftime(PERIOD_FORMAT)


def submit_ballot(conn: psycopg.Connection, raw_token, raw_ballot) -> dict:
    """Store one vote. Returns {"status": "RECORDED" | "ALREADY_VOTED" | "REJECTED", ...}.

    Use a connection from db.connect("app") (autocommit, READ COMMITTED). If the
    caller already has a transaction open, the vote is stored when the caller commits.
    """
    try:
        token_id, token_election = parse_token(raw_token)
        election_id, choice = parse_ballot(raw_ballot)
    except InvalidInput as error:
        return {"status": "REJECTED", "reason": str(error)}
    if token_election != election_id:
        return {"status": "REJECTED", "reason": "token and ballot are for different elections"}

    token_hash = compute_token_hash(token_id)
    ballot_id = uuid.uuid4()  # random, carries no time and no order
    payload_hash = compute_payload_hash(make_ballot_row(str(ballot_id), election_id, choice))

    with conn.transaction(), conn.cursor() as cur:
        # One lock per election, released automatically at COMMIT or ROLLBACK.
        # hashtext() turns the election id into a lock number; if two elections
        # ever get the same number, they only wait for each other a little.
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (election_id,))

        # ON CONFLICT DO NOTHING turns a reused token into "0 rows inserted"
        # instead of an error, so no error line is written to the server log.
        cur.execute(
            "INSERT INTO trust.used_token (election_id, token_hash) VALUES (%s, %s) ON CONFLICT DO NOTHING",
            (election_id, token_hash),
        )
        if cur.rowcount == 0:
            return {"status": "ALREADY_VOTED"}

        cur.execute(
            "INSERT INTO trust.ballot (ballot_id, election_id, choice) VALUES (%s, %s, %s)",
            (ballot_id, election_id, choice),
        )

        cur.execute(
            "SELECT seq, row_hash FROM trust.audit_log WHERE election_id = %s ORDER BY seq DESC LIMIT 1",
            (election_id,),
        )
        last = cur.fetchone()
        seq, prev_hash = (last[0] + 1, last[1]) if last else (1, GENESIS_HASH)
        period = current_period()
        log_row = make_log_row(election_id, seq, EVENT_BALLOT_CAST, period, payload_hash)
        row_hash = compute_row_hash(prev_hash, log_row)
        cur.execute(
            "INSERT INTO trust.audit_log"
            " (election_id, seq, event_type, period, payload_hash, prev_hash, row_hash)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (election_id, seq, EVENT_BALLOT_CAST, period, payload_hash, prev_hash, row_hash),
        )
    return {"status": "RECORDED"}


def main(argv: list[str] | None = None) -> int:
    """Store one vote from the terminal with a mock token. Returns 0 if recorded, else 1."""
    parser = argparse.ArgumentParser(description="Store one vote with a mock token (for testing).")
    parser.add_argument("--election", required=True, help="election id, e.g. election-1")
    parser.add_argument("--choice", required=True, help="the option to vote for, e.g. candidate-a")
    parser.add_argument("--token-id", help="mock token id (jti); a random one is used if left out")
    args = parser.parse_args(argv)

    raw_token = {"jti": args.token_id or uuid.uuid4().hex, "election_id": args.election}
    raw_ballot = {"election_id": args.election, "choice": args.choice}
    try:
        with db.connect("app") as conn:
            result = submit_ballot(conn, raw_token, raw_ballot)
    except (RuntimeError, psycopg.Error) as error:
        print(f"Error: {error}")
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["status"] == "RECORDED" else 1


if __name__ == "__main__":
    sys.exit(main())
