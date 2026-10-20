"""Checks the hash chain of one election and prints a report.

    python verify_chain.py --election election-1
    python verify_chain.py --election election-1 --write-anchor anchors/election-1.json
    python verify_chain.py --election election-1 --anchor anchors/election-1.json

Connects as sv_auditor, which can only read three views, and reads everything
in one REPEATABLE READ, READ ONLY snapshot, so votes arriving while the script
runs cannot cause false alarms. Then it runs eight checks:

  1 sequence      seq is 1..N without gaps            (deleted row in the middle)
  2 genesis       row 1 starts from 64 zeros          (replaced or deleted start)
  3 links         prev_hash = row_hash of row before  (deleted, moved or inserted row)
  4 row hashes    every row_hash recomputed           (changed log row)
  5 cross-check   ballots and log rows match 1:1      (changed, deleted or smuggled ballot)
  6 counts        used tokens = ballots = log rows    (ballot without token, deleted token)
  7 anchor        a saved (seq, row_hash) still holds (rewritten chain, cut-off tail)
  8 log setting   sv_app's statements are not logged  (warning only)

The chain is tamper-evident, not tamper-proof: someone with full write access
can rewrite the whole chain. Check 7 catches that, but only if an anchor was
saved outside the database (git, e-mail to the supervisor, published).

Exit code: 0 = no failures (warnings allowed), 1 = a check failed,
           2 = could not run (settings, connection, anchor file).
"""

import argparse
import json
import sys
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

import db
from canonical import GENESIS_HASH, compute_payload_hash, compute_row_hash, make_ballot_row, make_log_row

EVENT_BALLOT_CAST = "BALLOT_CAST"
SAFE_LOG_STATEMENT = {"none", "ddl"}
OK, FAIL, WARN, SKIP = "OK", "FAIL", "WARN", "SKIP"


def _some(items: list, limit: int = 5) -> str:
    """Show at most `limit` items, e.g. '3, 7, 9 (+2 more)'."""
    shown = ", ".join(str(item) for item in items[:limit])
    return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def _count(n: int, singular: str, plural: str) -> str:
    """'1 ballot', '2 ballots'."""
    return f"{n} {singular if n == 1 else plural}"


# ---------------------------------------------------------------------------
# Reading the data
# ---------------------------------------------------------------------------

@contextmanager
def read_snapshot(conn: psycopg.Connection):
    """One REPEATABLE READ, READ ONLY transaction: every query sees the same moment."""
    conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
    conn.read_only = True
    with conn.transaction():
        yield conn


def load_data(conn: psycopg.Connection, election_id: str) -> dict:
    """Read the log, the ballots, the token count and the log settings for one election."""
    with read_snapshot(conn), conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT election_id, seq, event_type, period, payload_hash, prev_hash, row_hash"
            " FROM trust.v_audit_log WHERE election_id = %s ORDER BY seq",
            (election_id,),
        )
        log_rows = cur.fetchall()
        cur.execute("SELECT ballot_id, election_id, choice FROM trust.v_ballot WHERE election_id = %s", (election_id,))
        ballots = [dict(row, ballot_id=str(row["ballot_id"])) for row in cur.fetchall()]
        cur.execute("SELECT used_tokens FROM trust.v_token_counts WHERE election_id = %s", (election_id,))
        row = cur.fetchone()
        token_count = row["used_tokens"] if row else 0
        cur.execute(
            "SELECT s.setdatabase <> 0 AS this_db_only, s.setconfig"
            " FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole"
            " WHERE r.rolname = %s AND s.setdatabase IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))",
            (db.APP_ROLE,),
        )
        app_settings = cur.fetchall()
        cur.execute("SELECT current_setting('log_statement') AS value")
        session_log_statement = cur.fetchone()["value"]
    return {
        "log_rows": log_rows,
        "ballots": ballots,
        "token_count": token_count,
        "app_log_statement": effective_app_log_statement(app_settings, session_log_statement),
    }


def effective_app_log_statement(app_settings: list[dict], session_value: str) -> str:
    """log_statement as sv_app gets it: role-in-database setting > role setting > server/database value."""
    def find(rows):
        for row in rows:
            for item in row["setconfig"] or []:
                name, _, value = item.partition("=")
                if name == "log_statement":
                    return value
        return None
    return (find([r for r in app_settings if r["this_db_only"]])
            or find([r for r in app_settings if not r["this_db_only"]])
            or session_value)


# ---------------------------------------------------------------------------
# The checks. Each one gets data and returns a list of problems (empty = OK),
# so the tests can call them without a database.
# ---------------------------------------------------------------------------

def check_sequence(log_rows: list[dict]) -> list[str]:
    """1: seq must be 1, 2, ..., N without gaps."""
    seqs = [row["seq"] for row in log_rows]
    if not seqs:
        return []
    missing = sorted(set(range(1, max(seqs) + 1)) - set(seqs))
    return [f"{_count(len(missing), 'missing seq number', 'missing seq numbers')}: {_some(missing, 10)}"] if missing else []


def check_genesis(log_rows: list[dict]) -> list[str]:
    """2: the row with seq 1 must exist and start from GENESIS_HASH."""
    if not log_rows:
        return []
    first = log_rows[0]
    if first["seq"] != 1:
        return [f"there is no row with seq 1 (the chain starts at seq {first['seq']})"]
    if first["prev_hash"] != GENESIS_HASH:
        return ["row 1 does not start from the genesis value (64 zeros)"]
    return []


def check_links(log_rows: list[dict]) -> list[str]:
    """3: each row's prev_hash must equal the row_hash of the row before it."""
    broken = [row["seq"] for before, row in zip(log_rows, log_rows[1:]) if row["prev_hash"] != before["row_hash"]]
    return [f"{_count(len(broken), 'broken link', 'broken links')}, at seq {_some(broken)}"] if broken else []


def check_row_hashes(log_rows: list[dict]) -> list[str]:
    """4: recompute every row_hash from the row's own fields and compare."""
    wrong = []
    for row in log_rows:
        log_row = make_log_row(row["election_id"], row["seq"], row["event_type"], row["period"], row["payload_hash"])
        if compute_row_hash(row["prev_hash"], log_row) != row["row_hash"]:
            wrong.append(row["seq"])
    if not wrong:
        return []
    return [f"{_count(len(wrong), 'row whose', 'rows whose')} row_hash does not match the content, at seq {_some(wrong)}"]


def check_ballots(log_rows: list[dict], ballots: list[dict]) -> list[str]:
    """5: every ballot has exactly one BALLOT_CAST row with its payload_hash, and the other way round."""
    ballot_hashes = Counter(
        compute_payload_hash(make_ballot_row(b["ballot_id"], b["election_id"], b["choice"])) for b in ballots
    )
    log_hashes = Counter(row["payload_hash"] for row in log_rows if row["event_type"] == EVENT_BALLOT_CAST)
    without_log = ballot_hashes - log_hashes
    without_ballot = log_hashes - ballot_hashes
    problems = []
    if without_log:
        problems.append(f"{_count(sum(without_log.values()), 'ballot', 'ballots')} without a log entry")
    if without_ballot:
        seqs = [row["seq"] for row in log_rows if row["payload_hash"] in without_ballot]
        count = _count(sum(without_ballot.values()), "log entry", "log entries")
        problems.append(f"{count} without a matching ballot, at seq {_some(seqs)}")
    return problems


def check_counts(token_count: int, log_rows: list[dict], ballots: list[dict]) -> list[str]:
    """6: the number of used tokens, ballots and BALLOT_CAST rows must be the same."""
    cast = sum(1 for row in log_rows if row["event_type"] == EVENT_BALLOT_CAST)
    if token_count == len(ballots) == cast:
        return []
    return [f"used tokens {token_count}, ballots {len(ballots)}, BALLOT_CAST log rows {cast}"]


def check_anchor(log_rows: list[dict], anchor: dict, election_id: str) -> list[str]:
    """7: the row at the anchor's seq must still have the anchor's row_hash."""
    if anchor["election_id"] != election_id:
        return [f"the anchor is for election {anchor['election_id']!r}, not {election_id!r}"]
    by_seq = {row["seq"]: row for row in log_rows}
    row = by_seq.get(anchor["seq"])
    if row is None:
        return [f"row {anchor['seq']} from the anchor is missing: the chain is shorter than when the anchor was saved"]
    if row["row_hash"] != anchor["row_hash"]:
        return [f"row {anchor['seq']} differs from the anchor: the chain has been rewritten"]
    return []


def check_log_setting(app_log_statement: str) -> list[str]:
    """8 (warning): sv_app's SQL, with token hash and choice, must not go to the server log."""
    if app_log_statement in SAFE_LOG_STATEMENT:
        return []
    return [f"log_statement for sv_app is {app_log_statement!r}: the server log may link tokens and ballots"]


def run_checks(data: dict, anchor: dict | None, election_id: str) -> list[tuple]:
    """Run all checks; return (number, status, name, detail, problems) for each.

    The detail text describes a passed or skipped check and is not shown on failure.
    """
    rows, ballots = data["log_rows"], data["ballots"]
    n, empty = len(rows), "no log rows yet"
    checks = [
        (1, "sequence", check_sequence(rows), f"1..{n} without gaps" if n else empty),
        (2, "genesis", check_genesis(rows), "row 1 starts from 64 zeros" if n else empty),
        (3, "links", check_links(rows), "each prev_hash matches the row before" if n else empty),
        (4, "row hashes", check_row_hashes(rows), f"all {n} recomputed and equal" if n else empty),
        (5, "ballot cross-check", check_ballots(rows, ballots),
         f"{len(ballots)} ballots and {n} log rows match one to one"),
        (6, "counts", check_counts(data["token_count"], rows, ballots),
         f"tokens = ballots = log rows = {len(ballots)}"),
    ]
    results = [(num, FAIL if problems else OK, name, detail, problems) for num, name, problems, detail in checks]
    if anchor is None:
        results.append((7, SKIP, "anchor", "no anchor given", []))
    else:
        problems = check_anchor(rows, anchor, election_id)
        results.append((7, FAIL if problems else OK, "anchor",
                        f"row {anchor['seq']} unchanged since the anchor was saved", problems))
    problems = check_log_setting(data["app_log_statement"])
    results.append((8, WARN if problems else OK, "log setting",
                    f"log_statement for sv_app is {data['app_log_statement']!r}", problems))
    return results


def format_report(election_id: str, data: dict, results: list[tuple]) -> str:
    """The text report printed by main()."""
    lines = [
        "SecureVote Trust - chain verification",
        f"Election: {election_id}   Log rows: {len(data['log_rows'])}   "
        f"Ballots: {len(data['ballots'])}   Used tokens: {data['token_count']}",
    ]
    if not data["log_rows"] and not data["ballots"] and not data["token_count"]:
        lines.append("Note: no data found for this election. Check the election id.")
    for num, status, name, detail, problems in results:
        line = f"{'[' + status + ']':<7}{num} {name}"
        lines.append(f"{line}: {detail}" if status in (OK, SKIP) else line)
        lines.extend(f"         - {problem}" for problem in problems)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Anchors: a copy of (seq, row_hash) stored outside the database
# ---------------------------------------------------------------------------

def load_anchor(path: str) -> dict:
    """Read and validate an anchor file."""
    anchor = json.loads(Path(path).read_text(encoding="utf-8"))
    valid = (
        isinstance(anchor, dict)
        and isinstance(anchor.get("election_id"), str)
        and isinstance(anchor.get("seq"), int) and not isinstance(anchor.get("seq"), bool)
        and isinstance(anchor.get("row_hash"), str) and len(anchor["row_hash"]) == 64
    )
    if not valid:
        raise ValueError(f"{path} is not a valid anchor file")
    return anchor


def write_anchor(path: str, election_id: str, log_rows: list[dict]) -> dict:
    """Save the last seq and row_hash of the chain to a JSON file."""
    last = log_rows[-1]
    anchor = {"election_id": election_id, "seq": last["seq"], "row_hash": last["row_hash"]}
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(anchor, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    return anchor


def main(argv: list[str] | None = None) -> int:
    """Verify one election from the command line. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Verify the SecureVote Trust hash chain of one election.")
    parser.add_argument("--election", required=True, help="election id, e.g. election-1")
    parser.add_argument("--anchor", help="check against this anchor file")
    parser.add_argument("--write-anchor", help="save the last seq and row_hash to this file if all checks pass")
    args = parser.parse_args(argv)

    anchor = None
    try:
        if args.anchor:
            anchor = load_anchor(args.anchor)
        elif args.write_anchor and Path(args.write_anchor).exists():
            # An anchor may only move forward: the old one must still hold before it is replaced.
            anchor = load_anchor(args.write_anchor)
    except (OSError, ValueError) as error:
        print(f"Error: could not read the anchor file: {error}")
        return 2

    try:
        with db.connect("auditor") as conn:
            data = load_data(conn, args.election)
    except (RuntimeError, psycopg.Error) as error:
        print(f"Error: {error}")
        return 2

    results = run_checks(data, anchor, args.election)
    print(format_report(args.election, data, results))
    statuses = {result[1] for result in results}

    if FAIL in statuses:
        print("RESULT: FAILED (exit code 1)")
        if args.write_anchor:
            print("Anchor not written, because a check failed.")
        return 1
    print("RESULT: PASSED with warnings (exit code 0)" if WARN in statuses else "RESULT: PASSED (exit code 0)")

    if args.write_anchor:
        if not data["log_rows"]:
            print("Anchor not written: there are no log rows yet.")
            return 2
        saved = write_anchor(args.write_anchor, args.election, data["log_rows"])
        print(f"Anchor written to {args.write_anchor} (seq {saved['seq']}). "
              "Store it outside the database: commit it to git or send it to the supervisor.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
