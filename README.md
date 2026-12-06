# SecureVote Trust

Tamper-evident ballot storage for an online voting MVP, built with Python and
PostgreSQL. Ballots are stored so that they cannot be linked to the voter, and
any later change to the stored votes is **detectable**.

> **Team project.** Built by Group D (SecureVote Trust) in the course DATA3710
> IT Project in Practice at OsloMet - Oslo Metropolitan University, autumn 2026.
> SecureVote was an international project with the Portuguese partners Speak Out
> and ZEEKO, in which five student teams each built one part of a shared MVP.
> This repository contains only the Trust component.

## About the project

- **SecureVote** is an MVP for secure online voting in organizational elections,
  membership votes and simulated referendums. Legally binding elections were
  out of scope. Five teams built it together: Platform (A), Identity (B),
  Experience (C), Trust (D) and Core (E).
- **Trust's job** is to receive an authorized vote, store it with no link to the
  voter, and make any later change detectable, without inventing new
  cryptography.
- **Group D:** Mahin Ahmad, Henni Abdul-Hafiz (team lead), Batin Gökgül,
  Abdallah Isifan and Las Ali.
- **My role (Mahin Ahmad):** co-developed the component, was responsible for the
  analysis of how vote integrity is protected (hash chain instead of
  blockchain), integrated Group B's signed vote tokens, wrote the setup guide
  for the team, coordinated interfaces with the other teams and co-wrote the
  final report.

## Highlights

- One SHA-256 hash chain per election, with canonical JSON and a verifier that
  runs eight checks.
- Append-only storage in three layers: privileges, triggers (also for the table
  owner) and detection with an anchor kept outside the database.
- Identity separated from the ballot: ES256-signed one-time vote tokens, three
  tables without foreign keys, random UUIDs and no timestamp on the ballot.
- Double voting stopped atomically, also under concurrent requests.
- 158 automated tests, including simulated attacks by a database superuser and
  tests that document the known limitations.

## About this repository

- The code was extracted with its commit history from the teams' shared
  SecureVote repository. Code from the other teams is not included.
- The three contract tests in `tests/test_identity_contract.py` run Group B's
  own token code and are skipped here, so a test run shows 155 passed and
  3 skipped.
- The ballot format from Group E (Core) was not final when the project ended,
  so ballots are still mocked in `adapters.py`, the only file that would change.
- Developed with AI assistance (Claude) for brainstorming, design review and
  code drafts. All code was reviewed, tested and adapted by the team.
- This is graded coursework. If you are a student, do not submit it as your own
  work.

## Files

| File | What it does |
| --- | --- |
| `sql/schema.sql` | Tables, views, append-only triggers and privileges (schema `trust`) |
| `setup_db.py` | Creates the roles, both databases and the tables. Safe to run again |
| `db.py` | Opens database connections from the settings in `.env`. The only file that reads passwords |
| `canonical.py` | The hash rules: canonical JSON, SHA-256, genesis value |
| `adapters.py` | Checks Group B's vote token (signature, expiry) and the ballot. The ballot is a **mock** (see above) |
| `dev_identity.py` | Local test Identity: signs tokens like Group B on your own PC, for tests and demos |
| `submit.py` | `submit_ballot()`: stores one vote. Can also be run from the terminal |
| `verify_chain.py` | Checks the chain of one election and prints a report |
| `anchors/` | Anchor files (see `anchors/README.md`) |
| `tests/` | 158 tests: hash rules, submission, vote tokens, Group B's own token code, lock-down, verification, known limitations |
| `ci-draft/trust-ci.yml` | Proposed GitHub Actions workflow for the shared repository (not active here) |

## Setup (Windows)

Tested with Python 3.14 + PostgreSQL 18 and with Python 3.10 + PostgreSQL 16.
Python 3.10 is the minimum (required by psycopg 3.3).

You need Git, VS Code with the Python extension, Python 3.14 and PostgreSQL 18
running on port 5432. In a terminal in VS Code:

```
cd securevote-trust
py -3.14 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

Open `.env` and fill in:

- `ADMIN_PASSWORD`: the password of your `postgres` user.
- `APP_PASSWORD` and `AUDITOR_PASSWORD`: two new passwords you choose.

`IDENTITY_JWKS` can stay as it is: it points to the local test Identity.

Then:

```
python setup_db.py
pytest
```

155 passed and 3 skipped means the setup is done. `setup_db.py` creates the
databases `securevote_trust` (for you) and `securevote_trust_test` (emptied by
the tests before every test). Running it again keeps all data.

If `.venv\Scripts\activate` says "running scripts is disabled", run once:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

## Everyday use

```
python submit.py --election election-1 --choice candidate-a
python submit.py --election election-1 --choice candidate-b --token-id my-token
python submit.py --election election-1 --choice candidate-a --token <token from Group B>
python dev_identity.py
python verify_chain.py --election election-1
python verify_chain.py --election election-1 --write-anchor anchors/election-1.json
python verify_chain.py --election election-1 --anchor anchors/election-1.json
python setup_db.py --reset
```

- `submit.py` gets a signed token from the local test Identity unless you give
  `--token` (a real token from Group B). `--token-id` chooses the token id of
  the test token: give the same `--token-id` twice to see a double vote being
  refused.
- `dev_identity.py` prints one token from the local test Identity. The first
  time, it makes a key pair in `dev-identity/` (ignored by git).
- Mock elections and options are in `adapters.py` (`election-1`,
  `referendum-1`, `test-æøå`).
- `verify_chain.py` exits with 0 when all checks pass (warnings allowed),
  1 when a check fails, and 2 when it could not run.
- `setup_db.py --reset` deletes all Trust data in both databases and asks
  you to type `reset` first.
- In pgAdmin: right-click Databases and choose Refresh, then
  `securevote_trust` > Schemas > `trust` > Tables.

## How it works

### Separating identity from the ballot

Three tables in schema `trust`, with no foreign keys between them:

| Table | Contains | Does not contain |
| --- | --- | --- |
| `used_token` | `election_id`, `token_hash` | the token, a user id, a time |
| `ballot` | `ballot_id` (random UUID v4), `election_id`, `choice` | token, time, sequence number |
| `audit_log` | `election_id`, `seq`, `event_type`, `period` (UTC day), `payload_hash`, `prev_hash`, `row_hash` | the ballot itself, the token |

The primary key of `used_token` makes the database refuse a token that has
already been used, in any election. Only a SHA-256 hash of the token id (`jti`)
is stored.

`period` is the UTC date. A vote cast between midnight and 01:00 (winter) or
02:00 (summer) Norwegian time therefore gets the previous date. The resolution
is the constant `PERIOD_FORMAT` in `submit.py`.

### Vote tokens from Group B

Group B (Identity) gives an eligible voter one vote token per election. The
token is a JWT (`header.payload.signature`) signed with ES256, with three
claims: `jti` (a random UUID), `iat` (issued at) and `exp` (5 minutes later).
It holds nothing about the voter. Group B publishes its public key as a JWKS
at `/api/v1/jwks`.

`adapters.parse_token()` accepts a token only if:

- it is signed with ES256 by a key in Group B's JWKS (no other algorithm is
  accepted, so an unsigned token or an HS256 token made with the public key is
  refused),
- `jti`, `iat` and `exp` are present, it has not expired and `iat` is not in
  the future (30 seconds allowed for clock differences),
- it has no `sub` claim (a vote token must never name the voter),
- `jti` is 1-128 characters.

Only the SHA-256 hash of `jti` is stored. `iat`, `exp` and the token itself are
never stored. If a token ever has an `election_id` claim, it must match the
ballot.

The setting `IDENTITY_JWKS` says where the public key comes from: Group B's
URL (`http://localhost:8080/api/v1/jwks` when their service runs), fetched
once and reused for 5 minutes, or a JSON file with the same content. The local
test Identity (`dev_identity.py`) writes such a file in `dev-identity/`. If
the key cannot be loaded, `submit_ballot()` raises an error, like when the
database is down: nothing is stored and the token is not used up.

### Storing a vote

`submit_ballot(conn, raw_token, raw_ballot)` does everything in one
transaction, so a vote is stored completely or not at all:

1. `adapters.py` checks the token (signature and expiry) and the ballot. Bad
   input is rejected, never corrected.
2. A lock per election (`pg_advisory_xact_lock`) makes votes in the same
   election take turns, so two votes never get the same place in the chain.
3. The token hash is inserted into `used_token` with `ON CONFLICT DO NOTHING`.
   Zero rows inserted means the token was used: the answer is
   `ALREADY_VOTED` and nothing is stored.
4. The ballot is inserted into `ballot`.
5. A new row is added to `audit_log`.

The answer is only `{"status": "RECORDED"}` (or `ALREADY_VOTED` /
`REJECTED`). No ballot id or hash is returned: a voter who can prove their vote
can be paid or pressured.

### The hash chain

```
payload_hash = SHA-256( canonical_json(ballot_id, election_id, choice) )
row_hash(N)  = SHA-256( prev_hash(N) || canonical_json(log_row_N) )
prev_hash(1) = 64 zeros (genesis), prev_hash(N) = row_hash(N-1)
```

Canonical JSON: sorted keys, no spaces, UTF-8 with æøå kept as they are, only
text and integers, data never trimmed or changed. The log row includes
`"v": 1`, the format version. Both `submit.py` and `verify_chain.py` use the
same functions in `canonical.py`, and PostgreSQL's own `sha256()` gives the same
result (tested), so an auditor could recompute everything with SQL alone.
There is one chain per election.

### Append-only in three layers

1. **Privileges.** `sv_app` may only INSERT (and read `audit_log` to extend the
   chain). It cannot read ballots or tokens. `sv_auditor` may only read three
   views. Nobody is granted UPDATE, DELETE or TRUNCATE. The tables are owned by
   `sv_owner`, which cannot log in.
2. **Triggers.** UPDATE, DELETE (row level) and TRUNCATE (statement level,
   because TRUNCATE does not fire DELETE triggers) raise an error on all three
   tables, also for the owner.
3. **Detection.** A superuser can switch triggers off. That is not prevented,
   only detected: by `verify_chain.py`, and for a fully rewritten chain only
   with an anchor stored outside the database.

### Verification

`verify_chain.py` logs in as `sv_auditor`, reads everything in one
REPEATABLE READ, READ ONLY snapshot and runs eight checks:

| # | Check | Catches |
| --- | --- | --- |
| 1 | `seq` is 1..N without gaps | deleted row in the middle |
| 2 | row 1 starts from genesis | replaced or deleted start |
| 3 | each `prev_hash` = `row_hash` of the row before | deleted, moved or inserted row |
| 4 | every `row_hash` recomputed | changed log row |
| 5 | ballots and `BALLOT_CAST` rows match one to one by `payload_hash` | changed, deleted or smuggled ballot |
| 6 | used tokens = ballots = log rows | ballot without token, deleted token |
| 7 | anchor row unchanged (optional) | rewritten chain, cut-off tail |
| 8 | `log_statement` for `sv_app` is `none` or `ddl` (warning) | statements with token and choice in the server log |

`tests/test_verify_chain.py` simulates each of these attacks as a superuser
with the triggers switched off.

### Server log

`setup_db.py` pins `log_statement`, `log_min_duration_statement`,
`log_min_duration_sample` and `log_transaction_sample_rate` for `sv_app`, so the
app's statements (with a token hash and a choice in the same transaction) are
never written to the server log, whatever the server is set to. Only a
superuser can change these settings. Passwords are hashed (SCRAM-SHA-256) on
your computer before they are sent to PostgreSQL, so they never appear in a
log either.

## What the design protects against, and what it does not

Protected:

- The app role and the auditor role cannot link a ballot to a token.
- Changes, deletions and insertions after a vote is stored are detected.
  With an anchor, also a fully rewritten chain and a cut-off tail.
- Double voting with the same token, also with many votes at the same time.

Not protected (documented and tested in `tests/test_limitations.py`):

- **A database superuser can link a ballot to a token hash**, because both are
  stored in the same transaction and share the system column `xmin`. This
  links to a token hash, not to a person, as long as Group B does not store
  which token was issued to which voter.
- **The order of ballots is visible.** Integrity needs an order: `seq` and
  `payload_hash` show which ballot was stored N-th. Order alone reveals
  nothing, but it does next to any list of who voted when. Group B stores
  such a list: `token_issued_at` per voter, rounded to 15 minutes. A token
  expires after 5 minutes, so someone with both databases can roughly match
  stretches of the chain to Group B's 15-minute windows. A window with only
  one voter can reveal that vote. PostgreSQL also keeps insertion order in
  `ctid`, backups (`pg_dump`) and the write-ahead log.
- **A token is not bound to an election.** Group B's token does not say which
  election it is for, so a voter who may vote in one election can use the
  token in another. One token still gives only one vote in total. This is
  closed if Group B adds an `election_id` claim: `submit_ballot()` already
  checks it.
- **A superuser can switch the triggers off.** Only detection (with an anchor)
  helps against this.
- **A compromised app can insert fake votes.** `sv_app` may insert rows
  directly, without going through the token check. Check 6 only compares
  counts. The signed tokens stop fake votes that come through
  `submit_ballot()`, not someone who controls the app itself. Comparing the
  number of ballots with the number of tokens Group B issued (voters with
  `has_voted`) would reveal extra votes.
- **Anyone with access to the database files** (data directory, WAL, backups)
  is outside what database rules can stop.
- **Small elections.** If only one person voted on a given day, the day in
  `audit_log` says when that person voted. If everyone votes the same, the
  result itself reveals every vote.

The chain is *tamper-evident*, not *tamper-proof*, and the ballots are
*unlinkable for the app and the auditor*, not *anonymous for everyone*.

## Integration with the other SecureVote teams

`submit_ballot(conn, raw_token, raw_ballot) -> dict` is the interface.
`conn` comes from `db.connect("app")`.

| Status | Meaning |
| --- | --- |
| `{"status": "RECORDED"}` | The vote is stored |
| `{"status": "ALREADY_VOTED"}` | The token has been used; nothing was stored |
| `{"status": "REJECTED", "reason": "..."}` | Bad token or ballot; nothing was stored |

Status per team when the project ended (November 2026):

- **Group B (Identity):** done. Trust checks Group B's ES256 vote tokens with
  the public key from `/api/v1/jwks` (set `IDENTITY_JWKS` to that URL). Group B
  does not store which token was issued to which voter. Optional improvements:
  an `election_id` claim (binds a token to one election) and a `kid` in the
  token header (makes changing keys easier). `tests/test_identity_contract.py`
  runs Group B's own `create_voting_token()`, so a change in their format is
  noticed.
- **Group E (Core):** the real ballot format and how to check that an election
  is open and an option is valid. `parse_ballot()` and `MOCK_OPTIONS` are then
  replaced. Results can be counted from the view `v_ballot`.
- **Group A (Platform):** the Trust database should run on its own PostgreSQL
  instance, because transaction ids (`xmin`) are shared by all databases on one
  server. Never log request bodies of vote submissions or vote tokens: a logged
  token's `jti` leads straight to its row in `used_token`.
- **Group C (Experience):** after a vote, show only "Your vote has been
  recorded"; for a used token, "You have already voted in this election".

## Further work

- Real ballots (Group E), and an `election_id` claim in Group B's tokens.
- Sealed batches: one log row per hour with a hash of all that hour's ballots
  sorted by `ballot_id`, so the chain no longer shows the order inside the hour.
- Signed anchors or log rows (needs key management), and HMAC instead of a
  plain hash for token ids.
- More event types in `audit_log`, such as `ELECTION_OPENED` and `ELECTION_CLOSED`.
- A trigger that checks `seq` and `prev_hash` already at INSERT time.
- A procedure for deleting an election's data when it is no longer needed.

The schema is only created when schema `trust` does not exist. After a change
to `sql/schema.sql`, run `python setup_db.py --reset` (this deletes data).

## License

No license is granted. All rights reserved by the authors (Group D).
