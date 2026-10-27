-- SecureVote Trust - database schema (tables, views, triggers, privileges)
--
-- Run by setup_db.py as the admin (superuser), inside one transaction, in both
-- securevote_trust and securevote_trust_test. This file never drops anything;
-- `python setup_db.py --reset` drops schema trust before running it again.
--
-- Before this file runs, setup_db.py has created the roles:
--   sv_owner   NOLOGIN  owns every object below (an owner can disable triggers,
--                       so the app must never be the owner)
--   sv_app     LOGIN    used by submit.py: INSERT only, plus SELECT on audit_log
--   sv_auditor LOGIN    used by verify_chain.py: SELECT on the three views only

CREATE SCHEMA trust AUTHORIZATION sv_owner;
SET ROLE sv_owner;

-- ---------------------------------------------------------------------------
-- Tables. No foreign keys between them, no timestamps in ballot, random ids.
-- ---------------------------------------------------------------------------

-- Which tokens have been used. Stops double voting: the primary key makes the
-- database itself refuse the same token twice, in any election. Group B's
-- tokens do not say which election they are for, so one token gives one vote
-- in total, not one vote per election.
CREATE TABLE trust.used_token (
    election_id text     NOT NULL,  -- the election the token was used in (for the counts)
    token_hash  char(64) PRIMARY KEY  -- SHA-256 (hex) of the token id (jti), never the token
);

-- The ballots. Nothing here points to a token or a voter, and there is no time.
CREATE TABLE trust.ballot (
    ballot_id   uuid PRIMARY KEY,   -- random UUID v4 made in Python (not SERIAL, not UUID v7)
    election_id text NOT NULL,
    choice      text NOT NULL
);

-- The hash chain. One chain per election. Holds a hash of each ballot, not the ballot.
CREATE TABLE trust.audit_log (
    election_id  text     NOT NULL,
    seq          integer  NOT NULL CHECK (seq >= 1),
    event_type   text     NOT NULL CHECK (event_type IN ('BALLOT_CAST')),
    period       text     NOT NULL,   -- UTC date (whole day), e.g. '2026-10-19'
    payload_hash char(64) NOT NULL,   -- SHA-256 of the canonical ballot row
    prev_hash    char(64) NOT NULL,   -- row_hash of the row before (64 zeros for seq 1)
    row_hash     char(64) NOT NULL UNIQUE,
    PRIMARY KEY (election_id, seq),   -- no two rows with the same number
    UNIQUE (election_id, prev_hash)   -- no forks: each row has exactly one successor
);

-- ---------------------------------------------------------------------------
-- Views for the auditor. Views have no system columns (xmin, ctid), so the
-- auditor cannot see in which order or in which transaction rows were stored.
-- ---------------------------------------------------------------------------

CREATE VIEW trust.v_ballot AS
    SELECT ballot_id, election_id, choice
    FROM trust.ballot
    ORDER BY ballot_id;            -- random order: hides insertion order

CREATE VIEW trust.v_audit_log AS
    SELECT election_id, seq, event_type, period, payload_hash, prev_hash, row_hash
    FROM trust.audit_log;

CREATE VIEW trust.v_token_counts AS
    SELECT election_id, count(*) AS used_tokens
    FROM trust.used_token
    GROUP BY election_id;          -- only the number, never the rows

-- ---------------------------------------------------------------------------
-- Append-only triggers: a safety net that stops UPDATE, DELETE and TRUNCATE
-- for everyone, the owner included. A superuser can still bypass them; that
-- is caught by verify_chain.py together with an anchor (see README).
-- ---------------------------------------------------------------------------

CREATE FUNCTION trust.reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'SecureVote Trust: % on % is not allowed (append-only)',
        TG_OP, TG_TABLE_NAME;
END;
$$;

-- Row level: stops UPDATE and DELETE.
-- Statement level: TRUNCATE does NOT fire DELETE triggers, so it needs its own.
CREATE TRIGGER used_token_no_update_delete
    BEFORE UPDATE OR DELETE ON trust.used_token
    FOR EACH ROW EXECUTE FUNCTION trust.reject_change();
CREATE TRIGGER used_token_no_truncate
    BEFORE TRUNCATE ON trust.used_token
    FOR EACH STATEMENT EXECUTE FUNCTION trust.reject_change();

CREATE TRIGGER ballot_no_update_delete
    BEFORE UPDATE OR DELETE ON trust.ballot
    FOR EACH ROW EXECUTE FUNCTION trust.reject_change();
CREATE TRIGGER ballot_no_truncate
    BEFORE TRUNCATE ON trust.ballot
    FOR EACH STATEMENT EXECUTE FUNCTION trust.reject_change();

CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON trust.audit_log
    FOR EACH ROW EXECUTE FUNCTION trust.reject_change();
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON trust.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION trust.reject_change();

-- ---------------------------------------------------------------------------
-- Privileges: give each role only what it needs (least privilege).
-- A new role has no rights on other roles' tables, so the REVOKE is there to
-- document intent and to clean up anything granted before.
-- TRUNCATE, UPDATE and DELETE are never granted to anyone.
-- ---------------------------------------------------------------------------

REVOKE ALL ON ALL TABLES IN SCHEMA trust FROM PUBLIC, sv_app, sv_auditor;
REVOKE ALL ON SCHEMA trust FROM PUBLIC;
GRANT USAGE ON SCHEMA trust TO sv_app, sv_auditor;

-- The app writes, and reads only the last log row (needed to extend the chain).
-- It cannot read ballots or used tokens.
GRANT INSERT ON trust.used_token, trust.ballot TO sv_app;
GRANT SELECT, INSERT ON trust.audit_log TO sv_app;

-- The auditor reads the three views and nothing else.
GRANT SELECT ON trust.v_ballot, trust.v_audit_log, trust.v_token_counts TO sv_auditor;

RESET ROLE;
