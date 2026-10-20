"""Sets up the SecureVote Trust databases on this computer.

    python setup_db.py           first time, and whenever you want to check the setup
    python setup_db.py --reset   deletes ALL Trust data and creates empty tables again

What it does, connected as the admin user from .env:
  1. Creates the roles sv_owner, sv_app and sv_auditor, or updates the
     passwords of sv_app and sv_auditor to match .env.
  2. Pins the log settings of sv_app, so its SQL statements (with token
     hashes and choices) are not written to the PostgreSQL server log.
  3. Creates the databases securevote_trust and securevote_trust_test
     (owner sv_owner, UTF-8) and limits who may connect.
  4. Runs sql/schema.sql in each database, unless schema trust already exists.

Running it again never deletes data. Only --reset does.
"""

import argparse
import sys
from pathlib import Path

import psycopg
from psycopg import sql

import db

SCHEMA_FILE = Path(__file__).with_name("sql") / "schema.sql"

# Role settings for sv_app. They stop PostgreSQL from writing the app's SQL
# statements with their parameter values (a token hash and a choice from the
# same transaction) to the server log, whatever the server itself is set to.
# A role setting wins over server and database settings, and all of these can
# only be changed by a superuser, so the app cannot switch logging back on.
APP_LOG_SETTINGS = {
    "log_statement": "none",
    "log_min_duration_statement": "-1",
    "log_min_duration_sample": "-1",
    "log_transaction_sample_rate": "0",
}


def scram_secret(conn: psycopg.Connection, role: str, password: str) -> str:
    """Hash a password on this computer, so the plain password is never sent in SQL or logged."""
    return conn.pgconn.encrypt_password(password.encode(), role.encode(), b"scram-sha-256").decode()


def role_exists(conn: psycopg.Connection, role: str) -> bool:
    """True if a role with this name exists on the server."""
    return conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone() is not None


def ensure_roles(conn: psycopg.Connection) -> None:
    """Create the three roles, or bring existing ones back to the intended settings."""
    owner = sql.Identifier(db.OWNER_ROLE)
    verb = "ALTER" if role_exists(conn, db.OWNER_ROLE) else "CREATE"
    conn.execute(sql.SQL(verb + " ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE").format(owner))

    for role, setting in ((db.APP_ROLE, "APP_PASSWORD"), (db.AUDITOR_ROLE, "AUDITOR_PASSWORD")):
        secret = scram_secret(conn, role, db.get_setting(setting))
        verb = "ALTER" if role_exists(conn, role) else "CREATE"
        conn.execute(
            sql.SQL(verb + " ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(secret)
            )
        )

    for name, value in APP_LOG_SETTINGS.items():
        conn.execute(
            sql.SQL("ALTER ROLE {} SET {} = {}").format(
                sql.Identifier(db.APP_ROLE), sql.Identifier(name), sql.Literal(value)
            )
        )


def ensure_database(conn: psycopg.Connection, name: str) -> bool:
    """Create the database if missing and limit who may connect. Returns True if it was created."""
    ident = sql.Identifier(name)
    created = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone() is None
    if created:
        conn.execute(
            sql.SQL("CREATE DATABASE {} OWNER {} ENCODING 'UTF8' TEMPLATE template0").format(
                ident, sql.Identifier(db.OWNER_ROLE)
            )
        )
    else:
        conn.execute(sql.SQL("ALTER DATABASE {} OWNER TO {}").format(ident, sql.Identifier(db.OWNER_ROLE)))
    conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(ident))
    conn.execute(
        sql.SQL("GRANT CONNECT ON DATABASE {} TO {}, {}").format(
            ident, sql.Identifier(db.APP_ROLE), sql.Identifier(db.AUDITOR_ROLE)
        )
    )
    return created


def schema_exists(conn: psycopg.Connection) -> bool:
    """True if schema trust exists in the connected database."""
    return conn.execute("SELECT 1 FROM pg_namespace WHERE nspname = 'trust'").fetchone() is not None


def drop_schema(conn: psycopg.Connection) -> None:
    """Delete schema trust and everything in it (all Trust data in this database)."""
    conn.execute("DROP SCHEMA IF EXISTS trust CASCADE")


def install_schema(conn: psycopg.Connection) -> None:
    """Run sql/schema.sql in one transaction: either everything is created, or nothing."""
    # Never let other roles create objects in schema public (default from PostgreSQL 15).
    conn.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    with conn.transaction():
        conn.execute(SCHEMA_FILE.read_text(encoding="utf-8"))


def confirm_reset(names: list[str]) -> bool:
    """Ask the user to type 'reset' before data is deleted."""
    print(f"--reset deletes ALL Trust data in: {', '.join(names)}")
    return input("Type 'reset' to continue: ").strip() == "reset"


def main(argv: list[str] | None = None) -> int:
    """Run the setup. Returns 0 on success, 1 on error."""
    parser = argparse.ArgumentParser(description="Set up the SecureVote Trust databases.")
    parser.add_argument("--reset", action="store_true", help="delete schema trust and create it again (deletes data)")
    parser.add_argument("--yes", action="store_true", help="do not ask before --reset (for scripts)")
    args = parser.parse_args(argv)

    try:
        names = [db.database_name(), db.database_name(test=True)]
        if db.get_setting("APP_PASSWORD") == db.get_setting("AUDITOR_PASSWORD"):
            print("Warning: APP_PASSWORD and AUDITOR_PASSWORD are the same. Use two different passwords.")
    except RuntimeError as error:
        print(f"Error: {error}")
        return 1

    if args.reset and not args.yes and not confirm_reset(names):
        print("Nothing was changed.")
        return 1

    try:
        with db.connect("admin", dbname="postgres") as admin:
            if not admin.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]:
                print("Error: ADMIN_USER must be a superuser (normally 'postgres').")
                return 1
            ensure_roles(admin)
            print("Roles sv_owner, sv_app and sv_auditor are ready.")
            for name in names:
                created = ensure_database(admin, name)
                print(f"Database {name}: {'created' if created else 'already exists'}.")

        for name in names:
            with db.connect("admin", dbname=name) as conn:
                if args.reset:
                    drop_schema(conn)
                if schema_exists(conn):
                    print(f"Schema trust in {name}: already exists, data kept (use --reset to start over).")
                else:
                    install_schema(conn)
                    print(f"Schema trust in {name}: created from sql/schema.sql.")
    except psycopg.OperationalError as error:
        print(f"Error: could not connect to PostgreSQL.\n{error}")
        print("Check that PostgreSQL is running and that DB_HOST, DB_PORT and ADMIN_PASSWORD in .env are right.")
        return 1
    except psycopg.Error as error:
        print(f"Error from PostgreSQL: {error}")
        return 1

    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
