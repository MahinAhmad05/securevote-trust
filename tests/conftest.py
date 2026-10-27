"""Shared setup for the tests.

Database tests use the separate test database (DB_NAME + "_test"). Before each
database test, schema trust is dropped there and created again from
sql/schema.sql, so every test starts empty. The development database is never
touched. Run `python setup_db.py` once first: it creates the roles and the
test database.

Tests that do not use these fixtures (hash rules, check functions) run
without PostgreSQL.

Vote tokens: the tests sign their own tokens in Group B's format with a test
key pair made in a temporary folder. IDENTITY_JWKS points to that key's JWKS
for the whole test run, so the setting in your .env is not used and your
dev-identity/ folder is never touched.
"""

import psycopg
import pytest

import db
import dev_identity
import setup_db
from submit import submit_ballot


@pytest.fixture(scope="session", autouse=True)
def test_identity(tmp_path_factory):
    """A test key pair standing in for Group B. Returns the folder with its keys."""
    key_dir = tmp_path_factory.mktemp("test-identity")
    jwks_path = dev_identity.ensure_keys(key_dir)
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("IDENTITY_JWKS", str(jwks_path))
        patch.setattr(dev_identity, "DEFAULT_KEY_DIR", key_dir)  # also used by submit.py's command line
        yield key_dir


@pytest.fixture(scope="session")
def test_db() -> str:
    """Name of the test database. Stops the run with a clear message if it cannot be reached."""
    try:
        name = db.database_name(test=True)
        with db.connect("admin", dbname=name):
            pass
    except (RuntimeError, psycopg.OperationalError) as error:
        pytest.exit(f"Cannot reach the test database: {error}\nRun `python setup_db.py` first.", returncode=3)
    return name


@pytest.fixture
def admin_conn(test_db):
    """Superuser connection to a freshly emptied test database."""
    with db.connect("admin", dbname=test_db) as conn:
        setup_db.drop_schema(conn)
        setup_db.install_schema(conn)
        yield conn


@pytest.fixture
def app_conn(admin_conn, test_db):
    """Connection as sv_app (the role submit.py uses)."""
    with db.connect("app", dbname=test_db) as conn:
        yield conn


@pytest.fixture
def auditor_conn(admin_conn, test_db):
    """Connection as sv_auditor (the role verify_chain.py uses)."""
    with db.connect("auditor", dbname=test_db) as conn:
        yield conn


@pytest.fixture
def owner_conn(admin_conn):
    """The superuser connection, switched to the table owner sv_owner (who cannot log in)."""
    admin_conn.execute("SET ROLE sv_owner")
    yield admin_conn
    admin_conn.execute("RESET ROLE")


def make_token(jti: str | None = None, election_id: str | None = None) -> str:
    """A signed token like Group B's (jti, iat, exp; no election_id unless given)."""
    return dev_identity.make_token(jti=jti, election_id=election_id)


def make_ballot(choice: str = "candidate-a", election_id: str = "election-1") -> dict:
    """A mock ballot in the format adapters.parse_ballot expects."""
    return {"election_id": election_id, "choice": choice}


@pytest.fixture
def token():
    """Sign a test token: token(), token(jti="t1"), token(election_id="election-1")."""
    return make_token


@pytest.fixture
def ballot():
    """Make a mock ballot: ballot(), ballot("yes", "referendum-1")."""
    return make_ballot


@pytest.fixture
def vote(app_conn):
    """Cast one vote as sv_app: vote("candidate-b"), vote(jti="t1"), vote(election_id=..., choice=...)."""
    def _vote(choice: str = "candidate-a", election_id: str = "election-1", jti: str | None = None) -> dict:
        return submit_ballot(app_conn, make_token(jti), make_ballot(choice, election_id))
    return _vote


@pytest.fixture
def counts(admin_conn):
    """Number of rows in each Trust table, read as superuser."""
    def _counts() -> dict:
        return {
            table: admin_conn.execute(f"SELECT count(*) FROM trust.{table}").fetchone()[0]
            for table in ("used_token", "ballot", "audit_log")
        }
    return _counts


@pytest.fixture
def tamper(admin_conn):
    """Run SQL as an attacking superuser who switches the append-only triggers off."""
    def _tamper(statement: str, params: tuple = ()) -> int:
        with admin_conn.transaction():
            admin_conn.execute("SET LOCAL session_replication_role = replica")
            return admin_conn.execute(statement, params).rowcount
    return _tamper
