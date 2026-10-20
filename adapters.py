"""Reads and checks the token and the ballot that Trust receives.

MOCK: the real formats are not decided yet.
  - Group B (Identity) decides the token format (probably a signed JWT).
    When it is ready, only parse_token() changes: it will check the
    signature, expiry and election id, e.g. with the PyJWT library.
  - Group E (Core) decides the ballot format and which options are valid.
    When it is ready, parse_ballot() and MOCK_OPTIONS are replaced.
The rest of the component does not need to change.

The functions reject bad input. They never change the data (no trimming,
no lowercasing), because the stored data must be exactly what was hashed.
"""

# MOCK until Group E delivers elections and options.
# election-1 uses the same ids as Group A's mock (VoteRequest).
MOCK_OPTIONS = {
    "election-1": ["candidate-a", "candidate-b"],
    "referendum-1": ["yes", "no", "blank"],
    "test-æøå": ["blåbær", "rødgrøt", "ærfugl"],  # checks that æøå survive end to end
}

MAX_ID_LENGTH = 128       # election ids and token ids
MAX_CHOICE_LENGTH = 200


class InvalidInput(ValueError):
    """The token or the ballot is malformed or not allowed."""


def _require_text(value, name: str, max_length: int) -> str:
    """Return value if it is non-empty text within max_length, else raise InvalidInput."""
    if not isinstance(value, str):
        raise InvalidInput(f"{name} must be text")
    if value == "" or len(value) > max_length:
        raise InvalidInput(f"{name} must be 1-{max_length} characters")
    if "\x00" in value:
        raise InvalidInput(f"{name} contains a NUL character")
    return value


def parse_token(raw_token) -> tuple[str, str]:
    """MOCK: read a token like {"jti": "...", "election_id": "..."}; return (token_id, election_id)."""
    if not isinstance(raw_token, dict):
        raise InvalidInput("token must be an object")
    if set(raw_token) != {"jti", "election_id"}:
        raise InvalidInput("token must have exactly the fields jti and election_id")
    token_id = _require_text(raw_token["jti"], "token jti", MAX_ID_LENGTH)
    election_id = _require_text(raw_token["election_id"], "token election_id", MAX_ID_LENGTH)
    return token_id, election_id


def parse_ballot(raw_ballot) -> tuple[str, str]:
    """MOCK: read a ballot like {"election_id": "...", "choice": "..."}; return (election_id, choice)."""
    if not isinstance(raw_ballot, dict):
        raise InvalidInput("ballot must be an object")
    if set(raw_ballot) != {"election_id", "choice"}:
        raise InvalidInput("ballot must have exactly the fields election_id and choice")
    election_id = _require_text(raw_ballot["election_id"], "ballot election_id", MAX_ID_LENGTH)
    choice = _require_text(raw_ballot["choice"], "choice", MAX_CHOICE_LENGTH)
    if election_id not in MOCK_OPTIONS:
        raise InvalidInput("unknown election")
    if choice not in MOCK_OPTIONS[election_id]:
        raise InvalidInput("choice is not an option in this election")
    return election_id, choice
