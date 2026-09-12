"""Turning a PostgreSQL connection string into the config keys we actually store.

Nobody holds a PostgreSQL server in their head as six separate fields. They
hold it as the one string their tooling already gave them -
`postgres://user@db.example.com:5432/app` - and asking them to take it apart by
hand is asking them to make a transcription error in a value that is permanent
for the workspace's lifetime.

So a `dsn` key is accepted anywhere a postgres `config` is accepted, and is
EXPANDED HERE into the canonical keys (`host`, `port`, `dbname`, `user`,
`sslmode`, `schema`) before it reaches anything else. The expansion happens at
the edges - the binding write and the two probe paths - which means:

- what is PERSISTED is the canonical dict, never the string. A stored binding
  is inspectable field by field, editable in the raw-JSON editor, and identical
  whether it was typed in a form or pasted as a DSN. Nothing downstream -
  `_postgres_projection`, `_probe_postgres`, the worker's resolver - learns that
  DSNs exist.
- `dsn` never survives into the config handed to `PostgresConnector`, which
  rejects an unknown keyword outright.

A password inside the string is expanded like any other part, into `password`.
That is not a downgrade of anything: `config` is passed through as given, so a
caller who wants a plaintext password in it can already write one there
directly, and refusing it only in this one spelling bought no protection - it
just made the format people actually have in their hand the one format we would
not take.

Where a password SHOULD go is still `auth.secret`, which is KMS-wrapped and
injected at `password` by the binding writer. The web form does exactly that
without asking: it parses the string in the browser and puts the password
straight into the credential field (web.opteryx's catalog-panel.js), so a
person pasting a DSN gets the encrypted path without having to know there is
one. An explicit `auth.secret` still wins - it is injected after this expansion.
"""

from __future__ import annotations

from typing import Any
from typing import Dict
from urllib.parse import parse_qsl
from urllib.parse import unquote
from urllib.parse import urlsplit

# libpq spells it both ways and so does every ORM.
SCHEMES = ("postgres", "postgresql")

# The key a caller supplies. One spelling: `dsn` is what libpq calls it, and a
# second accepted name is a second thing to keep in step with the UI.
DSN_KEY = "dsn"

# Query parameters we understand, mapped to the config key they become. Anything
# else is refused by name rather than dropped: a misspelt `sslmode` that we
# silently ignored would connect over a weaker TLS setting than the one the
# customer wrote down, which is the one failure mode here that is not visible.
_QUERY_KEYS = {
    "sslmode": "sslmode",
    "schema": "schema",
    "search_path": "schema",
}


class InvalidDSN(ValueError):
    """The connection string cannot be read. The message is safe to show back:
    it names the STRUCTURE that is wrong, never a value from the string."""


def _parse(dsn: str) -> Dict[str, Any]:
    parts = urlsplit(dsn.strip())

    if parts.scheme not in SCHEMES:
        raise InvalidDSN(
            "a PostgreSQL connection string must start with 'postgres://' or "
            "'postgresql://'"
        )
    try:
        hostname, port = parts.hostname, parts.port
    except ValueError as exc:  # urlsplit raises on a non-numeric port
        raise InvalidDSN("the port in the connection string is not a number") from exc
    if not hostname:
        raise InvalidDSN("the connection string has no host")

    # One leading slash, and only one path segment: `/app` is a database name,
    # `/app/public` is somebody expecting a URL route.
    database = unquote(parts.path.lstrip("/"))
    if not database:
        raise InvalidDSN(
            "the connection string has no database - it belongs after the host, "
            "as in 'postgres://user@host:5432/mydatabase'"
        )
    if "/" in database:
        raise InvalidDSN("the connection string has more than one path segment after the host")

    config: Dict[str, Any] = {"host": hostname, "dbname": database}
    if parts.password:
        config["password"] = unquote(parts.password)
    if port is not None:
        config["port"] = port
    if parts.username:
        config["user"] = unquote(parts.username)

    for key, value in parse_qsl(parts.query, keep_blank_values=False):
        mapped = _QUERY_KEYS.get(key.lower())
        if mapped is None:
            raise InvalidDSN(
                f"the connection string sets {key!r}, which Opteryx does not read; "
                f"it understands {sorted(set(_QUERY_KEYS))}"
            )
        config[mapped] = value

    return config


def expand(config: Dict[str, Any]) -> Dict[str, Any]:
    """`config` with any `dsn` key expanded into the canonical connection keys.

    A no-op for a config that carries no `dsn`, so every call site can apply it
    unconditionally and a config that was already canonical - one written before
    this existed, or hand-edited as raw JSON - passes through untouched.

    Keys given ALONGSIDE a `dsn` win over the same key from inside it. The string
    is the bulk of the answer and a field beside it is a deliberate correction;
    the reverse rule would make a field the form shows as filled in have no
    effect. Raises `InvalidDSN` (a ValueError) for a string that cannot be read.
    """
    if not isinstance(config, dict) or DSN_KEY not in config:
        return config

    rest = {key: value for key, value in config.items() if key != DSN_KEY}
    dsn = config[DSN_KEY]
    if not isinstance(dsn, str) or not dsn.strip():
        raise InvalidDSN("the connection string is empty")

    expanded = _parse(dsn)
    # Explicit beside the string wins, but only where it says something: a form
    # that posts every field it renders sends blanks for the ones left empty.
    expanded.update({key: value for key, value in rest.items() if value not in (None, "")})
    return expanded
