"""Which engine actually answered, behind a PostgreSQL-shaped connection.

A `postgres` binding names the CONNECTOR, not the product: CockroachDB,
YugabyteDB, Greenplum and several managed forks all speak the wire protocol
well enough to be bound this way, and a workspace pointed at one is labelled
"PostgreSQL" by the only fact the binding holds. `SELECT version()` is what
tells them apart - every one of them answers it, and each identifies itself in
the first token or two.

Two things this is for, and the second is the one that matters:

1. Marking the workspace honestly, so a Cockroach server does not sit under a
   PostgreSQL elephant forever.
2. Knowing when NOT to trust a statistics query. The dataset-list refresh
   collects `pg_stats` null fractions and distinct counts, `pg_class.reltuples`
   row estimates and `relpages` sizes, and feeds them to the planner as hints.
   Those are PostgreSQL's own catalog semantics; a fork that answers the same
   SQL with different meaning - or with nothing - would have its answers
   written into a hint manifest all the same, and a wrong hint is worse than an
   absent one. The flavour is what lets that path decline.

An OBSERVATION, never authority. Nothing resolves code from it, it can be
stale the moment a host is repointed, and an unrecognised server is reported as
`postgresql` rather than guessed at - the fallback is the thing the connector
already assumes, so being wrong there changes nothing.

The honest limit: Aurora, AlloyDB and Neon report themselves as plain
PostgreSQL by design. They are not detectable here and are not meant to be.
"""

from __future__ import annotations

from typing import NamedTuple

# The default. A server we do not recognise is PostgreSQL as far as everything
# downstream is concerned, which is exactly what it was before we asked.
POSTGRESQL = "postgresql"

# The one fork this service knows how to collect statistics from by its OWN
# means. It is named here rather than spelled inline at the call site because
# two modules have to agree on the string.
COCKROACHDB = "cockroachdb"


class ServerIdentity(NamedTuple):
    """`flavour` is a stable id for code; `version` is the raw string, trimmed."""

    flavour: str
    version: str | None
    label: str


# `(markers, flavour, label)`, matched in order against the LOWERCASED version
# string; the first flavour with any marker present wins.
#
# Why markers and not a search for the product name: most of these answer with
# PostgreSQL's own string and add themselves to it, so "postgresql" appears in
# nearly every one. Yugabyte is the case that makes the point - it reports
# `PostgreSQL 11.2-YB-2.18.1.0-b0 ...`, naming itself only in a version
# fragment, so "-yb-" is the signature and the product name never appears.
_MARKERS = (
    # Confirmed live: "CockroachDB CCL v26.2.6 (x86_64-pc-linux-gnu, built
    # 2026/08/24 17:36:16, go1.25.13)".
    (("cockroachdb",), COCKROACHDB, "CockroachDB"),
    (("yugabyte", "-yb-", "-yb."), "yugabytedb", "YugabyteDB"),
    (("greenplum",), "greenplum", "Greenplum"),
    (("redshift",), "redshift", "Amazon Redshift"),
    (("timescaledb",), "timescaledb", "TimescaleDB"),
    (("materialize",), "materialize", "Materialize"),
    (("questdb",), "questdb", "QuestDB"),
    (("risingwave",), "risingwave", "RisingWave"),
)

_LABELS = {POSTGRESQL: "PostgreSQL"}
_LABELS.update({flavour: label for _, flavour, label in _MARKERS})


def label_for(flavour: str | None) -> str:
    """The product's own spelling, for a flavour id. Unknown ids come back as
    given: a deployment reading a binding written by a NEWER control must show
    the name it was given rather than silently relabel it PostgreSQL."""
    if not flavour:
        return _LABELS[POSTGRESQL]
    return _LABELS.get(flavour, flavour)


def identify(version_string: str | None) -> ServerIdentity:
    """Read one `SELECT version()` answer.

    Never raises and never returns None: an empty, missing or unrecognised
    answer is PostgreSQL with no version, which is what the caller believed
    before it asked.
    """
    raw = (version_string or "").strip()
    if not raw:
        return ServerIdentity(POSTGRESQL, None, _LABELS[POSTGRESQL])

    # Bounded: this string is echoed back to a UI, and a server controls it.
    version = raw[:200]
    lowered = raw.lower()
    for markers, flavour, label in _MARKERS:
        if any(marker in lowered for marker in markers):
            return ServerIdentity(flavour, version, label)
    return ServerIdentity(POSTGRESQL, version, _LABELS[POSTGRESQL])


def read_server_identity(pg_query_text_rows, connection) -> ServerIdentity:
    """`SELECT version()` over an open connection config, classified.

    Swallows its own failure: this is a side question asked alongside work the
    caller actually came to do, and a server that refuses `version()` has still
    answered everything else. The caller gets `postgresql`, which is what it
    would have assumed anyway.
    """
    try:
        rows = pg_query_text_rows(connection, "SELECT version()", [])
    except Exception:  # noqa: BLE001 - a side question never fails the main one
        return ServerIdentity(POSTGRESQL, None, _LABELS[POSTGRESQL])
    if not rows or not rows[0]:
        return ServerIdentity(POSTGRESQL, None, _LABELS[POSTGRESQL])
    return identify(rows[0][0])
