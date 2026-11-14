import os
from typing import TYPE_CHECKING
from typing import Optional

from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover - import only for typing
    from google.cloud import firestore  # type: ignore

logger = get_logger()

# There was a `log_exception()` helper here, for use inside `except` blocks in
# place of `logger.exception()`. It existed because `get_logger()` used to
# return orso's `GoogleLogger` whenever `K_SERVICE` was set - every Cloud Run
# deployment - and that class defines only debug/info/warning/error/audit/alert.
# Calling `.exception()` raised `AttributeError` *from inside the exception
# handler*, discarding the error response the handler was about to return and
# serving a bare 500 instead.
#
# `app/logging_utils.py` replaced orso's logger with a stdlib one, so
# `get_logger()` returns a `logging.Logger` in every environment now and
# `.exception()` is available everywhere. The helper, the `orso` dependency,
# and the test that pinned `GoogleLogger`'s missing method have all been
# retired together; call sites use `logger.exception()` directly.


def _detect_project() -> Optional[str]:
    project = (
        os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GCP_PROJECT")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
    )
    if project:
        return project
    try:
        import google.auth

        _, proj = google.auth.default()
        if proj:
            return proj
    except Exception:
        pass
    return None


_FIRESTORE_CLIENTS: dict[str, "firestore.Client"] = {}


def _get_firestore_client(database: Optional[str] = None):
    """Return a cached Firestore client to avoid recreating gRPC channels per request.

    Args:
        database: Name of the Firestore database. Defaults to the accounts
            database, `CLIENTS_FIRESTORE_DATABASE`.
    """
    if database is None:
        database = get_config("CLIENTS_FIRESTORE_DATABASE", "(default)")
    if database in _FIRESTORE_CLIENTS:
        return _FIRESTORE_CLIENTS[database]

    from google.cloud import firestore  # type: ignore

    project = _detect_project()
    # Pre-formatted rather than %-style with separate args. This was once a
    # hard requirement: orso's GoogleLogger, active on every Cloud Run
    # deployment, accepted only a single `message` argument, and a multi-arg
    # call crashed with "takes 1 positional argument but N were given" - which
    # took out every request that reached this line. That logger is gone (see
    # the note at the top of this module); the f-string is kept as house style,
    # not as a workaround.
    logger.info(f"_get_firestore_client: resolved GCP project={project}, database={database}")

    if project:
        client = firestore.Client(project=project, database=database)
    else:
        client = firestore.Client(database=database)

    _FIRESTORE_CLIENTS[database] = client
    return client


__all__ = [
    "_get_firestore_client",
    "_detect_project",
]
