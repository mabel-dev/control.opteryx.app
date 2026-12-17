"""CORS (Cross-Origin Resource Sharing) middleware configuration.

Merged from billing.opteryx (config-driven origin override) and
policy.opteryx (explicit default origin list, dev escape hatch).

By default CORS is restrictive: a fixed list of first-party origins, which
`CORS_ALLOW_ORIGINS` can override for a specific deployment.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

# First-party origins. `docs.opteryx.app` is here for the "Try it live" widgets
# on the API reference pages; the localhost entries cover the web.opteryx and
# docs-site dev servers (and, on :3000, the fieldnotes one).
DEFAULT_CORS_ORIGINS = [
    "https://opteryx.app",
    "https://docs.opteryx.app",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://localhost:3000",
    # The fieldnotes site loads and saves fieldnote definitions from the
    # browser (`/v1/workspaces/{workspace}/fieldnotes`). notebooks.opteryx.app
    # only redirects there now, so it needs no CORS entry.
    "https://fieldnotes.opteryx.app",
    # Optyk (optyk.uk), a security product on Opteryx, creates its users'
    # workspace and sets up billing from the browser.
    "https://optyk.uk",
]

# Every method the merged surface actually serves. This must include PATCH:
# `PATCH /v1/accounts/{account_id}` and
# `PATCH /v1/accounts/{account_id}/members/{identity}` came over from
# billing.opteryx, whose CORS config defaulted to "*" so never had to name
# them. policy.opteryx's explicit list stopped at DELETE - taking that list
# verbatim would have made both endpoints unreachable from a browser.
ALLOWED_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]

ALLOWED_HEADERS = ["Authorization", "Content-Type", "X-Admin-Token"]


def get_cors_origins() -> list[str]:
    """Resolve the allowed origins.

    Precedence: `CORS_ALLOW_ALL` (development only) -> `CORS_ALLOW_ORIGINS`
    -> the first-party default list.
    """
    if str(get_config("CORS_ALLOW_ALL", "")).lower() == "true":
        logger.error("CORS_ALLOW_ALL is enabled - this should only be used in development!")
        return ["*"]

    configured = get_config("CORS_ALLOW_ORIGINS")
    if configured:
        origins = [o.strip() for o in configured.split(",") if o.strip()]
        if origins:
            logger.info(f"CORS enabled for configured origins: {origins}")
            return origins

    logger.info(f"CORS enabled for default origins: {DEFAULT_CORS_ORIGINS}")
    return DEFAULT_CORS_ORIGINS


def configure_cors(app: FastAPI) -> None:
    """Configure CORS middleware on the FastAPI app.

    Environment/config keys:
    - `CORS_ALLOW_ALL` - "true" allows every origin (development only)
    - `CORS_ALLOW_ORIGINS` - comma-separated override of the default list
    - `CORS_ALLOW_METHODS` / `CORS_ALLOW_HEADERS` - comma-separated overrides
    """
    allowed_origins = get_cors_origins()

    if allowed_origins == ["*"]:
        logger.warning("CORS enabled for ALL origins - not recommended for production")

    allow_methods = get_config("CORS_ALLOW_METHODS")
    methods = (
        [m.strip() for m in allow_methods.split(",") if m.strip()]
        if allow_methods
        else ALLOWED_METHODS
    )

    allow_headers = get_config("CORS_ALLOW_HEADERS")
    headers = (
        [h.strip() for h in allow_headers.split(",") if h.strip()]
        if allow_headers
        else ALLOWED_HEADERS
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=methods,
        allow_headers=headers,
        max_age=3600,  # Cache preflight requests for 1 hour
    )
