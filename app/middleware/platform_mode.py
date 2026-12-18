"""The platform maintenance switch, applied to every route this service serves.

The mode itself - operational / read_only / reject / queue - and what each one
allows is decided by `opteryx_shared_services.platform_mode`, not here. For
control the matrix refuses everything outside `operational`, reads included.
This module only decides WHICH requests are put to that check and how a refusal
is reported.

One middleware rather than a dependency on each router, so a route added later
is gated without anyone remembering to opt it in. The exemptions are an explicit
allow-list of exact paths:

- `/` - the landing page. Static, reads nothing, and is the one page a person
  who opens the bare URL during maintenance should still see.
- `/health`, `/health/live` - a probe must still be able to tell a healthy
  instance in maintenance from a broken one, or the platform restarts every
  instance the moment the switch is thrown.
- `/docs`, `/docs/oauth2-redirect`, `/redoc`, `/openapi.json` - FastAPI's own
  documentation surface; it touches no data.
- Every `OPTIONS` request. CORSMiddleware answers a real preflight before it
  reaches here; a bare OPTIONS is exempted too so a browser's preflight can
  never be the thing that fails, and the browser goes on to see the 503 rather
  than an opaque CORS error.

There is no mode-setting route to exempt: the mode is set by editing the config
document in Firestore.

The mode is asked for on every request, at the point of acting. The shared
module caches the document for a few seconds; nothing here caches it again, and
nothing reads it at import or startup.

This middleware must be added BEFORE `configure_cors` so CORSMiddleware wraps it
(Starlette runs the last-added middleware outermost); otherwise the 503 leaves
without `Access-Control-Allow-Origin` and the browser reports a CORS failure
instead of the maintenance message.
"""

from fastapi import status
from fastapi.responses import JSONResponse
from opteryx_shared_services import platform_mode
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp
from starlette.types import Receive
from starlette.types import Scope
from starlette.types import Send

# Exact paths, never prefixes: `/health` must not exempt `/healthcheck-anything`.
EXEMPT_PATHS = frozenset(
    {
        "/",
        "/health",
        "/health/live",
        "/docs",
        "/docs/oauth2-redirect",
        "/redoc",
        "/openapi.json",
    }
)

EXEMPT_METHODS = frozenset({"OPTIONS"})

# Everything else is a write. The control matrix refuses both today; the
# distinction is kept so a future matrix that lets reads through needs no change here.
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def operation_for(method: str) -> str:
    return platform_mode.READ if method.upper() in READ_METHODS else platform_mode.WRITE


def is_exempt(method: str, path: str) -> bool:
    return method.upper() in EXEMPT_METHODS or path in EXEMPT_PATHS


class PlatformModeMiddleware:
    """Refuse requests with 503 while the platform mode does not allow them."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        if is_exempt(method, scope.get("path", "")):
            await self.app(scope, receive, send)
            return

        # In a thread: a cache miss is a Firestore read (up to the module's own
        # timeout), which must not stall the event loop for every other request.
        refusal = await run_in_threadpool(
            platform_mode.check, platform_mode.CONTROL, operation_for(method)
        )
        if refusal is None:
            await self.app(scope, receive, send)
            return

        response = JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": refusal.message},
            headers={"Retry-After": str(refusal.retry_after_seconds)},
        )
        await response(scope, receive, send)
