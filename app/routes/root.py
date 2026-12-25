"""The bare service URL.

Someone who opens https://control.opteryx.app in a browser, or a client probing
the host, should learn what this is and where to go - not get a 404. A browser
gets the landing page (the same design as odata.opteryx.app's); anything else
gets the same links as JSON.

The page is one self-contained file - fonts, logo and script inlined - so it
needs no static-file route and nothing else to be ungated. It reads nothing and
needs no authentication, so it answers in every platform mode (see
`EXEMPT_PATHS` in app.middleware.platform_mode).
"""

from pathlib import Path

from fastapi import APIRouter
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.responses import JSONResponse

router = APIRouter(tags=["service"])

SERVICE_NAME = "Opteryx Control Service"
LINKS = {
    "app": "https://opteryx.app",
    "documentation": "https://docs.opteryx.app",
    "api_reference": "/docs",
    "openapi": "/openapi.json",
    "api_documentation": "https://docs.opteryx.app/docs/reference/api/control-api",
    "api_base": "/v1",
    "health": "/health",
}

# Read once at import: it is static, and a missing file should fail the
# process at startup rather than the first visitor.
_HTML = (Path(__file__).resolve().parent.parent / "static" / "landing.html").read_text(encoding="utf-8")


def _wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "").lower()


@router.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
def root(request: Request):
    """Say what this service is and link to where to go next."""
    if _wants_html(request):
        return HTMLResponse(_HTML)
    return JSONResponse({"service": SERVICE_NAME, "links": LINKS})
