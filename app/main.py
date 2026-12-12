from contextlib import asynccontextmanager
from brotli_asgi import BrotliMiddleware
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from opteryx_shared_services.logging import get_logger
from opteryx_shared_services.audit import AuditMiddleware
from app.preflight import preflight
from app.middleware.cors import configure_cors
from app.middleware.platform_mode import PlatformModeMiddleware
from app.routes import router as routes_router

logger = get_logger()
logger.setLevel(5)



@asynccontextmanager
async def lifespan(app: FastAPI):
    """Prove this instance can serve before it is allowed to accept anything.

    A second line of defence only. `python -m app.preflight` in the Dockerfile
    is what fails a Cloud Run revision; a lifespan that raises can at most kill
    one child of a server that respawns it behind an already-open port. It
    still covers a child respawned long after startup, and running the server
    by hand.

    Deliberately in the lifespan rather than at import: importing this module is
    something tests and tooling do, and it must not require a reachable GCP
    project. Set `HEALTH_DEPENDENCY_CHECKS=false` to run without the probes.
    """
    preflight.run_startup_checks()
    yield


service = FastAPI(
    title="Opteryx Control Service",
    default_response_class=JSONResponse,
    lifespan=lifespan,
    servers=[{"url": "https://control.opteryx.app"}],
)

# The platform maintenance switch. Added BEFORE CORS so CORSMiddleware wraps it
# (the last-added middleware runs outermost) and a 503 still carries the CORS
# headers - see app/middleware/platform_mode.py.
service.add_middleware(PlatformModeMiddleware)

# Configure CORS (reads from platform configuration)
configure_cors(service)

service.add_middleware(BrotliMiddleware, mode="generic", quality=4, minimum_size=1024)
service.add_middleware(AuditMiddleware)

# include routes
service.include_router(routes_router)

__all__ = ["service"]
