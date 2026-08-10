import os
import time

from jose import JWTError
from jose import jwt as jose_jwt
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.logging_utils import get_logger
from app.logging_utils import set_trace_context

logger = get_logger()


def _trace_from_header(request: Request) -> str | None:
    """Build a Cloud Logging trace resource name from `X-Cloud-Trace-Context`.

    Cloud Run sets that header as `TRACE_ID/SPAN_ID;o=1`. Cloud Logging wants
    the fully-qualified `projects/{project}/traces/{TRACE_ID}` form in order to
    group application log lines under the request entry. Without a project id
    there is nothing well-formed to emit, so the trace is simply omitted.
    """
    header = request.headers.get("x-cloud-trace-context")
    if not header:
        return None
    project = (
        os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GCP_PROJECT")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
    )
    if not project:
        return None
    trace_id = header.split("/", 1)[0].strip()
    if not trace_id:
        return None
    return f"projects/{project}/traces/{trace_id}"


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time.time()
        # Set before the handler runs, so every line the handler logs carries
        # the trace too - not just the audit record written afterwards.
        set_trace_context(_trace_from_header(request))
        try:
            response: Response = await call_next(request)
            status = response.status_code
        except Exception:
            status = 500
            raise
        finally:
            duration_ms = int((time.time() - start) * 1000)
            # Avoid logging sensitive headers
            xff = request.headers.get("x-forwarded-for", "-")
            payload = {
                "method": request.method,
                "path": request.url.path,
                "status": status,
                "duration_ms": duration_ms,
                "from": xff,
                "timestamp": int(time.time()),
            }
            # If a bearer token is present, extract the 'sub' (identity) claim
            # via unverified claims and include it in the audit payload. We do not
            # attempt to verify the token here (audit should not require key fetch).
            auth = request.headers.get("authorization")
            if auth and auth.lower().startswith("bearer "):
                try:
                    token = auth.split(" ", 1)[1]
                    claims = jose_jwt.get_unverified_claims(token)
                    sub = claims.get("sub") if isinstance(claims, dict) else None
                    if sub:
                        payload["jwt_sub"] = sub
                        payload["jwt_present"] = True
                    else:
                        payload["jwt_present"] = True
                except JWTError:
                    # best-effort: ignore any parsing errors
                    payload["jwt_present"] = True
            # Prefer a structured audit call; fall back to info if not available
            logger.audit(payload)
        return response
