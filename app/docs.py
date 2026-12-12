from __future__ import annotations

from typing import Any

DOCS_PUBLIC_FLAG = "x-docs-public"


def docs_metadata(
    *,
    public: bool = True,
    summary: str | None = None,
    description: str | None = None,
    openapi_extra: dict[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    extra = dict(openapi_extra or {})
    extra[DOCS_PUBLIC_FLAG] = public

    route_kwargs = dict(kwargs)
    route_kwargs["openapi_extra"] = extra

    if summary is not None:
        route_kwargs["summary"] = summary
    if description is not None:
        route_kwargs["description"] = description

    return route_kwargs


# The routes read `Authorization` as a plain header, so FastAPI sees one optional
# parameter and documents no authentication. Derive the security requirement from
# that parameter rather than restating it per route.
_AUTH_HEADER = "authorization"
_SECURITY_SCHEMES = {"BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}}
_HTTP_METHODS = {"get", "put", "post", "delete", "patch", "options", "head", "trace"}
# Routes that also serve a caller with no token mark themselves with this.
_ANONYMOUS_FLAG = "x-auth-optional"


def add_security(schema: dict[str, Any]) -> dict[str, Any]:
    """Replace the Authorization header parameter with OpenAPI security schemes."""
    for path_item in schema.get("paths", {}).values():
        for method, operation in path_item.items():
            if method not in _HTTP_METHODS:
                continue
            anonymous = operation.pop(_ANONYMOUS_FLAG, False)
            params = operation.get("parameters", [])
            if not any(p.get("in") == "header" and p["name"].lower() == _AUTH_HEADER for p in params):
                continue
            params = [p for p in params if not (p.get("in") == "header" and p["name"].lower() == _AUTH_HEADER)]
            if params:
                operation["parameters"] = params
            else:
                del operation["parameters"]
            # Separate entries are alternatives: any one is accepted.
            operation["security"] = [{s: []} for s in _SECURITY_SCHEMES]
            if anonymous:
                operation["security"].append({})

    schema.setdefault("components", {}).setdefault("securitySchemes", {}).update(_SECURITY_SCHEMES)
    return schema
