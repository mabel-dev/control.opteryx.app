"""The docs exporter must honour `docs_metadata(public=False)`.

It did not: FastAPI wraps an included router in a lazy `_IncludedRouter`, the
per-route filter passed that through whole, and the service-to-service
`/v1/internal/notifications` was published in the public API reference.
"""

import importlib.util
import pathlib

from app.main import service

_PATH = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "export_api_docs.py"
_spec = importlib.util.spec_from_file_location("export_api_docs", _PATH)
export_api_docs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(export_api_docs)

INTERNAL = "/v1/internal/notifications"


def test_public_export_omits_non_public_routes():
    paths = export_api_docs._build_openapi(service, "public")["paths"]
    assert INTERNAL not in paths
    assert "/v1/notifications" in paths


def test_all_export_keeps_them_and_never_leaks_the_flag():
    paths = export_api_docs._build_openapi(service, "all")["paths"]
    assert INTERNAL in paths
    for path_item in paths.values():
        for operation in path_item.values():
            assert export_api_docs.DOCS_PUBLIC_FLAG not in operation


def test_export_documents_auth_and_server():
    schema = export_api_docs._build_openapi(service, "public")
    assert schema["servers"] == [{"url": "https://control.opteryx.app"}]
    assert set(schema["components"]["securitySchemes"]) == {"BearerAuth"}
    for path_item in schema["paths"].values():
        for operation in path_item.values():
            assert "x-auth-optional" not in operation
            assert not [p for p in operation.get("parameters", []) if p["name"].lower() == "authorization"]
    listing = schema["paths"]["/v1/workspaces/{workspace}/fieldnotes"]["get"]
    assert listing["security"] == [{"BearerAuth": []}, {}]
