"""Unit tests for the AUDIT log level added in app/logging_utils.py.

Covers the two properties xb500.opteryx's log transforms depend on:
`logger.audit(dict)` must (1) stamp `severity: AUDIT` so downstream
filtering on `jsonPayload.severity` works, and (2) land as a single raw
JSON line with no formatter prefix, so GCP Cloud Logging parses it into
`jsonPayload` rather than `textPayload`.
"""

import io
import json

from opteryx_shared_services.logging import _AuditOnlyFilter, get_logger


def _handler_with_filter(logger, filter_cls):
    return next(
        h for h in logger.handlers if any(isinstance(f, filter_cls) for f in h.filters)
    )


def test_audit_stamps_severity_and_emits_raw_json():
    logger = get_logger()

    audit_handler = _handler_with_filter(logger, _AuditOnlyFilter)
    buffer = io.StringIO()
    audit_handler.stream = buffer

    logger.audit({"event": "policy.created", "actor": "alice"})

    line = buffer.getvalue().strip()
    record = json.loads(line)  # must be valid, unwrapped JSON on its own line
    assert record["severity"] == "AUDIT"
    assert record["event"] == "policy.created"
    assert record["actor"] == "alice"


def test_audit_records_excluded_from_the_human_readable_handler():
    logger = get_logger()

    audit_handler = _handler_with_filter(logger, _AuditOnlyFilter)
    text_handler = next(h for h in logger.handlers if h is not audit_handler)
    buffer = io.StringIO()
    text_handler.stream = buffer

    logger.audit({"event": "policy.deleted"})
    logger.info("unrelated info line")

    output = buffer.getvalue()
    assert "policy.deleted" not in output
    assert "unrelated info line" in output


def test_audit_does_not_mutate_caller_payload():
    logger = get_logger()
    payload = {"event": "policy.updated"}
    logger.audit(payload)
    assert payload == {"event": "policy.updated"}
