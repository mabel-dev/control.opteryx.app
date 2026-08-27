"""Tests for GCP-compatible structured logging (`app/logging_utils.py`).

Cloud Logging parses a stdout/stderr line into `jsonPayload` only when the
whole line is valid JSON, and lifts `severity`, `message` and the
`logging.googleapis.com/*` keys onto the LogEntry. Before this, every level
except AUDIT was emitted as `timestamp | LEVEL | name | message` text, so
application logs - including errors - landed as `textPayload` at DEFAULT
severity: invisible to severity filters, alerting policies and Error
Reporting.

The severity assertions are the load-bearing ones. An unrecognized severity
string survives into `jsonPayload.severity` instead of being dropped, and this
fleet depends on that: xb500.opteryx's `transform_billing_logs.py` selects
records with `jsonPayload.severity == "BILLING"`, and audit records are marked
`"AUDIT"` the same way. Mapping those onto Cloud Logging's own severity names
would silently empty a downstream pipeline.
"""

import json
import logging

import pytest

from opteryx_shared_services.logging import AUDIT
from opteryx_shared_services.logging import AuditFormatter
from opteryx_shared_services.logging import StructuredFormatter
from opteryx_shared_services.logging import _use_structured_logging
from opteryx_shared_services.logging import set_trace_context


@pytest.fixture(autouse=True)
def _clear_trace():
    set_trace_context(None)
    yield
    set_trace_context(None)


def _record(level=logging.INFO, msg="hello", exc_info=None, **extra):
    record = logging.LogRecord(
        name="opteryx.control",
        level=level,
        pathname="/app/routes/v1/accounts.py",
        lineno=42,
        msg=msg,
        args=None,
        exc_info=exc_info,
        func="create_account",
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def _formatted(record):
    return json.loads(StructuredFormatter().format(record))


# ---------------------------------------------------------------------------
# Output shape
# ---------------------------------------------------------------------------


def test_emits_single_line_json():
    line = StructuredFormatter().format(_record())
    assert "\n" not in line
    assert json.loads(line)["message"] == "hello"


def test_carries_source_location():
    payload = _formatted(_record())
    location = payload["logging.googleapis.com/sourceLocation"]
    assert location["file"] == "/app/routes/v1/accounts.py"
    # Cloud Logging's sourceLocation.line is a string, not an int.
    assert location["line"] == "42"
    assert location["function"] == "create_account"


def test_extra_fields_ride_along():
    payload = _formatted(_record(account_id="acct1"))
    assert payload["account_id"] == "acct1"


def test_message_interpolates_args():
    record = logging.LogRecord(
        name="opteryx.control",
        level=logging.INFO,
        pathname="x.py",
        lineno=1,
        msg="account %s created",
        args=("acct1",),
        exc_info=None,
    )
    assert _formatted(record)["message"] == "account acct1 created"


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "level,expected",
    [
        (logging.DEBUG, "DEBUG"),
        (logging.INFO, "INFO"),
        (logging.WARNING, "WARNING"),
        (logging.ERROR, "ERROR"),
        (logging.CRITICAL, "CRITICAL"),
    ],
)
def test_levels_map_to_cloud_logging_severities(level, expected):
    assert _formatted(_record(level=level))["severity"] == expected


def test_error_severity_is_not_default():
    """The actual regression: an error must arrive as ERROR.

    Emitted as formatted text it landed as `textPayload` at DEFAULT severity,
    so no alerting policy or severity filter could ever see it.
    """
    assert _formatted(_record(level=logging.ERROR))["severity"] == "ERROR"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


def test_exception_traceback_is_part_of_message():
    """Error Reporting groups an exception only when the traceback is in
    `message`, not in a sibling field."""
    try:
        raise ValueError("boom")
    except ValueError:
        import sys

        payload = _formatted(_record(level=logging.ERROR, exc_info=sys.exc_info()))

    assert payload["severity"] == "ERROR"
    assert payload["message"].startswith("hello\n")
    assert "ValueError: boom" in payload["message"]
    assert "Traceback" in payload["message"]


# ---------------------------------------------------------------------------
# Audit / custom severity - the cross-service contract
# ---------------------------------------------------------------------------


def test_audit_payload_passes_through_verbatim():
    """`logger.audit(dict)` has already serialized its payload. Re-wrapping it
    would nest every field a level deeper and break downstream selectors."""
    body = json.dumps({"severity": "AUDIT", "event": "policy.created"})
    record = logging.LogRecord("opteryx.control", AUDIT, "x.py", 1, body, None, None)
    assert json.loads(AuditFormatter().format(record)) == {
        "severity": "AUDIT",
        "event": "policy.created",
    }


def test_custom_severity_survives():
    """xb500.opteryx selects billing records on `jsonPayload.severity ==
    "BILLING"`. Mapping that to a Cloud Logging severity would empty the
    pipeline silently."""
    body = json.dumps({"severity": "BILLING", "billing_account": "acct1"})
    record = logging.LogRecord("opteryx.control", AUDIT, "x.py", 1, body, None, None)
    payload = json.loads(AuditFormatter().format(record))
    assert payload["severity"] == "BILLING"
    assert payload["billing_account"] == "acct1"


# ---------------------------------------------------------------------------
# Trace correlation
# ---------------------------------------------------------------------------


def test_trace_is_attached_when_set():
    set_trace_context("projects/p/traces/abc123")
    payload = _formatted(_record())
    assert payload["logging.googleapis.com/trace"] == "projects/p/traces/abc123"


def test_trace_is_omitted_when_unset():
    assert "logging.googleapis.com/trace" not in _formatted(_record())


def test_audit_records_get_the_trace_too():
    set_trace_context("projects/p/traces/abc123")
    body = json.dumps({"severity": "AUDIT", "event": "policy.created"})
    record = logging.LogRecord("opteryx.control", AUDIT, "x.py", 1, body, None, None)
    payload = json.loads(AuditFormatter().format(record))
    assert payload["logging.googleapis.com/trace"] == "projects/p/traces/abc123"
    assert payload["severity"] == "AUDIT"


# ---------------------------------------------------------------------------
# Format selection
# ---------------------------------------------------------------------------


def test_structured_on_cloud_run(monkeypatch):
    monkeypatch.delenv("LOG_FORMAT", raising=False)
    monkeypatch.setenv("K_SERVICE", "control-opteryx")
    assert _use_structured_logging() is True


def test_text_locally(monkeypatch):
    monkeypatch.delenv("LOG_FORMAT", raising=False)
    monkeypatch.delenv("K_SERVICE", raising=False)
    assert _use_structured_logging() is False


def test_log_format_overrides_both_ways(monkeypatch):
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.setenv("LOG_FORMAT", "json")
    assert _use_structured_logging() is True

    monkeypatch.setenv("K_SERVICE", "control-opteryx")
    monkeypatch.setenv("LOG_FORMAT", "text")
    assert _use_structured_logging() is False
