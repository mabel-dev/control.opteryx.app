"""Shared logging setup, emitting GCP-compatible structured logs.

Two output formats, chosen automatically:

- **Structured JSON**, one object per line, whenever `K_SERVICE` is set (every
  Cloud Run deployment) or `LOG_FORMAT=json` is set explicitly. Cloud Logging
  parses each line into `jsonPayload` and lifts the special fields
  (`severity`, `message`, `logging.googleapis.com/*`) onto the LogEntry.
- **Human-readable text** everywhere else, because
  `timestamp | LEVEL | name | message` is far easier to read in a terminal
  than a JSON blob.

This replaces the removed `orso.logging` module, which returned a
`GoogleLogger` under `K_SERVICE` and a stdlib logger otherwise. That class had
a different method surface from `logging.Logger` (no `.exception()`, single
argument only), which caused deploy-only crashes *inside exception handlers*.
A stdlib logger with a formatter swapped underneath it gets the same
structured output without a second, subtly different logger class.

**Severity is a cross-service contract, not just a level name.** Cloud
Logging's recognized severities are DEFAULT/DEBUG/INFO/NOTICE/WARNING/ERROR/
CRITICAL/ALERT/EMERGENCY, but an *unrecognized* string in the `severity` key
survives into `jsonPayload.severity` rather than being dropped, and this fleet
relies on that: xb500.opteryx's `transform_billing_logs.py` selects records
with `jsonPayload.severity == "BILLING"`, and audit records are marked
`"AUDIT"` the same way. So a caller-supplied severity on a dict payload is
passed through verbatim. Only ordinary log levels are mapped to Cloud
Logging's own severities - which is the actual fix here, since those used to
be emitted as formatted text and therefore landed as `textPayload` at DEFAULT
severity, invisible to severity-based filtering and alerting even for errors.
"""

import json
import logging
import os
import sys
from contextvars import ContextVar
from functools import lru_cache
from typing import Optional

AUDIT = 80
logging.addLevelName(AUDIT, "AUDIT")

# Python level -> Cloud Logging LogSeverity. AUDIT is deliberately absent: an
# audit record carries its own severity string in the payload (see below).
_SEVERITY_BY_LEVEL = {
    logging.DEBUG: "DEBUG",
    logging.INFO: "INFO",
    logging.WARNING: "WARNING",
    logging.ERROR: "ERROR",
    logging.CRITICAL: "CRITICAL",
}

# Set per request by the audit middleware from the inbound
# `X-Cloud-Trace-Context` header, so every line logged while serving a request
# correlates to that request in the Cloud Logging UI.
_trace_context: ContextVar[Optional[str]] = ContextVar("trace_context", default=None)


def set_trace_context(trace: Optional[str]) -> None:
    """Record the current request's trace id for subsequent log lines."""
    _trace_context.set(trace)


def _severity_for(record: logging.LogRecord) -> str:
    return _SEVERITY_BY_LEVEL.get(record.levelno, logging.getLevelName(record.levelno))


def _audit(self: logging.Logger, message, *args, **kwargs):
    if isinstance(message, dict):
        # Stamp the severity so log-processing pipelines can select audit
        # records from the JSON payload alone, without needing the LogEntry's
        # own GCP-assigned severity. Caller-supplied severity wins: a billing
        # event passes `severity="BILLING"` and must keep it.
        message = json.dumps({"severity": "AUDIT", **message})
    if self.isEnabledFor(AUDIT):
        self._log(AUDIT, message, args, stacklevel=2, **kwargs)


if not hasattr(logging.Logger, "audit"):
    logging.Logger.audit = _audit


class _AuditOnlyFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno == AUDIT


class _ExcludeAuditFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno != AUDIT


class StructuredFormatter(logging.Formatter):
    """Render a record as a single-line JSON object for Cloud Logging.

    One line per record, no formatter prefix: Cloud Logging only parses a
    stdout/stderr line into `jsonPayload` when the whole line is valid JSON.
    """

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "severity": _severity_for(record),
            "message": record.getMessage(),
            "logging.googleapis.com/sourceLocation": {
                "file": record.pathname,
                "line": str(record.lineno),
                "function": record.funcName,
            },
            "logger": record.name,
        }

        trace = _trace_context.get()
        if trace:
            # Cloud Run's own trace id, so app lines group under the request
            # entry rather than floating loose in the log stream.
            payload["logging.googleapis.com/trace"] = trace

        if record.exc_info:
            # Error Reporting picks up an exception when the traceback is part
            # of `message`, not a sibling field - so `logger.exception(...)`
            # produces a grouped, alertable error rather than a bare string.
            payload["message"] = f"{payload['message']}\n{self.formatException(record.exc_info)}"

        # Anything passed via `extra=` that isn't a standard LogRecord
        # attribute rides along as its own jsonPayload field.
        for key, value in record.__dict__.items():
            if key not in _RESERVED_RECORD_KEYS and not key.startswith("_"):
                payload.setdefault(key, value)

        return json.dumps(payload, default=str)


class AuditFormatter(logging.Formatter):
    """Emit an audit record's own JSON verbatim.

    `logger.audit(dict)` has already serialized the payload, including its
    `severity` discriminator. Re-wrapping it here would nest the fields one
    level deeper and break every downstream selector, so the message is passed
    straight through - in both output modes, since audit records are machine
    -read in local development too.
    """

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        trace = _trace_context.get()
        if not trace:
            return message
        try:
            payload = json.loads(message)
        except (TypeError, ValueError):
            return message
        if not isinstance(payload, dict):
            return message
        payload.setdefault("logging.googleapis.com/trace", trace)
        return json.dumps(payload, default=str)


_RESERVED_RECORD_KEYS = frozenset(
    logging.LogRecord("", 0, "", 0, "", None, None).__dict__.keys()
) | {"message", "asctime", "taskName"}


def _use_structured_logging() -> bool:
    """Structured output on Cloud Run, or wherever it is asked for explicitly."""
    explicit = os.environ.get("LOG_FORMAT", "").strip().lower()
    if explicit:
        return explicit == "json"
    return bool(os.environ.get("K_SERVICE"))


@lru_cache(1)
def get_logger() -> logging.Logger:
    logger = logging.getLogger("opteryx.control")
    logger.setLevel(int(os.environ.get("LOGGING_LEVEL", logging.INFO)))
    if not logger.handlers:
        structured = _use_structured_logging()

        handler = logging.StreamHandler()
        handler.setFormatter(
            StructuredFormatter()
            if structured
            else logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
        )
        handler.addFilter(_ExcludeAuditFilter())
        logger.addHandler(handler)

        audit_handler = logging.StreamHandler(sys.stdout)
        audit_handler.setFormatter(AuditFormatter())
        audit_handler.addFilter(_AuditOnlyFilter())
        logger.addHandler(audit_handler)

        # Records are emitted by this logger's own handlers; letting them also
        # propagate to the root logger would duplicate every line under
        # uvicorn's default configuration.
        logger.propagate = False
    return logger
