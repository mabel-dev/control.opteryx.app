# Importing the config client here, in the package `__init__`, is deliberate:
# it is the earliest hook the service has. Python runs this file before the
# body of any `app.*` module, so the configuration document is read and copied
# into `os.environ` before anything in the service can import `opteryx` or
# `opteryx_catalog`. Both bind their settings into module-level constants at
# import and never re-read them, so a promotion one import too late is a
# promotion that changes nothing.
import os

from opteryx_shared_services import config  # noqa: F401
from opteryx_shared_services.logging import set_log_name

# Control connects to the PostgreSQL servers customers name: the engine's client must not
# reach addresses on this machine or its network (opteryx.config.ALLOW_LOCAL_READS). It
# checks as it connects, so a name that changes after `assert_safe_host` is caught too.
# Set before `opteryx` reads it at import.
os.environ["ALLOW_LOCAL_READS"] = "0"

# Every record this service emits is named `opteryx.control`. Set before anything
# has called `get_logger()` -- the name is bound when the logger is first
# configured, and a later change would leave earlier records under the default.
set_log_name("opteryx.control")

"""Opteryx Policy Management Service."""
__version__ = "0.0.0"
