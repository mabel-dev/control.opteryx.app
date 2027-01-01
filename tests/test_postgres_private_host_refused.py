"""The PostgreSQL client control uses refuses a private address as it connects."""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# A process of its own: the engine reads the setting once, when it is imported.
PROGRAM = """
import app
from opteryx.operators._operators import pg_query_text_rows

server = {"host": "localhost", "port": 9, "dbname": "d", "user": "u", "password": "p"}
try:
    pg_query_text_rows(server, "SELECT 1", [])
except RuntimeError as error:
    print(error)
"""


def test_a_name_for_a_private_address_is_refused_at_connection():
    ran = subprocess.run(
        [sys.executable, "-c", PROGRAM],
        cwd=ROOT,
        env={**os.environ, "ALLOW_LOCAL_READS": "1"},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert ran.returncode == 0, ran.stderr
    assert "refused to connect to 'localhost' at non-public address" in ran.stdout, ran.stdout
