"""Pytest configuration for control.opteryx.app tests."""

import os
import sys


def pytest_configure(config):
    # Ensure the package root is on sys.path so `from app.main import service` works
    root = os.path.dirname(os.path.dirname(__file__))
    if root not in sys.path:
        sys.path.insert(0, root)
