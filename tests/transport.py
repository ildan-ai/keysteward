"""Markers for tests whose subject is the Unix socket transport, which macOS no
longer serves; the macOS request path has its own tests in tests/test_mach_*.py."""

import sys

import pytest

socket_transport_only = pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS serves a Mach service, not a Unix socket; see tests/test_mach_*.py",
)
