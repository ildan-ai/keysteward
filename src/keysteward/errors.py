"""Errors shared by every module."""

from __future__ import annotations


class BrokerError(Exception):
    """A start-up or config failure. The message never carries a key."""
