"""Plot packet protocol errors."""

from __future__ import annotations


class PacketProtocolError(ValueError):
    """Raised when a plot packet violates the shared protocol contract."""
