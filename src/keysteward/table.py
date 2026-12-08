"""The key table: keys in memory only."""

from __future__ import annotations

from typing import Dict, List, Optional


class KeyTable:
    """Keys in memory only, as bytearrays so a wipe can overwrite them."""

    def __init__(self) -> None:
        self._keys: Dict[str, bytearray] = {}

    def load(self, service: str, value: bytes) -> None:
        self._keys[service] = bytearray(value)

    def get(self, service: str) -> Optional[str]:
        held = self._keys.get(service)
        return None if held is None else held.decode()

    def names(self) -> List[str]:
        return sorted(self._keys)

    def wipe(self) -> None:
        # A copy of the values, so a wipe on two threads at once cannot trip over a clear.
        for held in list(self._keys.values()):
            for index in range(len(held)):
                held[index] = 0
        self._keys.clear()

    def __repr__(self) -> str:
        return f"KeyTable(services={self.names()})"
