"""Durable state counter for stateful signature keys.

WARNING: The SHRINCS state guide says a plain filesystem is NOT rollback-
resistant (backups, snapshots, VM restores, a copied directory). This file
store is the minimum viable implementation: atomic, fsync'd writes, and
store-then-sign ordering. For production, back it with a TPM / secure element
monotonic counter or mirror it to several independent stores.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Callable, Optional


class StateStore:
    def __init__(self, path: Path):
        self.path = Path(path)

    def read(self) -> dict:
        if not self.path.exists():
            return {"next": 0, "exhausted": False}
        return json.loads(self.path.read_text())

    def _write(self, state: dict) -> None:
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w") as f:
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        dir_fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def reserve(self, usable: Callable[[int], bool]) -> Optional[int]:
        """Claim the next counter, durably, before it is used.

        Returns the counter to sign with, or None if the stateful budget is
        used up (the caller should then sign statelessly).
        """
        state = self.read()
        if state.get("exhausted"):
            return None
        counter = int(state["next"])
        if not usable(counter):
            self._write({"next": counter, "exhausted": True})
            return None
        # Store first, then sign. A crash after this point wastes one leaf;
        # it can never cause a leaf to be used twice.
        self._write({"next": counter + 1, "exhausted": False})
        return counter
