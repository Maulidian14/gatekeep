"""Kill switch for GATEKEEP (Agentware Hackathon 2026, 28 Nov 2026).

A file flag (default ``.gatekeep-stop`` in the current working directory)
that any process can create to stop the agent. The flag file is checked on
every ``is_stopped()`` call — never cached — so a stop requested from
another process takes effect immediately. Stdlib only.
"""
from __future__ import annotations

from pathlib import Path

DEFAULT_FLAG_NAME = ".gatekeep-stop"


class KillSwitch:
    """File-flag kill switch."""

    def __init__(self, flag_path: str | Path | None = None) -> None:
        self.flag_path = (
            Path(flag_path)
            if flag_path is not None
            else Path.cwd() / DEFAULT_FLAG_NAME
        )
        self._stopped = False

    def is_stopped(self) -> bool:
        """True if the flag file exists or request_stop() was called.

        Checks the filesystem on every call (no caching).
        """
        return self._stopped or self.flag_path.exists()

    def request_stop(self) -> None:
        """Create the flag file (and remember the stop in-memory)."""
        self._stopped = True
        self.flag_path.parent.mkdir(parents=True, exist_ok=True)
        self.flag_path.touch(exist_ok=True)

    def clear(self) -> None:
        """Remove the flag file and reset the in-memory stop."""
        self._stopped = False
        try:
            self.flag_path.unlink()
        except FileNotFoundError:
            pass
