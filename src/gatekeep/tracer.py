"""JSONL tracer for GATEKEEP (Agentware Hackathon 2026, 28 Nov 2026).

One JSON object per line in ``<trace_dir>/<run_id>.jsonl``. Thread-safe.
Stdlib only.
"""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Tracer:
    """Append-only JSONL event tracer for one agent run."""

    def __init__(self, trace_dir: str | Path, run_id: str | None = None) -> None:
        self.trace_dir = Path(trace_dir)
        self.run_id = run_id or (
            f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:8]}"
        )
        self._path = self.trace_dir / f"{self.run_id}.jsonl"
        self._lock = threading.Lock()
        self.trace_dir.mkdir(parents=True, exist_ok=True)

    @property
    def path(self) -> Path:
        """Path of the trace file for this run."""
        return self._path

    def emit(
        self,
        step: str,
        tool: str | None = None,
        input_summary: str = "",
        output_summary: str = "",
        decision: str = "",
        duration_ms: float | None = None,
    ) -> dict:
        """Write one JSON event line. Returns the event dict."""
        event: dict = {
            "ts": _utc_now_iso(),
            "run_id": self.run_id,
            "step": step,
            "tool": tool,
            "input_summary": input_summary,
            "output_summary": output_summary,
            "decision": decision,
            "duration_ms": duration_ms,
        }
        line = json.dumps(event, ensure_ascii=False)
        with self._lock:
            with open(self._path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
        return event

    def finish(self, outcome: str) -> dict:
        """Write the terminal ``run_finished`` event."""
        return self.emit(
            step="run_finished",
            output_summary=str(outcome),
            decision=str(outcome),
        )
