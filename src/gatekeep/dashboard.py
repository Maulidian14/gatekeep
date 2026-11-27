"""Live monitoring dashboard (stdlib only).

Reads the trace JSONL files in ``traces/`` and serves a small status page
plus a JSON endpoint. No JavaScript framework, no extra dependency: the
page auto-refreshes every 5 seconds.

Run it with::

    python -m gatekeep serve [--port 8765] [--trace-dir traces]
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse


def load_runs(trace_dir: str | Path, limit: int = 10) -> list[dict]:
    """Newest-first summaries of the trace files in *trace_dir*."""
    trace_dir = Path(trace_dir)
    if not trace_dir.exists():
        return []
    runs = []
    for path in sorted(trace_dir.glob("*.jsonl"), reverse=True)[:limit]:
        events = []
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    events.append(json.loads(line))
        except (OSError, json.JSONDecodeError):
            continue
        if not events:
            continue
        steps = [e.get("step", "?") for e in events]
        outcome = next(
            (e.get("decision", "") for e in reversed(events)
             if e.get("step") == "run_finished"),
            events[-1].get("decision", ""),
        )
        last = events[-1]
        runs.append({
            "run_id": path.stem,
            "started": events[0].get("ts", ""),
            "events": len(events),
            "steps": steps,
            "outcome": outcome,
            "last_step": last.get("step", ""),
            "last_decision": last.get("decision", ""),
            "last_summary": last.get("output_summary", ""),
        })
    return runs


def render_dashboard(trace_dir: str | Path) -> str:
    """Full HTML status page for the runs in *trace_dir*."""
    runs = load_runs(trace_dir)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    rows = []
    if not runs:
        rows.append("<tr><td colspan='5'>No runs yet — traces will appear here.</td></tr>")
    for run in runs:
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(run['run_id'])}</code></td>"
            f"<td>{html.escape(run['started'])}</td>"
            f"<td>{html.escape(run['outcome'])}</td>"
            f"<td>{run['events']} events</td>"
            f"<td>{html.escape(' → '.join(run['steps']))}</td>"
            "</tr>"
        )
    latest = runs[0] if runs else None
    latest_block = ""
    if latest:
        latest_block = (
            "<h2>Latest run</h2>"
            f"<p><strong>{html.escape(latest['run_id'])}</strong> — "
            f"outcome <strong>{html.escape(latest['outcome'])}</strong>, "
            f"last step <code>{html.escape(latest['last_step'])}</code>: "
            f"{html.escape(latest['last_summary'])}</p>"
        )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="5">
<title>GATEKEEP — live runs</title>
<style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2em auto;padding:0 1em}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.4em;text-align:left}}
code{{background:#f0f0f0;padding:0 .2em}}</style></head>
<body><h1>GATEKEEP — live monitoring</h1>
<p>Updated {now} (auto-refreshes every 5 s). Source: trace JSONL in <code>{html.escape(str(trace_dir))}</code>.</p>
{latest_block}
<h2>Recent runs</h2>
<table><tr><th>Run</th><th>Started</th><th>Outcome</th><th>Events</th><th>Steps</th></tr>
{''.join(rows)}
</table>
<p><a href="/api/status">JSON status</a></p>
</body></html>"""


def make_handler(trace_dir: str):
    """HTTP handler class bound to *trace_dir*."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the console quiet
            pass

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802 - stdlib name
            path = urlparse(self.path).path
            if path == "/api/status":
                payload = json.dumps(
                    {"runs": load_runs(trace_dir)}, indent=2
                ).encode()
                self._send(200, payload, "application/json")
            elif path in ("/", "/index.html"):
                self._send(
                    200, render_dashboard(trace_dir).encode(), "text/html",
                )
            else:
                self._send(404, b"not found", "text/plain")

    return Handler


def serve(trace_dir: str, host: str = "127.0.0.1", port: int = 8765) -> None:
    """Serve the dashboard forever (Ctrl-C to stop)."""
    server = ThreadingHTTPServer((host, port), make_handler(trace_dir))
    print(f"GATEKEEP dashboard at http://{host}:{port}/  (trace dir: {trace_dir})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\ndashboard stopped")
