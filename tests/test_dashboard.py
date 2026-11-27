"""Dashboard tests (no network server started, except one localhost check)."""

import json
import threading
import urllib.request

from gatekeep.dashboard import load_runs, render_dashboard, serve
from gatekeep.tracer import Tracer


def _write_trace(trace_dir, run_id="run1"):
    tracer = Tracer(str(trace_dir), run_id=run_id)
    tracer.emit("fetch_pr", tool="github_client", output_summary="PR #1")
    tracer.emit("plan", output_summary="low-risk", decision="low-risk")
    tracer.finish("low-risk")
    return tracer


def test_load_runs_and_render(tmp_path):
    _write_trace(tmp_path)
    runs = load_runs(str(tmp_path))
    assert len(runs) == 1
    assert runs[0]["outcome"] == "low-risk"
    assert runs[0]["events"] == 3
    html = render_dashboard(str(tmp_path))
    assert "run1" in html
    assert "low-risk" in html


def test_load_runs_empty_dir(tmp_path):
    assert load_runs(str(tmp_path)) == []
    assert "No runs yet" in render_dashboard(str(tmp_path))


def test_serve_localhost(tmp_path):
    _write_trace(tmp_path)
    from http.server import ThreadingHTTPServer
    from gatekeep.dashboard import make_handler

    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(str(tmp_path)))
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status",
                                     timeout=5) as resp:
            data = json.loads(resp.read())
        assert len(data["runs"]) == 1
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/",
                                     timeout=5) as resp:
            assert b"GATEKEEP" in resp.read()
    finally:
        server.shutdown()
