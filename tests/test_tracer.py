"""Tests for gatekeep.tracer (contracts-h1.md, Worker 3)."""
import json
import threading

from gatekeep.tracer import Tracer


def read_events(tracer):
    with open(tracer.path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def test_emit_writes_one_json_line_per_event(tmp_path):
    tracer = Tracer(tmp_path, run_id="run1")
    tracer.emit("fetch_pr", tool="github", input_summary="PR #1",
                output_summary="ok", decision="continue")
    events = read_events(tracer)
    assert len(events) == 1
    ev = events[0]
    assert ev["step"] == "fetch_pr"
    assert ev["tool"] == "github"
    assert ev["input_summary"] == "PR #1"
    assert ev["output_summary"] == "ok"
    assert ev["decision"] == "continue"
    assert ev["run_id"] == "run1"
    assert ev["ts"]  # ISO UTC timestamp present
    assert "duration_ms" in ev


def test_path_property_points_at_jsonl_file(tmp_path):
    tracer = Tracer(tmp_path, run_id="abc")
    assert str(tracer.path).endswith("abc.jsonl")
    assert tracer.path.parent == tmp_path


def test_trace_dir_created_if_missing(tmp_path):
    tracer = Tracer(tmp_path / "deep" / "traces", run_id="x")
    tracer.emit("step1")
    assert tracer.path.exists()


def test_run_id_generated_when_not_given(tmp_path):
    tracer = Tracer(tmp_path)
    assert tracer.run_id
    tracer.emit("step1")
    assert tracer.path.exists()
    assert tracer.path.name == f"{tracer.run_id}.jsonl"


def test_finish_writes_run_finished_event(tmp_path):
    tracer = Tracer(tmp_path, run_id="run2")
    tracer.emit("fetch_pr")
    tracer.finish("low-risk")
    events = read_events(tracer)
    assert len(events) == 2
    assert events[-1]["step"] == "run_finished"
    assert events[-1]["decision"] == "low-risk"
    assert events[-1]["output_summary"] == "low-risk"


def test_emit_defaults(tmp_path):
    tracer = Tracer(tmp_path, run_id="run3")
    event = tracer.emit("scan")
    assert event["tool"] is None
    assert event["input_summary"] == ""
    assert event["output_summary"] == ""
    assert event["decision"] == ""
    assert event["duration_ms"] is None


def test_emit_with_duration(tmp_path):
    tracer = Tracer(tmp_path, run_id="run4")
    tracer.emit("run_tests", duration_ms=123.5)
    assert read_events(tracer)[0]["duration_ms"] == 123.5


def test_thread_safe_concurrent_emit(tmp_path):
    tracer = Tracer(tmp_path, run_id="concurrent")
    n_threads, n_events = 8, 25

    def worker(n):
        for i in range(n_events):
            tracer.emit(f"step-{n}-{i}")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    events = read_events(tracer)
    assert len(events) == n_threads * n_events
    steps = {e["step"] for e in events}
    assert len(steps) == n_threads * n_events  # no lost / merged lines
