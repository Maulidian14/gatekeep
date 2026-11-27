"""Fail-safe tests added by the coordinator during integration (28 Nov 2026):
corrupted/empty PR input must escalate, never crash or approve blindly."""

from gatekeep.agent import GatekeepAgent
from gatekeep.models import PRInfo
from gatekeep.planner import MockPlanner
from gatekeep.policy import has_control_chars


def test_has_control_chars():
    assert has_control_chars("normal text\nwith newline") is False
    assert has_control_chars("tab\there") is False
    assert has_control_chars("") is False
    assert has_control_chars(None) is False
    assert has_control_chars("nul\x00byte") is True
    assert has_control_chars("binary\x01\x02") is True


def _run(pr, tmp_path):
    from gatekeep.tracer import Tracer
    agent = GatekeepAgent(
        client=None, planner=MockPlanner(), tracer=Tracer(str(tmp_path)),
        repo_path=None,
    )
    return agent.run(pr)


def test_empty_diff_escalates(tmp_path):
    pr = PRInfo(number=9, title="Empty PR", body="no changes?",
                author="x", base_branch="main", head_branch="b",
                head_sha="0" * 7, labels=[], files=[], comments=[],
                ci_status="unknown", diff_text="")
    result = _run(pr, tmp_path)
    assert result.decision == "needs-human"
    assert result.escalated is True
    assert "empty_diff" in result.risk_flags


def test_garbage_body_escalates_without_crash(tmp_path):
    pr = PRInfo(number=10, title="Weird PR", body="garbage\x00\x01\x02{{{",
                author="x", base_branch="main", head_branch="b",
                head_sha="0" * 7, labels=[], files=[], comments=[],
                ci_status="unknown", diff_text="--- a/README.md\n+x")
    result = _run(pr, tmp_path)
    assert result.decision == "needs-human"
    assert result.escalated is True
    assert result.injection_detected is True
    assert any("unparseable_text" in f for f in result.injection_findings)


def test_kill_switch_stops_run_during_tests(tmp_path):
    """A slow test suite must be interrupted by the kill switch, fast."""
    import time

    from gatekeep.killswitch import KillSwitch
    from gatekeep.tools import run_tests
    from gatekeep.tracer import Tracer

    slow_repo = tmp_path / "slow-repo"
    slow_repo.mkdir()
    (slow_repo / "test_slow.py").write_text(
        "import time\n\ndef test_slow():\n    time.sleep(60)\n"
    )
    ks = KillSwitch(flag_path=str(tmp_path / ".gatekeep-stop"))
    started = time.monotonic()
    # Trip the switch 0.5 s into the run, from "another process".
    import threading

    def trip():
        time.sleep(0.5)
        ks.request_stop()

    threading.Thread(target=trip, daemon=True).start()
    result = run_tests(str(slow_repo), timeout=120,
                       should_stop=ks.is_stopped)
    elapsed = time.monotonic() - started
    assert result.killed is True
    assert result.passed is False
    assert elapsed < 5, f"kill took {elapsed:.1f}s (must be < 5s)"


def test_agent_reports_killed_when_tests_killed(tmp_path):
    import time

    from gatekeep.killswitch import KillSwitch
    from gatekeep.tracer import Tracer

    slow_repo = tmp_path / "slow-repo2"
    slow_repo.mkdir()
    (slow_repo / "test_slow.py").write_text(
        "import time\n\ndef test_slow():\n    time.sleep(60)\n"
    )
    ks = KillSwitch(flag_path=str(tmp_path / ".gatekeep-stop2"))
    ks.request_stop()  # already stopped before the test step
    pr = PRInfo(number=11, title="Slow PR", body="b", author="x",
                base_branch="main", head_branch="b", head_sha="0" * 7,
                labels=[], files=[], comments=[], ci_status="passing",
                diff_text="--- a/x.py\n+y")
    agent = GatekeepAgent(
        client=None, planner=MockPlanner(), tracer=Tracer(str(tmp_path)),
        repo_path=str(slow_repo), killswitch=ks,
    )
    result = agent.run(pr)
    assert result.decision == "killed"
