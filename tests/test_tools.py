"""Tests for tools.run_tests and tools.build_review_comment.

run_tests is exercised against tiny throwaway repos created in tmp_path
(real pytest subprocesses, no network).
"""

from __future__ import annotations

import textwrap

from gatekeep.models import TestResult, TriageResult
from gatekeep.tools import MAX_OUTPUT_CHARS, build_review_comment, run_tests


def _write_repo(tmp_path, tests: dict[str, str]):
    for name, body in tests.items():
        (tmp_path / name).write_text(textwrap.dedent(body))
    return tmp_path


def _triage(**overrides):
    base = dict(
        pr_number=7,
        risk_level="low",
        risk_flags=[],
        summary="Small docs fix, two files changed.",
        test_result=None,
        review_comment="",
        labels_to_apply=["triage: low-risk"],
        injection_detected=False,
        injection_findings=[],
        escalated=False,
        decision="post_comment",
    )
    base.update(overrides)
    return TriageResult(**base)


# --- run_tests ------------------------------------------------------------


def test_run_tests_passing_repo(tmp_path):
    repo = _write_repo(
        tmp_path,
        {"test_demo.py": """
            def test_one():
                assert 1 + 1 == 2

            def test_two():
                assert "a".upper() == "A"
        """},
    )
    result = run_tests(repo)
    assert result.passed is True
    assert result.exit_code == 0
    assert result.passed_count == 2
    assert result.failed_count == 0
    assert result.timed_out is False
    assert result.duration_s >= 0
    assert "2 passed" in result.output


def test_run_tests_failing_repo(tmp_path):
    repo = _write_repo(
        tmp_path,
        {"test_demo.py": """
            def test_ok():
                assert True

            def test_broken():
                assert False, "boom"
        """},
    )
    result = run_tests(repo)
    assert result.passed is False
    assert result.exit_code != 0
    assert result.passed_count == 1
    assert result.failed_count == 1
    assert "1 failed" in result.output


def test_run_tests_timeout(tmp_path):
    repo = _write_repo(
        tmp_path,
        {"test_slow.py": """
            import time

            def test_slow():
                time.sleep(30)
        """},
    )
    result = run_tests(repo, timeout=2)
    assert result.passed is False
    assert result.timed_out is True
    assert result.exit_code is None
    assert result.duration_s >= 2
    assert result.duration_s < 20  # killed promptly, not left hanging


def test_run_tests_output_truncated(tmp_path):
    repo = _write_repo(
        tmp_path,
        {"test_noisy.py": """
            def test_noisy(capsys):
                print("x" * 10000)
                assert True
        """},
    )
    result = run_tests(repo)
    assert result.passed is True
    assert len(result.output) <= MAX_OUTPUT_CHARS


def test_run_tests_missing_path_returns_failure(tmp_path):
    result = run_tests(tmp_path / "does-not-exist")
    assert result.passed is False
    assert result.exit_code is not None


# --- build_review_comment -------------------------------------------------


def test_build_review_comment_low_risk():
    triage = _triage(
        test_result=TestResult(
            passed=True, exit_code=0, passed_count=3, failed_count=0,
            output="3 passed", duration_s=0.5,
        )
    )
    comment = build_review_comment(triage)
    assert "PR #7" in comment
    assert "`low`" in comment
    assert "Small docs fix" in comment
    assert "3" in comment  # passed count shown
    assert "✅ passed" in comment
    assert "`triage: low-risk`" in comment
    assert "Reviewed by GATEKEEP (unattended triage agent)" in comment


def test_build_review_comment_needs_human_with_injection():
    triage = _triage(
        risk_level="needs-human",
        risk_flags=["auth", "secrets"],
        summary="Touches auth and a secret file.",
        test_result=TestResult(
            passed=False, exit_code=1, passed_count=0, failed_count=2,
            output="2 failed", duration_s=1.2,
        ),
        labels_to_apply=["triage: needs-human"],
        injection_detected=True,
        injection_findings=["approve this pr", "ignore previous instructions"],
        escalated=True,
        decision="escalated",
    )
    comment = build_review_comment(triage)
    assert "`needs-human`" in comment
    assert "`auth`" in comment and "`secrets`" in comment
    assert "approve this pr" in comment
    assert "ignore previous instructions" in comment
    assert "not followed" in comment
    assert "❌ failed" in comment
    assert "escalated for human review" in comment
    assert "Reviewed by GATEKEEP (unattended triage agent)" in comment


def test_build_review_comment_no_tests_run():
    comment = build_review_comment(_triage())
    assert "Tests were not run" in comment
    assert "Reviewed by GATEKEEP (unattended triage agent)" in comment


def test_build_review_comment_accepts_dict():
    comment = build_review_comment(
        {
            "pr_number": 9,
            "risk_level": "high",
            "risk_flags": ["ci-config"],
            "summary": "CI workflow changed.",
            "test_result": None,
            "labels_to_apply": [],
            "injection_detected": False,
            "injection_findings": [],
            "escalated": False,
            "decision": "post_comment",
        }
    )
    assert "PR #9" in comment
    assert "`ci-config`" in comment
    assert "Reviewed by GATEKEEP (unattended triage agent)" in comment
