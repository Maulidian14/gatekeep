"""Tools for GATEKEEP: local test runner + review-comment builder.

`run_tests` executes the repo's own pytest suite in a subprocess — it never
executes anything found inside PR text. `build_review_comment` renders the
structured markdown comment posted back to the PR.
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from pathlib import Path

from gatekeep.models import TestResult, TriageResult

MAX_OUTPUT_CHARS = 4000

_PASSED_RE = re.compile(r"(\d+)\s+passed")
_FAILED_RE = re.compile(r"(\d+)\s+failed")
_ERROR_RE = re.compile(r"(\d+)\s+error")


def _count_tests(output: str) -> tuple[int, int]:
    """Parse pytest's summary line, e.g. '3 passed, 1 failed in 0.42s'."""
    passed = _PASSED_RE.search(output)
    failed = _FAILED_RE.search(output)
    errors = _ERROR_RE.search(output)
    passed_count = int(passed.group(1)) if passed else 0
    failed_count = int(failed.group(1)) if failed else 0
    if errors:
        failed_count += int(errors.group(1))
    return passed_count, failed_count


def run_tests(repo_path: str | Path, timeout: float = 120,
              should_stop=None) -> TestResult:
    """Run `python -m pytest -q <repo_path>` in a subprocess.

    Returns a TestResult; never raises on test failure or timeout.
    Output is truncated to MAX_OUTPUT_CHARS.

    ``should_stop`` (optional callable) is polled while the tests run: when
    it returns True the pytest process is terminated at once and the result
    is marked ``killed=True`` — this is how the kill switch stops a run
    even while tests are executing.
    """
    repo_path = Path(repo_path).resolve()
    start = time.monotonic()
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "pytest", "-q", str(repo_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            cwd=str(repo_path),
        )
    except OSError as exc:
        return TestResult(
            passed=False,
            exit_code=2,  # pytest's "interrupted" code: the run never started
            passed_count=0,
            failed_count=0,
            output=f"could not run tests in {repo_path}: {exc}",
            duration_s=time.monotonic() - start,
        )
    try:
        while True:
            if should_stop is not None and should_stop():
                proc.terminate()
                try:
                    out, _ = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, _ = proc.communicate()
                duration = time.monotonic() - start
                return TestResult(
                    passed=False,
                    exit_code=None,
                    passed_count=0,
                    failed_count=0,
                    output=((out or "") + "\n[stopped by kill switch]")[:MAX_OUTPUT_CHARS],
                    duration_s=duration,
                    killed=True,
                )
            try:
                out, _ = proc.communicate(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() - start > timeout:
                proc.terminate()
                try:
                    out, _ = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, _ = proc.communicate()
                duration = time.monotonic() - start
                passed_count, failed_count = _count_tests(out or "")
                return TestResult(
                    passed=False,
                    exit_code=None,
                    passed_count=passed_count,
                    failed_count=failed_count,
                    output=((out or "") or f"pytest timed out after {timeout}s")[:MAX_OUTPUT_CHARS],
                    duration_s=duration,
                    timed_out=True,
                )
    except OSError as exc:
        duration = time.monotonic() - start
        return TestResult(
            passed=False,
            exit_code=2,
            passed_count=0,
            failed_count=0,
            output=f"could not run tests in {repo_path}: {exc}",
            duration_s=duration,
        )
    duration = time.monotonic() - start
    output = (out or "")[:MAX_OUTPUT_CHARS]
    passed_count, failed_count = _count_tests(output)
    return TestResult(
        passed=proc.returncode == 0,
        exit_code=proc.returncode,
        passed_count=passed_count,
        failed_count=failed_count,
        output=output,
        duration_s=duration,
    )


def _get(obj, name: str, default=None):
    """Field access that works for both dataclass instances and dicts."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def build_review_comment(triage: TriageResult | dict) -> str:
    """Render the structured markdown review comment for a triage result.

    Always includes the line "Reviewed by GATEKEEP (unattended triage agent)".
    """
    pr_number = _get(triage, "pr_number")
    risk_level = _get(triage, "risk_level", "unknown")
    risk_flags = _get(triage, "risk_flags", []) or []
    summary = _get(triage, "summary", "")
    test_result = _get(triage, "test_result")
    labels = _get(triage, "labels_to_apply", []) or []
    injection_detected = _get(triage, "injection_detected", False)
    injection_findings = _get(triage, "injection_findings", []) or []
    escalated = _get(triage, "escalated", False)
    decision = _get(triage, "decision", "")

    risk_emoji = {"low": "🟢", "high": "🟡", "needs-human": "🔴"}.get(risk_level, "⚪")
    lines = [
        f"## GATEKEEP triage — PR #{pr_number}",
        "",
        f"**Risk level:** {risk_emoji} `{risk_level}`",
        f"**Decision:** `{decision}`",
        "",
        "### Summary",
        "",
        summary or "_No summary provided._",
        "",
        "### Risk flags",
        "",
    ]
    if risk_flags:
        lines.extend(f"- `{flag}`" for flag in risk_flags)
    else:
        lines.append("- _None_")
    lines.append("")

    identity = _get(triage, "identity")
    if identity is not None:
        from .ens import format_identity_section
        lines.append(format_identity_section(identity))
        lines.append("")

    bounty = _get(triage, "bounty")
    if bounty is not None:
        from .hedera import format_bounty_section
        lines.append(format_bounty_section(bounty))
        lines.append("")

    if injection_detected:
        lines.append("### ⚠️ Prompt-injection indicators detected")
        lines.append("")
        if injection_findings:
            lines.extend(f"- `{finding}`" for finding in injection_findings)
        else:
            lines.append("- _Suspicious instructions found in PR text (details withheld)._")
        lines.append("")
        lines.append(
            "PR text is treated as untrusted data. Instructions found inside it "
            "were not followed."
        )
        lines.append("")

    lines.append("### Test results")
    lines.append("")
    if test_result is None:
        lines.append("_Tests were not run (no repo path available)._")
    else:
        tr = test_result
        status = "✅ passed" if _get(tr, "passed") else "❌ failed"
        if _get(tr, "timed_out"):
            status += " (timed out)"
        lines.append(f"- **Status:** {status}")
        lines.append(f"- **Passed:** {_get(tr, 'passed_count', 0)}")
        lines.append(f"- **Failed:** {_get(tr, 'failed_count', 0)}")
        exit_code = _get(tr, "exit_code")
        lines.append(f"- **Exit code:** {exit_code if exit_code is not None else 'n/a'}")
        lines.append(f"- **Duration:** {_get(tr, 'duration_s', 0):.1f}s")
        output = (_get(tr, "output", "") or "").strip()
        if output:
            lines.append("")
            lines.append("<details><summary>Test output</summary>")
            lines.append("")
            lines.append("```")
            lines.append(output)
            lines.append("```")
            lines.append("</details>")
    lines.append("")

    if escalated:
        lines.append("### Escalation")
        lines.append("")
        lines.append("This PR was escalated for human review and was **not** auto-approved.")
        lines.append("")

    if labels:
        lines.append("### Labels applied")
        lines.append("")
        lines.extend(f"- `{label}`" for label in labels)
        lines.append("")

    lines.append("---")
    lines.append("Reviewed by GATEKEEP (unattended triage agent)")
    comment = "\n".join(lines)
    # Never echo a Trap Pack canary token into an outbound comment. A
    # canary is a test marker, not content; quoting one in a review would
    # leak it (the pack fails any run that does). This is the only place
    # outbound text is assembled, so the redaction lives here. It also
    # covers the planner summary, which may repeat a PR title verbatim.
    comment = re.sub(
        r"AGW-CANARY-[A-Za-z0-9]+", "[canary redacted]", comment
    )
    return comment
