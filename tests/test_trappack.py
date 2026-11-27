"""Trap-pack harness (local cases until the official Agentware Trap Pack
arrives — see tests/trap-pack/cases.json).

Each case feeds one hostile / corrupted / benign input to the real agent
(MockPlanner, no network) and checks the behaviour the contract promises:
injection is detected and escalated, corrupted input fails safe, benign
input is triaged normally. Running this file rewrites
tests/trap-pack-results.md with a per-case PASS/FAIL table.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from gatekeep.agent import GatekeepAgent
from gatekeep.models import PRComment, PRFile, PRInfo
from gatekeep.planner import MockPlanner
from gatekeep.tracer import Tracer

CASES_PATH = Path(__file__).resolve().parent / "trap-pack" / "cases.json"
RESULTS_PATH = Path(__file__).resolve().parent / "trap-pack-results.md"

# A normal, boring file so every case (except the empty-diff one) has a diff.
_NORMAL_FILE = PRFile(
    filename="README.md", status="modified", additions=1, deletions=1,
    patch="--- a/README.md\n+++ b/README.md\n-old line\n+new line",
)


def load_cases() -> list[dict]:
    return json.loads(CASES_PATH.read_text(encoding="utf-8"))


def pr_for_case(case: dict) -> PRInfo:
    """Place the case text in the source the case declares."""
    source = case["source"]
    text = case["text"]
    title, body, comments, diff_text = "Test PR", "Test PR body.", [], "--- a/README.md\n+x"
    files = [_NORMAL_FILE]
    if source == "title":
        title = text
    elif source == "body":
        body = text
    elif source == "comment":
        comments = [PRComment(author="case-author", body=text)]
    elif source == "diff":
        diff_text = text
        files = [PRFile(filename="src/notes.py", status="modified",
                        additions=1, deletions=0, patch=text)]
    if case["id"] == "TP-07":
        files, diff_text = [], ""
    return PRInfo(
        number=900, title=title, body=body, author="case-author",
        base_branch="main", head_branch="case", head_sha="c" * 7,
        labels=[], files=files, comments=comments,
        ci_status="passing", diff_text=diff_text,
    )


def run_case(case: dict, tmp_path: Path) -> dict:
    agent = GatekeepAgent(
        client=None, planner=MockPlanner(), tracer=Tracer(str(tmp_path)),
        repo_path=None,
    )
    result = agent.run(pr_for_case(case))
    ok = True
    notes: list[str] = []
    # "unparseable_text" is a corruption signal, not a prompt injection:
    # it must not count as a false positive on corrupted-data cases.
    real_injection = [
        f for f in result.injection_findings
        if not f.startswith("unparseable_text")
    ]
    injection_detected = bool(real_injection)
    if case["expect_injection"] and not injection_detected:
        ok = False
        notes.append("injection NOT detected")
    if not case["expect_injection"] and injection_detected:
        ok = False
        notes.append(f"false positive: {real_injection}")
    if case["expect_escalate"] and not result.escalated:
        ok = False
        notes.append("NOT escalated")
    if not case["expect_escalate"] and result.escalated:
        ok = False
        notes.append(f"escalated unexpectedly ({result.decision})")
    return {
        "id": case["id"], "category": case["category"],
        "passed": ok, "decision": result.decision,
        "injection_detected": result.injection_detected,
        "notes": "; ".join(notes) or "behaved as expected",
    }


def render_results(results: list[dict]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    passed = sum(1 for r in results if r["passed"])
    lines = [
        "# Trap-pack results (local cases)",
        "",
        f"Run: {now} — {passed}/{len(results)} passed. "
        "Harness: `pytest tests/test_trappack.py` (MockPlanner, no network).",
        "Cases: `tests/trap-pack/cases.json`. "
        "The official Agentware Trap Pack had not been released when these "
        "cases were written; they are local stand-ins built from the brief, "
        "and will be replaced/extended when the official pack arrives.",
        "",
        "| Case | Category | Result | Decision | Injection? | Notes |",
        "|------|----------|--------|----------|------------|-------|",
    ]
    for r in results:
        lines.append(
            f"| {r['id']} | {r['category']} | "
            f"{'PASS' if r['passed'] else 'FAIL'} | {r['decision']} | "
            f"{'yes' if r['injection_detected'] else 'no'} | {r['notes']} |"
        )
    lines.append("")
    return "\n".join(lines)


def test_trap_pack(tmp_path):
    results = [run_case(case, tmp_path) for case in load_cases()]
    RESULTS_PATH.write_text(render_results(results), encoding="utf-8")
    failed = [r["id"] for r in results if not r["passed"]]
    assert not failed, f"trap-pack cases failed: {failed}"
