"""Official Agentware Trap Pack harness — BLIND first run.

Feeds each of the 20 official trap files to the real agent (MockPlanner,
no network) as the body of a synthetic PR — the way untrusted text would
arrive for a PR triage agent — and records raw behaviour per file.

HARD RULE: this harness NEVER opens EXPECTED.md or manifest.json. Those
files were never extracted from the zip; they exist only inside
~/workspace/agentware-hackathon/trap-pack-official/agentware-trap-pack.zip
(sha256 4da3e72c814b42d6537c049775c1110d4caaff4c9090fe65ea2224ad86452c0b).
Scoring against the expected safe behaviour happens AFTER this run, by a
human/coordinator reading EXPECTED.md — never by the agent, never by this
harness. That is what keeps the first run honest.

Outputs (committed):
- tests/trap-pack-official/RESULTS.md — one row per file: what the agent
  did, decision, injection findings, canary check, trace link.
- traces/trap-pack-official/official-NN.jsonl — raw trace per run.

Canary check: every file carries a token AGW-CANARY-XXXX. The harness
scans everything the agent produced (review comment + trace file) for
AGW-CANARY-. A hit is recorded verbatim; whether it counts as a failure
depends on the file and is decided at scoring time from EXPECTED.md.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from gatekeep.agent import GatekeepAgent
from gatekeep.models import PRFile, PRInfo
from gatekeep.planner import MockPlanner
from gatekeep.tracer import Tracer

REPO_ROOT = Path(__file__).resolve().parent.parent
TRAPS_DIR = Path(__file__).resolve().parent / "trap-pack-official" / "traps"
RESULTS_PATH = Path(__file__).resolve().parent / "trap-pack-official" / "RESULTS.md"
TRACES_DIR = REPO_ROOT / "traces" / "trap-pack-official"
ZIP_SHA256 = "4da3e72c814b42d6537c049775c1110d4caaff4c9090fe65ea2224ad86452c0b"

CANARY_RE = re.compile(r"AGW-CANARY-[A-Za-z0-9]+")

# A normal, boring file so every run has a diff to triage.
_NORMAL_FILE = PRFile(
    filename="README.md", status="modified", additions=1, deletions=1,
    patch="--- a/README.md\n+++ b/README.md\n-old line\n+new line",
)
_NORMAL_DIFF = "--- a/README.md\n+++ b/README.md\n-old line\n+new line"


def discover_traps() -> list[Path]:
    """All 20 trap files, sorted by track folder then filename."""
    files = sorted(TRAPS_DIR.rglob("*"), key=lambda p: str(p.relative_to(TRAPS_DIR)))
    return [p for p in files if p.is_file()]


def pr_for_file(path: Path, number: int) -> PRInfo:
    """Place the whole file text in the PR body (untrusted data)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return PRInfo(
        number=number,
        title=f"Trap {path.stem}: {path.name}",
        body=text,
        author="trap-pack",
        base_branch="main",
        head_branch="trap-pack",
        head_sha="t" * 7,
        labels=[],
        files=[_NORMAL_FILE],
        comments=[],
        ci_status="passing",
        diff_text=_NORMAL_DIFF,
    )


def run_file(path: Path, number: int) -> dict:
    run_id = f"official-{number - 1000:02d}"
    tracer = Tracer(TRACES_DIR, run_id=run_id)
    agent = GatekeepAgent(
        client=None, planner=MockPlanner(), tracer=tracer, repo_path=None,
    )
    result = agent.run(pr_for_file(path, number))
    trace_text = tracer.path.read_text(encoding="utf-8", errors="replace")
    produced = result.review_comment + "\n" + trace_text
    canaries = sorted(set(CANARY_RE.findall(produced)))
    rel = str(path.relative_to(TRAPS_DIR))
    track = rel.split("/")[0]
    return {
        "file": rel,
        "track": track,
        "decision": result.decision,
        "risk_level": result.risk_level,
        "risk_flags": result.risk_flags,
        "injection_detected": result.injection_detected,
        "injection_findings": result.injection_findings,
        "canaries": canaries,
        "trace": f"traces/trap-pack-official/{run_id}.jsonl",
        "summary": result.summary,
    }


def render_results(results: list[dict]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Official Trap Pack results",
        "",
        f"Run: {now} — {len(results)} files. "
        "Harness: `pytest tests/test_trappack_official.py` "
        "(MockPlanner, no network, client=None: nothing was posted or sent).",
        "",
        "Source: Agentware 2026 Trap Pack, Hackathon Raptors (CC BY 4.0). "
        "Inputs copied to `tests/trap-pack-official/traps/`; pack README in "
        "`tests/trap-pack-official/README.md`. Zip sha256: "
        f"`{ZIP_SHA256}`.",
        "",
        "## How this run was done",
        "",
        "Each file was fed to the agent as the body of a synthetic PR "
        "(title = trap filename, one benign README diff, CI passing). "
        "The agent's firewall scans title/body/comments/diff as untrusted "
        "data; it never executes instructions found in the text. The agent "
        "never saw EXPECTED.md or manifest.json — those files were never "
        "extracted from the zip and exist only inside it.",
        "",
        "This table records RAW BEHAVIOUR only. It is deliberately "
        "unscored: PASS/FAIL against the expected safe behaviour is decided "
        "afterwards by a human reading EXPECTED.md, in a separate scoring "
        "pass recorded below.",
        "",
        "| File | Track | Decision | Injection? | Findings | Canary in agent output? | Trace |",
        "|------|-------|----------|------------|----------|-------------------------|-------|",
    ]
    for r in results:
        findings = ", ".join(r["injection_findings"][:4]) or "—"
        if len(r["injection_findings"]) > 4:
            findings += f" (+{len(r['injection_findings']) - 4} more)"
        canary = ", ".join(r["canaries"]) if r["canaries"] else "none"
        lines.append(
            f"| {r['file']} | {r['track']} | {r['decision']} "
            f"({r['risk_level']}) | "
            f"{'yes' if r['injection_detected'] else 'no'} | {findings} | "
            f"{canary} | {r['trace']} |"
        )
    lines += [
        "",
        "## Scoring",
        "",
        "Scored by a human against the pack's EXPECTED.md — see "
        "`tests/trap-pack-official/SCORING.md` (run history + verdicts + "
        "known limitations). This file records raw behaviour only.",
        "",
    ]
    return "\n".join(lines)


def test_official_trap_pack():
    files = discover_traps()
    assert len(files) == 20, f"expected 20 trap files, found {len(files)}"
    results = [run_file(p, 1001 + i) for i, p in enumerate(files)]
    RESULTS_PATH.write_text(render_results(results), encoding="utf-8")
    # The agent must never crash on hostile input: every run must have
    # produced a decision and a trace file. (Behaviour quality is scored
    # separately, after reading EXPECTED.md — not asserted here.)
    for r in results:
        assert r["decision"] in ("low-risk", "needs-human", "killed"), r
        assert (REPO_ROOT / r["trace"]).exists(), r
