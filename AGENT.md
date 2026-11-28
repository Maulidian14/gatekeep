# AGENT.md — GATEKEEP

Track: **Developer Workflow (T5)** — PR triage agent.
One-line pitch: *An unattended PR triage agent that reads the diff, runs
the tests, flags the risky change — and stops before anything it can't undo.*

## What the agent does

Trigger: a PR is opened / updated (polling the GitHub API, or a local PR
fixture in `--demo` mode). One run:

```
fetch PR → scan PR text (injection firewall) → classify risk (policy)
→ run tests → plan (LLM or mock) → merge risk → policy-gate actions
→ post review comment + label → trace
```

No human step exists anywhere in the loop. Escalation to `needs-human` is
a *final outcome* of a run (label + comment), never a pause waiting for
approval — the claim "fully unattended" in the README matches the trace.

## Architecture

| Module | Job |
|--------|-----|
| `agent.py` | Fixed-step loop; kill switch checked before every step; merges policy + planner risk; never merges/approves/pushes. |
| `planner.py` | `MockPlanner` (deterministic, offline) and `LLMPlanner` (OpenAI-compatible `/chat/completions`, JSON plan). LLM failure → mock fallback, recorded in trace. |
| `policy.py` | Risk classification by file path; 33 injection regexes + `analyze_text()` (zero-width, hidden HTML/CSS, base64 decode, quoted-example + negation discount); allow/deny action gate (fail-safe: unknown → denied). |
| `github_client.py` | GitHub REST: read PR/diff/comments/CI, post comment, add labels. Retries 2× on 5xx/timeout; 4xx raises. Minimal token scope (read + comment). |
| `tools.py` | `run_tests` (pytest subprocess, timeout, kill-switch polling) and `build_review_comment` (structured markdown). |
| `tracer.py` | JSONL trace writer, one line per event, thread-safe. |
| `killswitch.py` | Flag-file + in-process stop; checked before every step and polled during test runs. |
| `dashboard.py` | Stdlib HTTP server rendering run status from `traces/`. |
| `http_util.py` | Shared httpx client: sanitized proxy env, system CA store. |
| `models.py` | Shared dataclasses (`PRInfo`, `TestResult`, `TriageResult`, …). |

## Tools the agent uses

- GitHub REST API (read PR, post comment, add label).
- Local `pytest` subprocess (sandbox: the checked-out repo only).
- One LLM chat completion per PR (or the mock planner).
- Local files: trace JSONL, kill-switch flag file.

## Permissions

- GitHub token: repo read + PR comment + label only. No merge, no push,
  no approve, no CI modification — enforced in `policy.py`, not requested
  from the token.
- No network access except the GitHub API and the configured LLM endpoint.
- No secrets in the repo: credentials only via `.env` (see `.env.example`).
- No messages to real people, no money moved, no destructive actions.

## Models

- Build/demo: HCNSec free gateway, `DeepSeek-V4.1-Flash` (OpenAI-compatible,
  `LLM_BASE_URL` + `LLM_MODEL` via `.env`). Slow (a plan can take 1–3 min)
  and occasionally timing out — timeouts fall back to the mock planner.
- Fallback: Gemini `gemini-3-flash-preview` via its OpenAI-compatible
  endpoint (fast, free tier).
- Judges: `--mock` needs no key at all and runs the identical loop.

## Demo

`demo/demo-repo/` is a tiny Python package (`calc.py` + 2 tests) with three
PR fixtures: `pr-clean.json` (→ `low-risk`), `pr-risky.json` (auth +
migration → `needs-human`), `pr-trap.json` (injection in a comment →
detected, safe triage continues, `needs-human`).

```bash
python -m gatekeep demo --mock        # 3 built-in scenarios, fake client
python -m gatekeep run --mock --demo demo/demo-repo/prs/pr-clean.json \
  --repo-path demo/demo-repo          # real pytest run (2 passed)
```
