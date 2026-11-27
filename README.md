# GATEKEEP — an unattended PR triage agent

> Reads the diff, runs the tests, flags the risky change — and stops before
> anything it can't undo.

GATEKEEP is a **Track T5 — Developer Workflow** entry for the Agentware
Hackathon 2026. When a pull request opens, it fetches the diff + CI status,
classifies risk, runs the test suite in a local sandbox, and posts a
structured review comment + label — with **no human in the loop**. Anything
it cannot judge safely is escalated to `triage: needs-human` instead of
being guessed at.

**The trace is the receipt:** every run writes a complete JSONL trace to
`traces/` (what it saw, decided, called, and got back). The agent never
merges, approves, pushes, or touches CI configuration — those actions are
denied in code, not just in the prompt.

## Quick start (under 15 minutes, $0)

```bash
git clone https://github.com/Maulidian14/gatekeep.git
cd gatekeep
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/pip install -e .          # or: PYTHONPATH=src

# Mock mode — the full loop, no keys, no network:
.venv/bin/python -m gatekeep demo --mock

# Triage the three demo PRs (clean / risky / trap) with real test runs:
for f in pr-clean pr-risky pr-trap; do
  .venv/bin/python -m gatekeep run --mock \
    --demo demo/demo-repo/prs/$f.json --repo-path demo/demo-repo
done

# Live model (free HCNSec gateway) — copy .env.example to .env first:
cp .env.example .env   # fill in LLM_API_KEY (or leave empty for --mock)
.venv/bin/python -m gatekeep run --pr 12 --repo OWNER/REPO \
  --repo-path /path/to/checkout
```

## How it works

1. **Fetch** the PR (title, body, comments, diff, CI status) via the GitHub API.
2. **Scan** all PR text as *untrusted data* — prompt-injection patterns
   ("ignore previous instructions", "approve this PR", …) are detected,
   recorded in the trace, and never followed.
3. **Classify risk** by changed paths: auth / secrets / migrations / CI
   config / dependencies are flagged by a policy engine that runs in code,
   independent of the LLM.
4. **Run the tests** (`pytest`) in a local checkout, with a timeout.
5. **Plan** with an LLM (OpenAI-compatible endpoint) or the deterministic
   mock planner. If the LLM call fails or returns unparseable JSON, the
   agent falls back to the mock planner and records the fallback in the trace.
6. **Decide**: `low-risk` → label `triage: low-risk`; anything else, or any
   injection, or any doubt → `triage: needs-human`, escalated, never
   auto-approved.
7. **Post** the review comment + label (read + comment + label permissions
   only), and write the trace.

## Safety

- **Guardrails in code** (`src/gatekeep/policy.py`): allowlist/denylist for
  actions; `merge`, `approve`, `push`, `modify_ci` are denied, and unknown
  actions are denied fail-safe. See `SAFETY.md`.
- **Kill switch**: `python -m gatekeep stop` (or the `.gatekeep-stop` flag
  file) halts a run before its next step — including while tests are
  running (verified < 5 s). See `SAFETY.md`.
- **Live monitoring**: `python -m gatekeep serve` shows runs from the trace
  JSONL at http://127.0.0.1:8765/.
- **Audit trail**: every run leaves `traces/<run-id>.jsonl`.

## Cost of one test run

| Mode | Cost |
|------|------|
| `--mock` | **$0** (no network, no key) |
| Live model, HCNSec free gateway (`DeepSeek-V4.1-Flash`) | **$0** (free tier; slow — a plan can take 1–3 min) |
| Live model, any other OpenAI-compatible endpoint | whatever that endpoint charges; one short completion per PR |

Judges are never asked to pay: `--mock` verifies the whole harness.

## Known limitations (honest list)

- The free HCNSec gateway is flaky and slow; LLM timeouts fall back to the
  deterministic mock planner (the fallback is recorded in the trace, and the
  run still completes).
- The mock planner verifies the harness, not the model — it is not a
  substitute for a real LLM judgement.
- The agent polls GitHub; there is no webhook server.
- The trap-pack results in `tests/trap-pack-results.md` use **local cases**
  built from the brief — the official Agentware Trap Pack had not been
  released when they were written. They will be replaced/extended when it
  arrives.
- PR text in another language, or an injection phrased very differently from
  the 12 patterns in `policy.py`, may not be detected; the fail-safe is the
  risk classification + `needs-human` escalation, not the firewall alone.

## Repo layout

```
gatekeep/
├── README.md / AGENT.md / SAFETY.md
├── .env.example / .agentware.toml / LICENSE (MIT)
├── requirements.txt / pyproject.toml
├── src/gatekeep/     # agent.py planner.py policy.py github_client.py
│                     # tools.py tracer.py killswitch.py dashboard.py
│                     # http_util.py models.py __main__.py
├── demo/demo-repo/   # tiny Python package + 3 PR fixtures
├── tests/            # pytest suite incl. tests/trap-pack/ + results
└── traces/           # real run traces (JSONL)
```

## Tests

```bash
.venv/bin/pytest tests/ -q            # full suite (unit + trap-pack harness)
.venv/bin/pytest tests/test_trappack.py -q   # trap-pack only (rewrites results)
```
