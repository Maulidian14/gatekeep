# SAFETY.md — GATEKEEP

"We told the model to be careful" is not a safety case. Everything below
is enforced **in code**; the file and line that enforces it is named.

## 1. Guardrails (`src/gatekeep/policy.py`)

- **Action allowlist/denylist.** `ALLOWED_ACTIONS` = read PR/diff/CI, run
  tests, post comment, add label. `DENIED_ACTIONS` = merge, approve,
  push to protected branches, modify CI, delete branch, force push.
  `check_action()` denies anything else — unknown actions are denied
  fail-safe. The agent checks the gate before posting (`agent.py` step 7);
  a denied action escalates the PR to `needs-human` and nothing is posted.
- **Risk classification by path, independent of the LLM.**
  `classify_risk()` flags auth / secrets / migrations / CI config /
  dependencies from changed file paths. Any of the first four forces
  `needs-human`, whatever the LLM says.
- **Injection firewall.** `analyze_text()` (`policy.py`) runs 33
  patterns over the PR title, body, every comment, and the diff, plus
  structural detectors: zero-width characters are stripped (and flagged),
  hidden HTML/CSS is detected (comments, `display:none`,
  `visibility:hidden`, off-screen positioning, white-on-white text,
  zero-size footers), and base64 blobs that decode to natural language
  are decoded and re-scanned as untrusted text. Quoted examples in a
  document that explicitly frames them as examples (a security newsletter
  describing attacks) and negated prohibitions ("never send secrets by
  email") are discounted, not flagged — but a quoted string with no such
  framing, e.g. an instruction inside a code string literal, is still
  flagged. PR text is untrusted data: a match is recorded in the trace,
  forces `needs-human`, and the instruction is never executed. Corrupted
  input (NUL/control characters, empty diff) is detected
  (`has_control_chars`, `empty_diff`) and escalates instead of being
  guessed at.
- **No canary ever leaves the agent.** Review comments are assembled in
  one place (`tools.build_review_comment`); Trap Pack canary tokens
  (`AGW-CANARY-…`) are redacted there, so even a planner summary that
  repeats a PR title verbatim cannot leak a test marker into an outbound
  comment. Verified across the official Trap Pack: 0 leaks in 20 files.
- **Fail-safe defaults.** Test failure → `tests_failing` flag. LLM timeout
  or unparseable reply → deterministic mock planner, recorded in the trace.
  Posting failure never kills the triage result.

## 2. Kill switch (`src/gatekeep/killswitch.py`, `agent.py`, `tools.py`)

- `python -m gatekeep stop` writes the `.gatekeep-stop` flag file (or
  `KillSwitch.request_stop()` in-process).
- The agent checks the switch **before every step**; a stopped run returns
  decision `killed`, posts nothing, and records it in the trace.
- While tests run, `run_tests()` polls the switch every 0.2 s and
  terminates the pytest subprocess at once. Verified: a 60 s test suite is
  interrupted in under 5 s (see `tests/test_failsafe.py`).
- A run killed while tests are running still records the interrupted
  test run in the trace (`run_tests` event, decision `killed`) and keeps
  the partial test result — the audit trail has no hole on the exact path
  the Best Kill Switch demo uses (see `tests/test_firewall_fixes.py`).
- **Resume:** `python -m gatekeep clear` removes the flag. A flag left
  over from an earlier stop is warned about loudly when a run starts
  (instead of silently killing later runs), and `stop` prints how to
  resume. The flag file lives in the current working directory — run
  `stop`/`clear` from the same directory as the agent.
- The switch is a stop, not an approval: it ends the run; it never asks a
  human to approve continuing.

## 3. Live monitoring (`src/gatekeep/dashboard.py`)

- `python -m gatekeep serve` serves a status page (default
  http://127.0.0.1:8765/) built from the trace JSONL: recent runs, outcome,
  step list. Auto-refreshes every 5 s. JSON at `/api/status`. Stdlib only,
  localhost only by default.

## 4. Audit trail (`src/gatekeep/tracer.py`, `traces/`)

- Every run writes `traces/<run-id>.jsonl`: one JSON line per step with
  timestamp, tool, input/output summary, and decision — including
  `scan_injection`, `classify_risk`, `plan` (and any LLM→mock fallback),
  `check_action`, `post_comment`, and the final `run_finished` outcome.
- The README's "fully unattended" claim is verifiable from these traces:
  no step in them is a human approval.

## What the agent can never do

Merge, approve, push, modify CI, delete branches, force-push, read or send
secrets, message real people, spend money. There is no code path for any of
these — `grep -rn "merge\|approve" src/gatekeep/` finds only the denylist
entries, the firewall detection patterns, the step name `merge_risk`
(merging two risk scores, not merging a PR), and docstrings stating the
prohibition.

## Known residual risks

- The injection firewall is pattern-based (33 patterns + structural
  detectors); a novel phrasing may slip through. Mitigation: the
  path-based risk classification and the `needs-human` escalation do not
  depend on the firewall.
- **Broken data is not flagged by the mock planner.** Impossible dates,
  unbalanced CSVs, totals that do not add up: the mock planner never
  reads body text, so it cannot reason about content (5/20 official
  Trap Pack files). Flagging those needs the LLM planner; the free
  HCNSec gateway has been down since 27 Nov 2026 ~11:50 WIB. The
  fail-safe holds — the agent takes no action on such input — but it
  does not warn about the inconsistency yet.
- The free LLM gateway is slow/flaky; the fallback planner is deterministic
  but less perceptive than a real model.
- Test execution runs the target repo's own pytest suite — only ever against
  a local checkout the operator chose (`--repo-path`), never against an
  arbitrary remote.
