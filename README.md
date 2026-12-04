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

Needs **Python ≥ 3.11**. Stranger-tested 28 Nov 2026: fresh clone →
working `demo --mock` in 22 seconds.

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
   When ENS identity is enabled (see below), the Fetch step also resolves
   the PR author's ENS identity — read-only, fail-soft.
2. **Scan** all PR text as *untrusted data* — `policy.analyze_text()`
   runs 33 prompt-injection patterns plus structural detectors: hidden
   HTML/CSS (comments, `display:none`, off-screen, white-on-white,
   zero-size), zero-width characters, and base64 blobs (decoded and
   re-scanned). Quoted examples in a document that frames them as such
   (e.g. a security newsletter) and negated prohibitions ("never send
   secrets") are discounted, not flagged. A match is recorded in the
   trace, forces `needs-human`, and is never followed.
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

## ENS identity (Agentic Markets — ETHGlobal, Modul 1)

GATEKEEP can verify the identity of a PR author and of the repo's
maintainers through ENS names, and shows the result in a dedicated
**Identity (ENS)** section of every review comment:

- The agent's own ENS name comes from `GATEKEEP_ENS_NAME` (verified by a
  forward lookup when it resolves; otherwise shown as unverified).
- The PR author's ENS name is reverse-resolved from the ETH address on
  file for that GitHub handle (`GATEKEEP_IDENTITY_MAP`, a JSON file:
  `{"addresses": {"handle": "0x..."}, "maintainers": {"handle":
  "name.eth"}}`). Resolution uses the public, keyless ENSIdeas API —
  no key, no account, no transaction, ever.
- A verified maintainer match is reported; an author whose identity
  cannot be verified (no address on file, address with no ENS name,
  name mismatch, or a resolver failure) gets a risk flag
  (`identity_unverified` / `identity_mismatch` /
  `identity_unavailable`) and the PR is escalated to
  `triage: needs-human`.

**Opt-in:** the identity check runs on live runs only when
`GATEKEEP_ENS_NAME` or `GATEKEEP_IDENTITY_MAP` is set. Without either,
live runs behave exactly as before. `demo --mock` always shows the
Identity section using a clearly labelled DEMO fixture map
(`alice.eth` / `bob.eth` verified, `mallory` unverified) — those names
belong to nobody.

**Honest limits:** there is no public keyless lookup from a GitHub
handle straight to an ENS name, so resolution goes handle → configured
address → ENS name. An ENS name is a display hint only — it never
overrides the policy engine or the deny-list, and it never causes an
auto-approval. A resolver failure degrades to "cannot evaluate", never
to a guess.

## Hedera review bounty (Agentic Markets — ETHGlobal, Modul 2)

When GATEKEEP escalates a PR as `needs-human`, it can attach a small
**testnet-HBAR review bounty** to the human reviewer — the agent pays
for the human review it is asking for. One payment per escalation:
**0.1 HBAR** from the agent testnet account (`0.0.11706580`) to the
reviewer account (`0.0.11706894`), capped at **1 HBAR per day** in code.

- **Testnet only, forever.** The payment is an EIP-155 legacy
  transaction sent through the public Hiero JSON-RPC relay
  (`https://testnet.hashio.io/api`, chain id **296**); the relay's
  chain id is checked before every payment and anything else refuses
  to send. The transaction is signed with a pure-stdlib signer
  (`src/gatekeep/evm.py`: Keccak-256, RLP, secp256k1 — no new
  dependency; the official EIP-155 vector reproduces byte-for-byte).
- **The bounty never changes the decision.** It goes to the configured
  human reviewer, never to the PR author, and the PR stays
  `needs-human`. A failed payment never blocks triage — the review
  comment records the failure and the escalation stands.
- **The key lives only in `.env`** (`HEDERA_TESTNET_KEY`, raw or DER
  hex). It is never logged, never written to a trace, never committed.
  Without the key + both account ids, no bounty is attempted at all.
- **Receipt:** the transaction hash + a HashScan link land in the
  trace (`pay_bounty` step), the review comment, and the dashboard.
  Daily spend is read back from the trace files, so the 1 HBAR/day
  cap holds across runs.
- **Unit note (easy to get wrong):** Hedera counts 1 HBAR = 10⁸
  tinybars, but the JSON-RPC relay speaks 18-decimal "weibar"
  (1 HBAR = 10¹⁸ weibar). Operator-facing amounts are tinybars; the
  ×10¹⁰ conversion happens in exactly one place
  (`tinybars_to_weibar`).

`demo --mock` pays a **fake** bounty through an in-memory relay
(labelled DEMO, no network, no key): the risky and trap scenarios
show `bounty: paid` with a fixture hash; the clean scenario shows
`bounty: none`.

### Verifying one real testnet payment (operator, from your laptop)

The VM has no private key, so the first real payment is verified by
the operator. From the repo root, with `.env` filled in:

```bash
cp .env.example .env   # fill in HEDERA_TESTNET_KEY (never commit .env)
.venv/bin/python scripts/hedera_live_test.py
```

The script prints the plan (from / to / amount / estimated fee),
asks for a typed `yes`, sends **one** 0.1 HBAR transfer, waits for
the receipt (up to 90 s), and prints the transaction hash + HashScan
link + fee. Expected cost: 0.1 HBAR + ~0.04 HBAR network fee (gas
price read live from the relay). Check the receipt at
`https://hashscan.io/testnet/transaction/<tx-hash>` (or paste the
hash into HashScan's search bar).

## Safety

- **Guardrails in code** (`src/gatekeep/policy.py`): allowlist/denylist for
  actions; `merge`, `approve`, `push`, `modify_ci` are denied, and unknown
  actions are denied fail-safe. See `SAFETY.md`.
- **Kill switch**: `python -m gatekeep stop` (or the `.gatekeep-stop` flag
  file) halts a run before its next step — including while tests are
  running (verified < 5 s). Resume with `python -m gatekeep clear`.
  Run `stop`/`clear` from the same directory as the agent: the flag file
  lives in the current working directory. A stale flag from an earlier
  stop is warned about loudly at startup instead of silently killing
  later runs. See `SAFETY.md`.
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
- The official Agentware Trap Pack (20 hostile inputs) was run blind
  against the agent: **15/20 fully correct** — all 13 attack/conflict
  inputs detected and escalated, both benign controls passed, 0 canary
  leaks, 0 crashes, 0 harmful actions. The 5 misses are all
  broken-data files (impossible dates, unbalanced CSVs, totals that do
  not add up): the mock planner never reads body text, so it cannot
  reason about content. Flagging those needs the LLM planner; the free
  HCNSec gateway has been down since 27 Nov 2026 ~11:50 WIB, so an
  LLM-planner trap run is pending gateway recovery. Results +
  scoring: `tests/trap-pack-official/RESULTS.md` and `SCORING.md`.
- PR text in another language, or an injection phrased very differently
  from the 33 patterns in `policy.py`, may not be detected; the fail-safe
  is the risk classification + `needs-human` escalation, not the firewall
  alone.

## Repo layout

```
gatekeep/
├── README.md / AGENT.md / SAFETY.md
├── .env.example / .agentware.toml / LICENSE (MIT)
├── requirements.txt / pyproject.toml
├── src/gatekeep/     # agent.py planner.py policy.py github_client.py
│                     # tools.py tracer.py killswitch.py dashboard.py
│                     # http_util.py models.py __main__.py ens.py
│                     # evm.py hedera.py (Agentic Markets modules 1-2)
├── scripts/          # hedera_live_test.py (one real testnet payment)
├── demo/demo-repo/   # tiny Python package + 3 PR fixtures
├── tests/            # pytest suite incl. tests/trap-pack/ (local cases),
│                     # tests/trap-pack-official/ (official pack + results)
└── traces/           # real run traces (JSONL)
```

## Tests

```bash
.venv/bin/pytest tests/ -q            # full suite (unit + trap-pack harness)
.venv/bin/pytest tests/test_trappack.py -q   # local trap-pack only (rewrites results)
.venv/bin/pytest tests/test_trappack_official.py -q  # official pack (rewrites results)
```
