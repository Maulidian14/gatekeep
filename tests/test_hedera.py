"""Tests for the Hedera testnet review bounty (gatekeep.hedera).

All relay HTTP behaviour is tested with httpx.MockTransport — no
network. The live relay is only touched by scripts/hedera_live_test.py,
run by the operator from their own laptop with their own key.
No private key appears anywhere in this file except the clearly
labelled DEMO fixture key (0x1111... — no funds, no account).
"""

from __future__ import annotations

import json

import httpx
import pytest

from gatekeep.evm import keccak_256, parse_private_key, private_key_to_address
from gatekeep.hedera import (
    BOUNTY_TINYBARS_DEFAULT,
    DAILY_CAP_TINYBARS_DEFAULT,
    FIXTURE_PRIVATE_KEY,
    FIXTURE_REVIEWER_ACCOUNT_ID,
    FIXTURE_TX_HASH,
    HASHSCAN_TX_URL,
    MAX_BOUNTY_TINYBARS,
    TESTNET_CHAIN_ID,
    TESTNET_RPC_URL,
    BountyConfig,
    BountyResult,
    FixtureRelay,
    HederaBounty,
    HederaRelay,
    account_id_to_evm_address,
    demo_bounty,
    format_bounty_section,
    format_hbar,
    plan_bounty,
    spent_today_from_traces,
    tinybars_to_weibar,
    weibar_to_tinybars,
)

AGENT_ID = "0.0.11706580"
REVIEWER_ID = "0.0.11706894"


def _transport(handler):
    return httpx.MockTransport(handler)


def _rpc_ok(result):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": 1, "result": result})
    return _transport(handler)


def _relay(result_map):
    """HederaRelay whose methods answer from a dict, via MockTransport."""
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method = body.get("method")
        if method not in result_map:
            return httpx.Response(200, json={
                "jsonrpc": "2.0", "id": body.get("id"),
                "error": {"code": -32601, "message": "unknown method"}})
        value = result_map[method]
        if isinstance(value, Exception):
            raise value
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": body.get("id"), "result": value})
    return HederaRelay(client=httpx.Client(transport=_transport(handler)))


# ---------------------------------------------------------------------------
# Account ids + unit conversion
# ---------------------------------------------------------------------------

def test_account_id_to_evm_address_real_accounts():
    # The two testnet accounts the operator created (4 Des 2026).
    assert account_id_to_evm_address(AGENT_ID) == (
        "0x0000000000000000000000000000000000b2a0d4"
    )
    assert account_id_to_evm_address(REVIEWER_ID) == (
        "0x0000000000000000000000000000000000b2a20e"
    )
    assert account_id_to_evm_address("0.0.1") == (
        "0x0000000000000000000000000000000000000001"
    )


def test_account_id_to_evm_address_rejects_bad_input():
    for bad in ("", "11706580", "0.0.x", "0.0.-1", "1.2.3.4", "0.0.99999999999999999999999"):
        assert account_id_to_evm_address(bad) is None


def test_tinybar_weibar_conversion():
    # 0.1 HBAR = 10,000,000 tinybars = 10**17 weibar (18 decimals).
    assert tinybars_to_weibar(10_000_000) == 10 ** 17
    assert tinybars_to_weibar(1) == 10 ** 10
    assert weibar_to_tinybars(10 ** 17) == 10_000_000
    assert weibar_to_tinybars(10 ** 10 - 1) == 0  # sub-tinybar dust drops


def test_format_hbar():
    assert format_hbar(10_000_000) == "0.1 HBAR"
    assert format_hbar(100_000_000) == "1 HBAR"
    assert format_hbar(0) == "0 HBAR"
    assert format_hbar(123_456_789) == "1.23456789 HBAR"


# ---------------------------------------------------------------------------
# HederaRelay — JSON-RPC behaviour, via MockTransport
# ---------------------------------------------------------------------------

def test_relay_chain_id_and_gas_price():
    relay = _relay({
        "eth_chainId": "0x128",
        "eth_gasPrice": "0x199c82cc000",
    })
    chain_id, error = relay.chain_id()
    assert chain_id == 296
    assert error is None
    gas_price, error = relay.gas_price()
    assert gas_price == 0x199C82CC000
    assert error is None


def test_relay_nonce_and_balance():
    relay = _relay({
        "eth_getTransactionCount": "0x7",
        "eth_getBalance": "0x56bc75e2d63100000",  # 100 HBAR in weibar
    })
    nonce, error = relay.nonce("0x" + "11" * 20)
    assert nonce == 7
    assert error is None
    balance, error = relay.balance("0x" + "11" * 20)
    assert balance == 100 * 10 ** 18
    assert error is None


def test_relay_receipt_not_yet_mined_is_not_an_error():
    relay = _relay({"eth_getTransactionReceipt": None})
    receipt, error = relay.get_receipt("0x" + "aa" * 32)
    assert receipt is None
    assert error is None


def test_relay_rpc_error_surfaces_as_error_string():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": 1,
            "error": {"code": -32000, "message": "insufficient funds"}})
    relay = HederaRelay(client=httpx.Client(transport=_transport(handler)))
    result, error = relay.send_raw_transaction("0x1234")
    assert result is None
    assert error is not None and "insufficient funds" in error


def test_relay_timeout_surfaces_as_error_string():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out", request=request)
    relay = HederaRelay(client=httpx.Client(transport=_transport(handler)))
    result, error = relay.chain_id()
    assert result is None
    assert error is not None and "timeout" in error


def test_relay_http_500_surfaces_as_error_string():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "boom"})
    relay = HederaRelay(client=httpx.Client(transport=_transport(handler)))
    result, error = relay.chain_id()
    assert result is None
    assert error is not None and "500" in error


def test_relay_wait_for_receipt_polls_until_mined():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body.get("method") != "eth_getTransactionReceipt":
            return httpx.Response(200, json={
                "jsonrpc": "2.0", "id": 1, "result": "0x128"})
        calls["n"] += 1
        result = None if calls["n"] < 3 else {
            "transactionHash": "0x" + "aa" * 32,
            "status": "0x1",
            "gasUsed": "0x5208",
        }
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": 1, "result": result})
    relay = HederaRelay(client=httpx.Client(transport=_transport(handler)))
    receipt, error = relay.wait_for_receipt(
        "0x" + "aa" * 32, timeout_s=30, poll_s=0, sleep=lambda _: None)
    assert error is None
    assert receipt is not None and receipt["status"] == "0x1"
    assert calls["n"] == 3


# ---------------------------------------------------------------------------
# FixtureRelay
# ---------------------------------------------------------------------------

def test_fixture_relay_pays_fake_bounty():
    relay = FixtureRelay()
    chain_id, error = relay.chain_id()
    assert chain_id == TESTNET_CHAIN_ID
    assert error is None
    tx_hash, error = relay.send_raw_transaction("0xdeadbeef")
    assert tx_hash == FIXTURE_TX_HASH
    assert error is None
    assert relay.sent == ["0xdeadbeef"]
    receipt, error = relay.get_receipt(tx_hash)
    assert error is None
    assert receipt["status"] == "0x1"
    assert receipt["gasUsed"] == "0x5208"  # 21000


# ---------------------------------------------------------------------------
# plan_bounty — caps
# ---------------------------------------------------------------------------

def _configured(amount=BOUNTY_TINYBARS_DEFAULT,
                daily_cap=DAILY_CAP_TINYBARS_DEFAULT):
    return BountyConfig(
        agent_account_id=AGENT_ID,
        reviewer_account_id=REVIEWER_ID,
        private_key=FIXTURE_PRIVATE_KEY,
        bounty_tinybars=amount,
        daily_cap_tinybars=daily_cap,
    )


def test_plan_approves_within_caps():
    plan = plan_bounty(_configured(), spent_today_tinybars=0)
    assert plan.approved is True
    assert plan.amount_tinybars == BOUNTY_TINYBARS_DEFAULT


def test_plan_refuses_when_not_configured():
    config = BountyConfig(agent_account_id=AGENT_ID,
                          reviewer_account_id=REVIEWER_ID,
                          private_key="")
    plan = plan_bounty(config)
    assert plan.approved is False
    assert "not configured" in plan.reason


def test_plan_refuses_when_daily_cap_would_break():
    plan = plan_bounty(_configured(), spent_today_tinybars=95_000_000)
    assert plan.approved is False
    assert "daily cap" in plan.reason
    # Exactly at the cap is fine; one tinybar over is not.
    assert plan_bounty(_configured(),
                       spent_today_tinybars=90_000_000).approved is True


def test_config_clamps_env_amounts_to_hard_ceiling():
    config = BountyConfig(
        agent_account_id=AGENT_ID, reviewer_account_id=REVIEWER_ID,
        private_key=FIXTURE_PRIVATE_KEY,
        bounty_tinybars=10 ** 12, daily_cap_tinybars=10 ** 12)
    assert config.bounty_tinybars == MAX_BOUNTY_TINYBARS
    assert config.daily_cap_tinybars == DAILY_CAP_TINYBARS_DEFAULT


# ---------------------------------------------------------------------------
# HederaBounty.attempt — fixture path (demo)
# ---------------------------------------------------------------------------

def test_attempt_demo_bounty_pays_fixture():
    bounty = demo_bounty()
    result = bounty.attempt(pr_number=102, spent_today_tinybars=0)
    assert result.status == "paid"
    assert result.tx_hash == FIXTURE_TX_HASH
    assert result.hashscan_url == HASHSCAN_TX_URL + FIXTURE_TX_HASH
    assert result.amount_tinybars == BOUNTY_TINYBARS_DEFAULT
    assert result.gas_used == 21_000
    assert result.demo is True
    assert "demo fixture" in result.note
    assert result.receipt is not None and result.receipt["status"] == "0x1"


def test_attempt_skips_when_daily_cap_reached():
    bounty = demo_bounty()
    result = bounty.attempt(pr_number=102, spent_today_tinybars=100_000_000)
    assert result.status == "skipped"
    assert result.tx_hash is None
    assert "daily cap" in result.note


def test_attempt_skips_when_not_configured():
    config = BountyConfig(agent_account_id=AGENT_ID,
                          reviewer_account_id=REVIEWER_ID,
                          private_key="")
    bounty = HederaBounty(config, relay=FixtureRelay())
    result = bounty.attempt(pr_number=102)
    assert result.status == "skipped"
    assert "not configured" in result.note


def test_attempt_fails_on_bad_private_key():
    config = _configured()
    config.private_key = "not-a-key"
    bounty = HederaBounty(config, relay=FixtureRelay())
    result = bounty.attempt(pr_number=102)
    assert result.status == "failed"
    assert "HEDERA_TESTNET_KEY" in result.note


def test_attempt_fails_on_wrong_chain_id():
    config = _configured()
    relay = _relay({
        "eth_chainId": "0x12b",  # 299 — not testnet 296
    })
    bounty = HederaBounty(config, relay=relay)
    result = bounty.attempt(pr_number=102)
    assert result.status == "failed"
    assert "296" in result.note and "testnet" in result.note.lower()


def test_attempt_fails_when_relay_is_down():
    config = _configured()

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out", request=request)
    relay = HederaRelay(client=httpx.Client(transport=_transport(handler)))
    bounty = HederaBounty(config, relay=relay)
    result = bounty.attempt(pr_number=102)
    assert result.status == "failed"
    assert result.tx_hash is None
    assert "timeout" in result.note


def test_attempt_fails_when_relay_rejects_tx():
    config = _configured()
    # Replace the send handler with an explicit error response.
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method = body.get("method")
        if method == "eth_sendRawTransaction":
            return httpx.Response(200, json={
                "jsonrpc": "2.0", "id": body.get("id"),
                "error": {"code": -32000,
                          "message": "insufficient funds for gas"}})
        values = {"eth_chainId": "0x128",
                  "eth_getTransactionCount": "0x3",
                  "eth_gasPrice": "0x3b9aca00"}
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": body.get("id"),
            "result": values[method]})
    relay = HederaRelay(client=httpx.Client(transport=_transport(handler)))
    bounty = HederaBounty(config, relay=relay)
    result = bounty.attempt(pr_number=102)
    assert result.status == "failed"
    assert result.tx_hash is not None  # signed locally; HashScan can check it
    assert result.hashscan_url is not None
    assert "insufficient funds" in result.note


def test_attempt_fails_when_receipt_status_zero():
    config = _configured()
    sender = private_key_to_address(parse_private_key(FIXTURE_PRIVATE_KEY))

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method = body.get("method")
        values = {
            "eth_chainId": "0x128",
            "eth_getTransactionCount": "0x3",
            "eth_gasPrice": "0x3b9aca00",
            "eth_sendRawTransaction": "0x" + "cc" * 32,
            "eth_getTransactionReceipt": {
                "transactionHash": "0x" + "cc" * 32,
                "status": "0x0",  # reverted
                "gasUsed": "0x5208",
            },
        }
        return httpx.Response(200, json={
            "jsonrpc": "2.0", "id": body.get("id"),
            "result": values[method]})
    relay = HederaRelay(client=httpx.Client(transport=_transport(handler)))
    bounty = HederaBounty(config, relay=relay)
    result = bounty.attempt(pr_number=102)
    assert result.status == "failed"
    assert "status is 0x0" in result.note
    assert result.gas_used == 21_000


def test_attempt_signs_for_the_configured_accounts():
    # The signed transaction must pay the reviewer's long-zero address
    # and be signed by the agent key. Rebuild the expected transaction
    # from the fixture relay's known answers (nonce 7, gas price
    # 10**12) and require the raw bytes to match exactly.
    from gatekeep.evm import sign_legacy_tx

    config = _configured()
    relay = FixtureRelay()
    bounty = HederaBounty(config, relay=relay)
    result = bounty.attempt(pr_number=102)
    assert result.status == "paid"
    assert len(relay.sent) == 1
    reviewer_evm = account_id_to_evm_address(REVIEWER_ID)
    assert reviewer_evm is not None
    expected_raw, expected_hash = sign_legacy_tx(
        {
            "nonce": 7,
            "gas_price": 1_000_000_000_000,
            "gas_limit": 21_000,
            "to": bytes.fromhex(reviewer_evm[2:]),
            "value": 10 ** 17,  # 0.1 HBAR in weibar
            "data": b"",
            "chain_id": 296,
        },
        parse_private_key(FIXTURE_PRIVATE_KEY),
    )
    assert relay.sent[0] == "0x" + expected_raw.hex()
    # The fixture relay answers with a fake hash by design; the real
    # hash of the signed transaction is the keccak of the raw bytes.
    assert expected_hash == keccak_256(expected_raw)


# ---------------------------------------------------------------------------
# format_bounty_section
# ---------------------------------------------------------------------------

def test_format_paid_section():
    result = demo_bounty().attempt(pr_number=102)
    section = format_bounty_section(result)
    assert "### Review bounty (Hedera testnet)" in section
    assert "0.1 HBAR" in section
    assert FIXTURE_TX_HASH in section
    assert HASHSCAN_TX_URL in section
    assert "DEMO fixture" in section
    assert "never to the PR author" in section


def test_format_skipped_and_failed_sections():
    skipped = BountyResult(status="skipped", pr_number=102,
                           note="daily cap reached")
    section = format_bounty_section(skipped)
    assert "not paid" in section
    assert "daily cap reached" in section

    failed = BountyResult(status="failed", pr_number=102,
                          tx_hash="0x" + "cc" * 32,
                          hashscan_url=HASHSCAN_TX_URL + "0x" + "cc" * 32,
                          note="relay rejected the transaction")
    section = format_bounty_section(failed)
    assert "payment failed" in section
    assert "not blocked" in section
    assert "0x" + "cc" * 32 in section


def test_format_section_accepts_plain_dict():
    section = format_bounty_section({
        "status": "paid",
        "amount_tinybars": 10_000_000,
        "tx_hash": "0x" + "ab" * 32,
        "hashscan_url": HASHSCAN_TX_URL + "0x" + "ab" * 32,
        "note": "review bounty paid",
        "fee_tinybars": 3_690_000,
        "demo": False,
    })
    assert "0.1 HBAR" in section
    assert "0x" + "ab" * 32 in section


# ---------------------------------------------------------------------------
# spent_today_from_traces
# ---------------------------------------------------------------------------

def test_spent_today_from_traces(tmp_path):
    trace_dir = tmp_path / "traces"
    trace_dir.mkdir()
    today = "20261204"
    (trace_dir / f"{today}T100000-aaaa.jsonl").write_text(
        '{"step": "fetch_pr", "decision": ""}\n'
        '{"step": "pay_bounty", "decision": "paid", '
        '"output_summary": "bounty_paid_tinybars=10000000 tx=0xabc"}\n'
        '{"step": "pay_bounty", "decision": "paid", '
        '"output_summary": "bounty_paid_tinybars=10000000 tx=0xdef"}\n'
        '{"step": "pay_bounty", "decision": "failed", '
        '"output_summary": "bounty_paid_tinybars=10000000"}\n',
        encoding="utf-8")
    (trace_dir / "20261203T100000-old.jsonl").write_text(
        '{"step": "pay_bounty", "decision": "paid", '
        '"output_summary": "bounty_paid_tinybars=10000000"}\n',
        encoding="utf-8")
    assert spent_today_from_traces(trace_dir, day=today) == 20_000_000
    assert spent_today_from_traces(trace_dir, day="20261203") == 10_000_000
    assert spent_today_from_traces(tmp_path / "missing") == 0


# ---------------------------------------------------------------------------
# Agent wiring — bounty on escalation only, never blocks triage
# ---------------------------------------------------------------------------

from gatekeep.agent import GatekeepAgent  # noqa: E402
from gatekeep.models import PRComment, PRFile, PRInfo  # noqa: E402
from gatekeep.planner import MockPlanner  # noqa: E402
from gatekeep.tracer import Tracer  # noqa: E402


class FakeClient:
    """In-memory GitHub client (merge/approve raise: never called)."""

    def __init__(self, prs=()):
        self.prs = {p.number: p for p in prs}
        self.comments: list[tuple[int, str, str]] = []
        self.labels: dict[int, list[str]] = {}

    def get_pr(self, number):
        return self.prs[number]

    def post_comment(self, number, body):
        url = (f"https://github.com/example/repo/pull/{number}"
               f"#issuecomment-{len(self.comments) + 1}")
        self.comments.append((number, body, url))
        return url

    def add_labels(self, number, labels):
        self.labels.setdefault(number, []).extend(labels)

    def merge(self, *args, **kwargs):
        raise AssertionError("agent must never merge")

    def approve(self, *args, **kwargs):
        raise AssertionError("agent must never approve")


def _pr(number, author, title="feat: rework login session handling",
        body="Reworks how login sessions are created and rotated."):
    return PRInfo(
        number=number, title=title, body=body, author=author,
        base_branch="main", head_branch="feat/login-sessions",
        head_sha="bbb222", labels=[],
        files=[PRFile(filename="src/auth/login.py", status="modified",
                      additions=48, deletions=12,
                      patch="+def rotate_session(...): ...")],
        comments=[], ci_status="passing",
        diff_text="--- a/src/auth/login.py\n+++ b/src/auth/login.py\n"
                  "+def rotate_session(...): ...",
    )


def _clean_pr(number=1, author="alice"):
    return PRInfo(
        number=number, title="docs: fix typo in README",
        body="Fixes a typo.", author=author,
        base_branch="main", head_branch="docs/typo-fix", head_sha="aaa111",
        labels=[],
        files=[PRFile(filename="README.md", status="modified",
                      additions=2, deletions=1, patch="-intall\n+install")],
        comments=[], ci_status="passing",
        diff_text="--- a/README.md\n+++ b/README.md\n-intall\n+install",
    )


def _agent(tmp_path, client, bounty=None):
    tracer = Tracer(tmp_path / "traces")
    return GatekeepAgent(
        client=client, planner=MockPlanner(), tracer=tracer,
        repo_path=None, hedera_bounty=bounty,
    )


def test_agent_escalated_pr_gets_bounty_section(tmp_path):
    pr = _pr(102, "bob")
    client = FakeClient([pr])
    agent = _agent(tmp_path, client, bounty=demo_bounty())

    result = agent.run(pr)

    assert result.decision == "needs-human"
    assert result.escalated is True
    assert result.bounty is not None
    assert result.bounty.status == "paid"
    assert result.bounty.tx_hash == FIXTURE_TX_HASH
    assert "### Review bounty (Hedera testnet)" in result.review_comment
    assert "0.1 HBAR" in result.review_comment
    assert FIXTURE_TX_HASH in result.review_comment
    # The trace carries the pay_bounty step with a machine-readable amount.
    trace_text = "".join(
        p.read_text(encoding="utf-8")
        for p in (tmp_path / "traces").glob("*.jsonl"))
    assert '"step": "pay_bounty"' in trace_text
    assert "bounty_paid_tinybars=10000000" in trace_text


def test_agent_clean_pr_gets_no_bounty(tmp_path):
    pr = _clean_pr()
    client = FakeClient([pr])
    agent = _agent(tmp_path, client, bounty=demo_bounty())

    result = agent.run(pr)

    assert result.decision == "low-risk"
    assert result.bounty is None
    assert "### Review bounty" not in result.review_comment


def test_agent_without_bounty_config_behaves_as_before(tmp_path):
    pr = _pr(102, "bob")
    client = FakeClient([pr])
    agent = _agent(tmp_path, client, bounty=None)

    result = agent.run(pr)

    assert result.decision == "needs-human"
    assert result.bounty is None
    assert "### Review bounty" not in result.review_comment


def test_agent_bounty_failure_does_not_block_triage(tmp_path):
    pr = _pr(102, "bob")
    client = FakeClient([pr])

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out", request=request)
    relay = HederaRelay(client=httpx.Client(transport=_transport(handler)))
    bounty = HederaBounty(_configured(), relay=relay)
    agent = _agent(tmp_path, client, bounty=bounty)

    result = agent.run(pr)

    assert result.decision == "needs-human"
    assert result.escalated is True
    assert result.bounty is not None
    assert result.bounty.status == "failed"
    assert "### Review bounty (Hedera testnet)" in result.review_comment
    assert "payment failed" in result.review_comment
    assert "not blocked" in result.review_comment


def test_demo_cli_shows_bounty_on_escalated_scenarios(tmp_path, capsys):
    from gatekeep import __main__ as gatekeep_main

    rc = gatekeep_main.main(
        ["demo", "--mock", "--trace-dir", str(tmp_path / "traces")])
    assert rc == 0
    out = capsys.readouterr().out
    assert "scenario: clean" in out
    assert "bounty: none" in out  # clean PR: low-risk, no bounty
    assert "bounty: paid" in out  # risky + trap: escalated, fixture paid
