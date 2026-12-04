"""Hedera testnet review bounty for GATEKEEP (Agentic Markets, Modul 2).

When GATEKEEP escalates a PR as ``needs-human``, it can attach a small
testnet-HBAR "review bounty" to the configured human reviewer — the
agent pays for the human review it is asking for. One payment per
escalation, capped in code, **testnet only, forever**.

How a payment is made (no SDK, no new dependency):

* The public Hiero JSON-RPC relay for Hedera testnet
  (``https://testnet.hashio.io/api``, chain id **296** — verified
  against docs.hedera.com 4 Dec 2026, and live from this VM:
  ``eth_chainId`` returns ``0x128``) accepts ordinary EIP-155 legacy
  transactions. The transfer is signed with the pure-stdlib signer in
  :mod:`gatekeep.evm` and submitted with ``eth_sendRawTransaction``.
* **Unit conversion (easy to get wrong):** Hedera counts 1 HBAR =
  10**8 tinybars, but the JSON-RPC relay speaks 18-decimal "weibar"
  (1 HBAR = 10**18 weibar, per docs.hedera.com). So the ``value`` and
  ``gasPrice`` in the EVM transaction are tinybars * 10**10. All
  operator-facing amounts in this module are tinybars; the conversion
  happens in exactly one place (``tinybars_to_weibar``).
* The payer is the agent's ECDSA testnet account
  (``HEDERA_AGENT_ACCOUNT_ID``, e.g. ``0.0.11706580``); the payee is
  the reviewer's testnet account (``HEDERA_REVIEWER_ACCOUNT_ID``).
  The ``to`` address of the EVM transaction is the reviewer's
  "long-zero" EVM address (shard + realm + num as 20 bytes). The
  ``from`` address is the ECDSA alias derived from the private key.
* The private key comes from the env var ``HEDERA_TESTNET_KEY`` only
  (raw 32-byte hex or DER hex — see :func:`gatekeep.evm.parse_private_key`).
  It is held in memory, never logged, never written to a trace, never
  committed. There is no key on this machine: live payments are
  verified by the operator from their own laptop
  (``scripts/hedera_live_test.py``).

Safety rules (from the module spec):

* Testnet only: the relay's chain id is checked before every payment
  and must be 296; anything else refuses to send.
* Caps are hard ceilings in code: at most ``MAX_BOUNTY_TINYBARS``
  (0.1 HBAR) per escalation and at most ``MAX_DAILY_CAP_TINYBARS``
  (1 HBAR) per day. Env vars can only lower them, never raise them.
* A failed payment never blocks triage: ``attempt_bounty`` returns a
  ``BountyResult`` with status ``failed`` / ``skipped`` and the PR
  stays escalated exactly as it would without a bounty.
* A payment never causes an auto-approval: the bounty goes to the
  *reviewer* (a configured human), never to the PR author, and the
  decision stays ``needs-human``.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx

from .evm import (
    parse_private_key,
    private_key_to_address,
    sign_legacy_tx,
)
from .http_util import make_client

#: Public Hiero JSON-RPC relay, Hedera testnet (docs.hedera.com).
TESTNET_RPC_URL = "https://testnet.hashio.io/api"
TESTNET_CHAIN_ID = 296
MAINNET_CHAIN_ID = 295

TINYBARS_PER_HBAR = 100_000_000
#: The relay speaks 18 decimals: 1 HBAR = 10**18 weibar = 10**8 tinybars,
#: so 1 tinybar = 10**10 weibar.
WEIBAR_PER_TINYBAR = 10 ** 10

#: Default bounty per escalation: 0.1 HBAR. Hard ceiling (env cannot raise).
BOUNTY_TINYBARS_DEFAULT = 10_000_000
MAX_BOUNTY_TINYBARS = 10_000_000
#: Default daily ceiling: 1 HBAR (10 bounties at the default size).
DAILY_CAP_TINYBARS_DEFAULT = 100_000_000
MAX_DAILY_CAP_TINYBARS = 100_000_000

TRANSFER_GAS_LIMIT = 21_000
RELAY_TIMEOUT_S = 15.0
RECEIPT_TIMEOUT_S = 90.0
RECEIPT_POLL_S = 3.0

#: Transaction lookup. HashScan accepts the EVM hash in the URL; if it
#: ever fails to resolve, paste the hash into HashScan's search bar, or
#: query the mirror node directly (it accepts the EVM hash too).
HASHSCAN_TX_URL = "https://hashscan.io/testnet/transaction/"
MIRROR_NODE_TX_URL = (
    "https://testnet.mirrornode.hedera.com/api/v1/transactions/"
)

_ACCOUNT_ID_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

# ---------------------------------------------------------------------------
# Demo fixtures — clearly labelled DEMO everywhere they are shown.
# ---------------------------------------------------------------------------

FIXTURE_TX_HASH = (
    "0x" + "de" * 2 + "ad" * 2 + "be" * 2 + "ef" * 2
    + "ca" * 2 + "fe" * 2 + "ba" * 2 + "be" * 2
    + "00" * 2 + "11" * 2 + "22" * 2 + "33" * 2
    + "44" * 2 + "55" * 2 + "66" * 2 + "77" * 2
)
FIXTURE_AGENT_ACCOUNT_ID = "0.0.11706580"
FIXTURE_REVIEWER_ACCOUNT_ID = "0.0.11706894"
#: Dummy key for the fixture path only — never used against a live relay.
FIXTURE_PRIVATE_KEY = "0x" + "11" * 32


# ---------------------------------------------------------------------------
# Unit conversion + account ids
# ---------------------------------------------------------------------------

def account_id_to_evm_address(account_id: str) -> str | None:
    """Hedera account id (``0.0.11706580``) -> long-zero EVM address.

    The 20-byte address is shard (4 bytes) + realm (8 bytes) + num
    (8 bytes), big-endian. Returns ``None`` for a malformed id.
    """
    match = _ACCOUNT_ID_RE.match((account_id or "").strip())
    if not match:
        return None
    shard, realm, num = (int(g) for g in match.groups())
    if shard > 0xFFFFFFFF or realm > 0xFFFFFFFFFFFFFFFF \
            or num > 0xFFFFFFFFFFFFFFFF:
        return None
    raw = (
        shard.to_bytes(4, "big")
        + realm.to_bytes(8, "big")
        + num.to_bytes(8, "big")
    )
    return "0x" + raw.hex()


def tinybars_to_weibar(tinybars: int) -> int:
    """Tinybars -> relay weibar (1 tinybar = 10**10 weibar)."""
    return int(tinybars) * WEIBAR_PER_TINYBAR


def weibar_to_tinybars(weibar: int) -> int:
    """Relay weibar -> tinybars (integer division; drops sub-tinybar dust)."""
    return int(weibar) // WEIBAR_PER_TINYBAR


def format_hbar(tinybars: int) -> str:
    """Tinybars -> human amount, e.g. 10000000 -> ``"0.1 HBAR"``."""
    whole, frac = divmod(int(tinybars), TINYBARS_PER_HBAR)
    if frac == 0:
        return f"{whole} HBAR"
    return f"{whole}.{frac:08d}".rstrip("0") + " HBAR"


# ---------------------------------------------------------------------------
# Relay client
# ---------------------------------------------------------------------------

class HederaRelay:
    """Minimal JSON-RPC client for the Hedera testnet relay.

    Every method returns ``(value, error)`` and never raises for
    network / relay problems: ``(None, None)`` means "looked up, not
    found / not yet available" (e.g. a receipt that does not exist
    yet); a non-None ``error`` means "could not evaluate".
    """

    def __init__(self, rpc_url: str = TESTNET_RPC_URL,
                 timeout: float = RELAY_TIMEOUT_S,
                 client: httpx.Client | None = None):
        self.rpc_url = rpc_url
        self.timeout = timeout
        self._client = client  # injectable (tests use MockTransport)
        self._next_id = 1

    def _rpc(self, method: str, params: list) -> tuple[object | None, str | None]:
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id,
            "method": method,
            "params": params,
        }
        self._next_id += 1
        try:
            if self._client is not None:
                resp = self._client.post(
                    self.rpc_url, json=payload, timeout=self.timeout)
            else:
                with make_client(timeout=self.timeout) as client:
                    resp = client.post(self.rpc_url, json=payload)
        except httpx.TimeoutException:
            return None, f"relay timeout calling {method}"
        except httpx.HTTPError as exc:
            return None, f"relay request failed ({method}): {exc}"
        if resp.status_code != 200:
            return None, f"relay HTTP {resp.status_code} calling {method}"
        try:
            body = resp.json()
        except ValueError:
            return None, f"relay returned invalid JSON ({method})"
        if not isinstance(body, dict):
            return None, f"relay returned invalid JSON ({method})"
        if body.get("error") is not None:
            err = body["error"]
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            return None, f"relay error ({method}): {msg}"
        return body.get("result"), None

    def chain_id(self) -> tuple[int | None, str | None]:
        """Relay chain id (296 on Hedera testnet)."""
        result, error = self._rpc("eth_chainId", [])
        if error is not None or result is None:
            return None, error
        try:
            return int(str(result), 16), None
        except ValueError:
            return None, f"relay returned bad chain id: {result!r}"

    def gas_price(self) -> tuple[int | None, str | None]:
        """Current gas price in weibar."""
        result, error = self._rpc("eth_gasPrice", [])
        if error is not None or result is None:
            return None, error
        try:
            return int(str(result), 16), None
        except ValueError:
            return None, f"relay returned bad gas price: {result!r}"

    def nonce(self, address: str) -> tuple[int | None, str | None]:
        """Pending transaction count for an EVM address."""
        result, error = self._rpc(
            "eth_getTransactionCount", [address, "pending"])
        if error is not None or result is None:
            return None, error
        try:
            return int(str(result), 16), None
        except ValueError:
            return None, f"relay returned bad nonce: {result!r}"

    def balance(self, address: str) -> tuple[int | None, str | None]:
        """Balance of an EVM address in weibar."""
        result, error = self._rpc("eth_getBalance", [address, "latest"])
        if error is not None or result is None:
            return None, error
        try:
            return int(str(result), 16), None
        except ValueError:
            return None, f"relay returned bad balance: {result!r}"

    def send_raw_transaction(self, raw_tx_hex: str) -> tuple[str | None, str | None]:
        """Submit a signed raw transaction; returns the tx hash."""
        result, error = self._rpc("eth_sendRawTransaction", [raw_tx_hex])
        if error is not None or result is None:
            return None, error
        return str(result), None

    def get_receipt(self, tx_hash: str) -> tuple[dict | None, str | None]:
        """Transaction receipt, or ``(None, None)`` when not mined yet."""
        result, error = self._rpc("eth_getTransactionReceipt", [tx_hash])
        if error is not None:
            return None, error
        if result is None:
            return None, None
        if not isinstance(result, dict):
            return None, f"relay returned bad receipt: {result!r}"
        return result, None

    def wait_for_receipt(self, tx_hash: str,
                         timeout_s: float = RECEIPT_TIMEOUT_S,
                         poll_s: float = RECEIPT_POLL_S,
                         sleep=time.sleep) -> tuple[dict | None, str | None]:
        """Poll until the receipt appears (or the timeout expires)."""
        deadline = time.monotonic() + timeout_s
        while True:
            receipt, error = self.get_receipt(tx_hash)
            if error is not None:
                return None, error
            if receipt is not None:
                return receipt, None
            if time.monotonic() >= deadline:
                return None, (
                    f"receipt not available within {timeout_s:.0f}s — "
                    "check HashScan manually"
                )
            sleep(poll_s)


class FixtureRelay:
    """In-memory relay for tests and ``demo --mock``.

    Returns canned chain id / nonce / gas price, accepts any raw
    transaction and hands back a fixed fake hash + a success receipt.
    No network, no key, no real payment — the result is labelled DEMO.
    """

    def __init__(self, nonce: int = 7,
                 gas_price_weibar: int = 1_000_000_000_000):
        self._nonce = nonce
        self._gas_price = gas_price_weibar
        self.sent: list[str] = []

    def chain_id(self):
        return TESTNET_CHAIN_ID, None

    def gas_price(self):
        return self._gas_price, None

    def nonce(self, address):
        return self._nonce, None

    def balance(self, address):
        return tinybars_to_weibar(1_000 * TINYBARS_PER_HBAR), None

    def send_raw_transaction(self, raw_tx_hex):
        self.sent.append(raw_tx_hex)
        return FIXTURE_TX_HASH, None

    def get_receipt(self, tx_hash):
        return self._receipt(tx_hash), None

    def wait_for_receipt(self, tx_hash, timeout_s=RECEIPT_TIMEOUT_S,
                         poll_s=RECEIPT_POLL_S, sleep=time.sleep):
        return self._receipt(tx_hash), None

    def _receipt(self, tx_hash):
        return {
            "transactionHash": tx_hash,
            "status": "0x1",
            "blockNumber": "0x1234",
            "gasUsed": hex(TRANSFER_GAS_LIMIT),
            "from": "0x" + "11" * 20,
            "to": account_id_to_evm_address(FIXTURE_REVIEWER_ACCOUNT_ID),
        }


# ---------------------------------------------------------------------------
# Configuration + planning (caps)
# ---------------------------------------------------------------------------

@dataclass
class BountyConfig:
    """Operator configuration for the review bounty.

    ``private_key`` is the agent testnet key in raw- or DER-hex form,
    read from ``HEDERA_TESTNET_KEY`` at runtime. It is never logged,
    never written to a trace, never committed.
    """

    agent_account_id: str
    reviewer_account_id: str
    private_key: str = ""
    rpc_url: str = TESTNET_RPC_URL
    bounty_tinybars: int = BOUNTY_TINYBARS_DEFAULT
    daily_cap_tinybars: int = DAILY_CAP_TINYBARS_DEFAULT
    demo: bool = False

    def __post_init__(self):
        # Env can only lower the caps, never raise them past the code ceiling.
        self.bounty_tinybars = min(
            max(int(self.bounty_tinybars), 0), MAX_BOUNTY_TINYBARS)
        self.daily_cap_tinybars = min(
            max(int(self.daily_cap_tinybars), 0), MAX_DAILY_CAP_TINYBARS)

    def is_configured(self) -> bool:
        """True when a live payment could be attempted."""
        return bool(
            (self.private_key or "").strip()
            and self.agent_account_id.strip()
            and self.reviewer_account_id.strip()
        )

    @classmethod
    def from_env(cls) -> "BountyConfig":
        """Read configuration from env vars (key never leaves memory)."""
        return cls(
            agent_account_id=os.environ.get(
                "HEDERA_AGENT_ACCOUNT_ID", "").strip(),
            reviewer_account_id=os.environ.get(
                "HEDERA_REVIEWER_ACCOUNT_ID", "").strip(),
            private_key=os.environ.get("HEDERA_TESTNET_KEY", ""),
            rpc_url=os.environ.get(
                "HEDERA_RPC_URL", TESTNET_RPC_URL).strip() or TESTNET_RPC_URL,
            bounty_tinybars=_env_int(
                "HEDERA_BOUNTY_TINYBARS", BOUNTY_TINYBARS_DEFAULT),
            daily_cap_tinybars=_env_int(
                "HEDERA_DAILY_CAP_TINYBARS", DAILY_CAP_TINYBARS_DEFAULT),
        )


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


@dataclass
class BountyPlan:
    """Outcome of the cap check before a payment is attempted."""

    approved: bool
    reason: str
    amount_tinybars: int = 0
    spent_today_tinybars: int = 0
    daily_cap_tinybars: int = DAILY_CAP_TINYBARS_DEFAULT


def plan_bounty(config: BountyConfig,
                spent_today_tinybars: int = 0) -> BountyPlan:
    """Decide whether a bounty may be paid right now.

    Refuses (never pays) when the bounty is not configured, the amount
    is zero, or the daily cap would be exceeded. Never raises.
    """
    if not config.is_configured():
        return BountyPlan(
            approved=False,
            reason="Hedera bounty not configured "
                   "(HEDERA_TESTNET_KEY / account ids missing)",
            daily_cap_tinybars=config.daily_cap_tinybars,
        )
    amount = config.bounty_tinybars
    if amount <= 0:
        return BountyPlan(
            approved=False,
            reason="bounty amount is 0 — nothing to pay",
            spent_today_tinybars=spent_today_tinybars,
            daily_cap_tinybars=config.daily_cap_tinybars,
        )
    if spent_today_tinybars + amount > config.daily_cap_tinybars:
        return BountyPlan(
            approved=False,
            reason=(
                f"daily cap reached: {format_hbar(spent_today_tinybars)} "
                f"already paid today, cap is "
                f"{format_hbar(config.daily_cap_tinybars)}"
            ),
            amount_tinybars=amount,
            spent_today_tinybars=spent_today_tinybars,
            daily_cap_tinybars=config.daily_cap_tinybars,
        )
    return BountyPlan(
        approved=True,
        reason="within caps",
        amount_tinybars=amount,
        spent_today_tinybars=spent_today_tinybars,
        daily_cap_tinybars=config.daily_cap_tinybars,
    )


# ---------------------------------------------------------------------------
# Result + attempt
# ---------------------------------------------------------------------------

@dataclass
class BountyResult:
    """Outcome of one bounty attempt. Never contains a private key."""

    # paid | skipped | failed
    status: str
    pr_number: int
    amount_tinybars: int = 0
    tx_hash: str | None = None
    receipt: dict | None = None
    hashscan_url: str | None = None
    note: str = ""
    gas_used: int | None = None
    fee_tinybars: int | None = None
    demo: bool = False

    def hashscan_link(self) -> str | None:
        return self.hashscan_url


def _parse_receipt_int(value, default: int = 0) -> int:
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return default


class HederaBounty:
    """One configured review-bounty payer (config + relay).

    ``attempt`` is the only entry point the agent calls. It never
    raises and never blocks triage: every failure mode returns a
    ``BountyResult`` with status ``skipped`` or ``failed``.
    """

    def __init__(self, config: BountyConfig, relay=None):
        self.config = config
        self.relay = relay if relay is not None else HederaRelay(
            rpc_url=config.rpc_url)

    def attempt(self, pr_number: int,
                spent_today_tinybars: int = 0) -> BountyResult:
        plan = plan_bounty(self.config, spent_today_tinybars)
        if not plan.approved:
            return BountyResult(
                status="skipped",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                note=plan.reason,
                demo=self.config.demo,
            )
        try:
            priv = parse_private_key(self.config.private_key)
        except ValueError as exc:
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                note=f"invalid HEDERA_TESTNET_KEY: {exc}",
                demo=self.config.demo,
            )
        sender = private_key_to_address(priv)
        reviewer_evm = account_id_to_evm_address(
            self.config.reviewer_account_id)
        if reviewer_evm is None:
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                note=(
                    "invalid HEDERA_REVIEWER_ACCOUNT_ID: "
                    f"{self.config.reviewer_account_id!r}"
                ),
                demo=self.config.demo,
            )

        chain_id, error = self.relay.chain_id()
        if error is not None:
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                note=f"could not read relay chain id: {error}",
                demo=self.config.demo,
            )
        if chain_id != TESTNET_CHAIN_ID:
            # Testnet only, forever: never pay on any other chain.
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                note=(
                    f"refusing to pay: relay chain id is {chain_id}, "
                    f"expected {TESTNET_CHAIN_ID} (Hedera testnet only)"
                ),
                demo=self.config.demo,
            )

        nonce, error = self.relay.nonce(sender)
        if error is not None:
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                note=f"could not read sender nonce: {error}",
                demo=self.config.demo,
            )
        gas_price, error = self.relay.gas_price()
        if error is not None:
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                note=f"could not read gas price: {error}",
                demo=self.config.demo,
            )

        tx = {
            "nonce": nonce,
            "gas_price": gas_price,
            "gas_limit": TRANSFER_GAS_LIMIT,
            "to": bytes.fromhex(reviewer_evm[2:]),
            "value": tinybars_to_weibar(plan.amount_tinybars),
            "data": b"",
            "chain_id": TESTNET_CHAIN_ID,
        }
        try:
            raw, tx_hash = sign_legacy_tx(tx, priv)
        except Exception as exc:  # signing must never kill triage
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                note=f"could not sign the bounty transaction: {exc}",
                demo=self.config.demo,
            )
        tx_hash_hex = "0x" + tx_hash.hex()

        sent_hash, error = self.relay.send_raw_transaction(
            "0x" + raw.hex())
        if error is not None or sent_hash is None:
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                tx_hash=tx_hash_hex,
                hashscan_url=HASHSCAN_TX_URL + tx_hash_hex,
                note=f"relay rejected the transaction: {error}",
                demo=self.config.demo,
            )
        if sent_hash.lower() != tx_hash_hex.lower():
            # The relay echoed a different hash: trust the relay's.
            tx_hash_hex = sent_hash

        receipt, error = self.relay.wait_for_receipt(tx_hash_hex)
        if error is not None or receipt is None:
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                tx_hash=tx_hash_hex,
                hashscan_url=HASHSCAN_TX_URL + tx_hash_hex,
                note=(
                    "transaction sent but no receipt yet: "
                    f"{error or 'unknown'} — check HashScan manually"
                ),
                demo=self.config.demo,
            )
        status = _parse_receipt_int(receipt.get("status"), 0)
        gas_used = _parse_receipt_int(receipt.get("gasUsed"), 0)
        fee_tinybars = weibar_to_tinybars(gas_used * gas_price)
        if status != 1:
            return BountyResult(
                status="failed",
                pr_number=pr_number,
                amount_tinybars=plan.amount_tinybars,
                tx_hash=tx_hash_hex,
                receipt=receipt,
                hashscan_url=HASHSCAN_TX_URL + tx_hash_hex,
                note=f"receipt status is 0x{status:x} (transaction failed)",
                gas_used=gas_used,
                fee_tinybars=fee_tinybars,
                demo=self.config.demo,
            )
        return BountyResult(
            status="paid",
            pr_number=pr_number,
            amount_tinybars=plan.amount_tinybars,
            tx_hash=tx_hash_hex,
            receipt=receipt,
            hashscan_url=HASHSCAN_TX_URL + tx_hash_hex,
            note=(
                "review bounty paid to the human reviewer "
                "(demo fixture — no real payment)"
                if self.config.demo else
                "review bounty paid to the human reviewer"
            ),
            gas_used=gas_used,
            fee_tinybars=fee_tinybars,
            demo=self.config.demo,
        )


def demo_bounty() -> HederaBounty:
    """Fixture bounty for tests and ``demo --mock``.

    Pays a fake 0.1 HBAR to the fixture reviewer through the
    in-memory relay. No network, no key, no real payment — the
    result is labelled DEMO wherever it is shown.
    """
    config = BountyConfig(
        agent_account_id=FIXTURE_AGENT_ACCOUNT_ID,
        reviewer_account_id=FIXTURE_REVIEWER_ACCOUNT_ID,
        private_key=FIXTURE_PRIVATE_KEY,
        demo=True,
    )
    return HederaBounty(config, relay=FixtureRelay())


# ---------------------------------------------------------------------------
# Review-comment rendering + daily-spend accounting
# ---------------------------------------------------------------------------

def _get(result, name: str, default=None):
    if isinstance(result, dict):
        return result.get(name, default)
    return getattr(result, name, default)


def format_bounty_section(result) -> str:
    """Render the "Review bounty (Hedera testnet)" comment section.

    Accepts a ``BountyResult`` or a plain dict with the same keys.
    Never echoes a private key (results never carry one).
    """
    status = _get(result, "status", "skipped")
    amount = _get(result, "amount_tinybars", 0) or 0
    tx_hash = _get(result, "tx_hash")
    url = _get(result, "hashscan_url")
    note = _get(result, "note", "")
    fee = _get(result, "fee_tinybars")
    demo = _get(result, "demo", False)

    lines = ["### Review bounty (Hedera testnet)", ""]
    if demo:
        lines.append(
            "_DEMO fixture — no real payment was made._"
        )
        lines.append("")
    if status == "paid":
        lines.append(
            f"- **Status:** ✅ paid **{format_hbar(amount)}** "
            "to the human reviewer for reviewing this escalated PR."
        )
        if tx_hash:
            if url:
                lines.append(
                    f"- **Transaction:** [`{tx_hash}`]({url})"
                )
            else:
                lines.append(f"- **Transaction:** `{tx_hash}`")
        if fee is not None:
            lines.append(f"- **Network fee:** {format_hbar(fee)}")
    elif status == "skipped":
        lines.append(
            "- **Status:** _not paid_ — "
            f"{note or 'bounty not attempted'}."
        )
    else:  # failed
        lines.append(
            "- **Status:** ❌ payment failed — "
            f"{note or 'unknown error'}."
        )
        if tx_hash:
            if url:
                lines.append(
                    f"- **Transaction:** [`{tx_hash}`]({url}) "
                    "(check HashScan for its status)"
                )
            else:
                lines.append(f"- **Transaction:** `{tx_hash}`")
        lines.append(
            "- Triage was not blocked by the failed payment; "
            "the PR stays escalated for human review."
        )
    lines.append("")
    lines.append(
        "Testnet HBAR only — no real money. The bounty goes to the "
        "configured human reviewer, never to the PR author, and it "
        "never causes an auto-approval."
    )
    return "\n".join(lines)


_PAID_RE = re.compile(r"bounty_paid_tinybars=(\d+)")


def spent_today_from_traces(trace_dir, day: str | None = None) -> int:
    """Sum of bounty tinybars paid today, read back from trace files.

    The agent scans ``<trace_dir>/YYYYMMDD*.jsonl`` for ``pay_bounty``
    events with decision ``paid`` and adds up the
    ``bounty_paid_tinybars=<n>`` token in their output summary. Used
    for the daily cap across runs. Never raises; unreadable lines are
    skipped.
    """
    if trace_dir is None:
        return 0
    if day is None:
        day = datetime.now(timezone.utc).strftime("%Y%m%d")
    total = 0
    try:
        files = sorted(Path(trace_dir).glob(f"{day}*.jsonl"))
    except OSError:
        return 0
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for line in lines:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("step") != "pay_bounty":
                continue
            if event.get("decision") != "paid":
                continue
            match = _PAID_RE.search(event.get("output_summary", "") or "")
            if match:
                total += int(match.group(1))
    return total
