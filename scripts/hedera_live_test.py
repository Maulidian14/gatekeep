#!/usr/bin/env python3
"""Verify ONE real Hedera testnet review bounty from the operator's laptop.

The VM has no private key, so the first real payment is verified here,
by the operator, with their own ``.env``. The script:

1. loads ``.env`` from the repo root (never prints the key),
2. shows the plan — from / to / amount / live gas price / estimated fee
   / agent balance — and asks for a typed ``yes`` (or ``--yes``),
3. sends exactly ONE 0.1 HBAR testnet transfer (agent account ->
   reviewer account) through the public Hiero JSON-RPC relay,
4. waits for the receipt (up to 90 s) and prints the transaction hash
   + HashScan link + fee.

Usage (from the repo root, with the venv active)::

    cp .env.example .env   # fill in HEDERA_TESTNET_KEY (never commit .env)
    .venv/bin/python scripts/hedera_live_test.py [--yes]

Expected cost: 0.1 HBAR + ~0.04 HBAR network fee (gas price is read
live from the relay). Testnet HBAR only — no real money. If anything
fails, nothing is retried automatically: read the note, fix the
cause, and run the script again.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Make `gatekeep` importable without PYTHONPATH: repo root is the
# parent of this script's directory, package lives in <root>/src.
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from gatekeep.evm import parse_private_key, private_key_to_address  # noqa: E402
from gatekeep.hedera import (  # noqa: E402
    FIXTURE_PRIVATE_KEY,
    HASHSCAN_TX_URL,
    MIRROR_NODE_TX_URL,
    BountyConfig,
    HederaBounty,
    HederaRelay,
    account_id_to_evm_address,
    format_hbar,
    plan_bounty,
    tinybars_to_weibar,
    weibar_to_tinybars,
)

DEMO_KEY_HEX = FIXTURE_PRIVATE_KEY.lower().replace("0x", "")


def load_dotenv(path: Path) -> None:
    """Minimal .env loader (KEY=VALUE, # comments, optional quotes).

    Existing process env wins; values are never printed. Returns
    nothing — callers read through ``os.environ``.
    """
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def main(argv: list[str]) -> int:
    auto_yes = "--yes" in argv
    load_dotenv(REPO_ROOT / ".env")

    config = BountyConfig.from_env()
    if not config.is_configured():
        print("ERROR: Hedera bounty is not configured.")
        print("Fill in .env: HEDERA_TESTNET_KEY, HEDERA_AGENT_ACCOUNT_ID, "
              "HEDERA_REVIEWER_ACCOUNT_ID (see .env.example).")
        return 2
    key_hex = (config.private_key or "").strip().lower().replace("0x", "")
    if key_hex == DEMO_KEY_HEX:
        print("ERROR: HEDERA_TESTNET_KEY is the DEMO fixture key "
              "(0x1111...). Put your real testnet key in .env.")
        return 2
    try:
        priv = parse_private_key(config.private_key)
    except ValueError as exc:
        print(f"ERROR: HEDERA_TESTNET_KEY is not a valid key: {exc}")
        return 2

    sender = private_key_to_address(priv)
    reviewer_evm = account_id_to_evm_address(config.reviewer_account_id)
    agent_evm = account_id_to_evm_address(config.agent_account_id)
    plan = plan_bounty(config, spent_today_tinybars=0)
    if not plan.approved:
        print(f"ERROR: bounty not approved: {plan.reason}")
        return 2

    relay = HederaRelay(rpc_url=config.rpc_url)
    chain_id, error = relay.chain_id()
    if error is not None or chain_id != 296:
        print(f"ERROR: relay chain id check failed: "
              f"{error or f'chain id is {chain_id}, expected 296'}")
        return 2
    gas_price, error = relay.gas_price()
    if error is not None:
        print(f"ERROR: could not read gas price: {error}")
        return 2
    balance, error = relay.balance(sender)
    if error is not None:
        print(f"ERROR: could not read agent balance: {error}")
        return 2
    fee_tinybars = weibar_to_tinybars(21_000 * gas_price)

    print("Hedera testnet review bounty — LIVE TEST (one payment)")
    print(f"  relay:        {config.rpc_url} (chain id 296, testnet)")
    print(f"  from:         {config.agent_account_id} ({sender})")
    print(f"  from (long-zero): {agent_evm}")
    print(f"  to:           {config.reviewer_account_id} ({reviewer_evm})")
    print(f"  amount:       {format_hbar(plan.amount_tinybars)}")
    print(f"  est. fee:     {format_hbar(fee_tinybars)} "
          f"(gas price {gas_price} weibar)")
    print(f"  agent balance: {format_hbar(weibar_to_tinybars(balance))}")
    print("  (Testnet HBAR only — no real money. Key is never printed.)")
    if not auto_yes:
        answer = input("Send this one payment? Type 'yes' to confirm: ")
        if answer.strip().lower() != "yes":
            print("Aborted — nothing was sent.")
            return 1

    bounty = HederaBounty(config, relay=relay)
    result = bounty.attempt(pr_number=0, spent_today_tinybars=0)
    print(f"status: {result.status}")
    if result.note:
        print(f"note:   {result.note}")
    if result.tx_hash:
        print(f"tx hash: {result.tx_hash}")
        print(f"HashScan: {result.hashscan_url}")
        print(f"mirror node: {MIRROR_NODE_TX_URL}{result.tx_hash}")
    if result.receipt is not None:
        print(f"block:  {result.receipt.get('blockNumber')}")
        print(f"gas used: {result.gas_used}")
    if result.fee_tinybars is not None:
        print(f"fee paid: {format_hbar(result.fee_tinybars)}")
    if result.status == "paid":
        print("PAID — verify the receipt at the HashScan link above, "
              "then tell the agent it is confirmed.")
        return 0
    print("NOT PAID — read the note above, fix the cause, run again.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
