"""ENS identity for GATEKEEP (Agentic Markets, Modul 1).

Read-only identity verification for PR authors and maintainers:

* ``ENSResolver`` reverse-resolves an ETH address to its primary ENS name
  (and forward-resolves a name to an address) through the public,
  keyless ENSIdeas API. No key, no account, no transaction — ever.
* ``FixtureResolver`` is an in-memory stand-in for tests and ``demo
  --mock``. Its data is labelled DEMO everywhere it is shown; it never
  claims a real name belongs to anyone.
* ``build_identity_report`` turns a GitHub handle into an
  ``IdentityReport``: the author's ENS name (if any), whether the author
  is a known maintainer, and whether the identity can be verified.
* ``format_identity_section`` renders the "Identity (ENS)" section of a
  review comment.

Design rules (from the module spec):

* An ENS name is a *display hint only*. It never overrides the policy
  engine or the deny-list, and it never causes an auto-approval.
* Identity that cannot be verified (unknown author, address on file with
  no ENS name, name mismatch, or a resolver failure) is a risk flag
  (``identity_unverified`` / ``identity_mismatch`` /
  ``identity_unavailable``) — the agent escalates to ``needs-human``.
* Every external failure degrades to "cannot evaluate", never to a guess
  and never to a crash. No network call is made for a malformed address
  or name.
* A GitHub handle has no direct public keyless mapping to an ENS name:
  resolution goes handle -> configured address -> ENS name. The address
  mapping is operator configuration (``GATEKEEP_IDENTITY_MAP``); without
  it the author is reported as "unknown". CODEOWNERS parsing is a
  follow-up, not part of this module.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

import httpx

from .http_util import make_client

#: Public, keyless ENS resolver (verified live 4 Dec 2026:
#: ``/ens/resolve/0xd8dA...96045`` returns ``{"name": "vitalik.eth", ...}``).
ENSIDEAS_RESOLVE_URL = "https://api.ensideas.com/ens/resolve/"

#: Short timeout: identity is a hint, never worth stalling triage.
RESOLVER_TIMEOUT_S = 5.0

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

# ---------------------------------------------------------------------------
# Demo fixtures — clearly labelled DEMO everywhere they are shown.
# These addresses are made up; they belong to nobody.
# ---------------------------------------------------------------------------

FIXTURE_NAMES: dict[str, str] = {
    "0x1111111111111111111111111111111111111111": "alice.eth",
    "0x2222222222222222222222222222222222222222": "bob.eth",
    "0x4444444444444444444444444444444444444444": "demo-dev.eth",
    # 0x3333...3333 (mallory) is deliberately absent: an address on file
    # with no ENS name registered — the "unverified" path in the demo.
}

#: Demo identity map: GitHub handle -> ETH address on file.
DEMO_IDENTITY_MAP: dict[str, str] = {
    "alice": "0x1111111111111111111111111111111111111111",
    "bob": "0x2222222222222222222222222222222222222222",
    "mallory": "0x3333333333333333333333333333333333333333",
    "demo-dev": "0x4444444444444444444444444444444444444444",
}

#: Demo maintainers: GitHub handle -> expected ENS name.
DEMO_MAINTAINERS: dict[str, str] = {
    "alice": "alice.eth",
    "demo-dev": "demo-dev.eth",
}

#: Demo agent name — shown with a fixture label, never as a real claim.
DEMO_AGENT_ENS_NAME = "gatekeep.eth"


# ---------------------------------------------------------------------------
# Resolvers
# ---------------------------------------------------------------------------

class ENSResolver:
    """Live ENS resolution via the public ENSIdeas API (no key).

    ``resolve_address`` returns ``(name, error)`` and ``resolve_name``
    returns ``(address, error)``. ``(None, None)`` means "looked up, not
    found"; a non-None ``error`` means "could not evaluate" (timeout,
    bad JSON, HTTP error, ...). Methods never raise for lookup problems.
    """

    def __init__(self, base_url: str = ENSIDEAS_RESOLVE_URL,
                 timeout: float = RESOLVER_TIMEOUT_S,
                 client: httpx.Client | None = None):
        self.base_url = base_url
        self.timeout = timeout
        self._client = client  # injectable (tests use MockTransport)

    def _get(self, value: str) -> tuple[dict | None, str | None]:
        """GET the resolver endpoint; returns (payload, error)."""
        url = self.base_url + value
        try:
            if self._client is not None:
                resp = self._client.get(url, timeout=self.timeout)
            else:
                with make_client(timeout=self.timeout) as client:
                    resp = client.get(url)
        except httpx.TimeoutException:
            return None, "resolver timeout"
        except httpx.HTTPError as exc:
            return None, f"resolver request failed: {exc}"
        if resp.status_code == 404:
            return None, None  # not found, not an error
        if resp.status_code != 200:
            return None, f"resolver HTTP {resp.status_code}"
        try:
            payload = resp.json()
        except (ValueError, json.JSONDecodeError):
            return None, "resolver returned invalid JSON"
        if not isinstance(payload, dict):
            return None, "resolver returned invalid JSON"
        return payload, None

    def resolve_address(self, address: str) -> tuple[str | None, str | None]:
        """Reverse-resolve an ETH address to its primary ENS name."""
        address = (address or "").strip().lower()
        if not _ADDRESS_RE.match(address):
            return None, "invalid address format"
        payload, error = self._get(address)
        if error is not None or payload is None:
            return None, error
        name = payload.get("name")
        if not name or not isinstance(name, str):
            return None, None  # address known, no ENS name registered
        return name.strip().lower(), None

    def resolve_name(self, name: str) -> tuple[str | None, str | None]:
        """Forward-resolve an ENS name to its ETH address."""
        name = (name or "").strip().lower()
        if not name or "." not in name:
            return None, "invalid name format"
        payload, error = self._get(name)
        if error is not None or payload is None:
            return None, error
        address = payload.get("address")
        if not address or not isinstance(address, str):
            return None, None  # name known, no address attached
        return address.strip().lower(), None


class FixtureResolver:
    """In-memory resolver for tests and ``demo --mock``.

    Data is :data:`FIXTURE_NAMES` (labelled DEMO). No network, no key.
    """

    def __init__(self, names: dict[str, str] | None = None):
        self._names = dict(FIXTURE_NAMES if names is None else names)
        self._by_name = {v.lower(): k.lower() for k, v in self._names.items()}

    def resolve_address(self, address: str) -> tuple[str | None, str | None]:
        address = (address or "").strip().lower()
        if not _ADDRESS_RE.match(address):
            return None, "invalid address format"
        return self._names.get(address), None

    def resolve_name(self, name: str) -> tuple[str | None, str | None]:
        name = (name or "").strip().lower()
        if not name or "." not in name:
            return None, "invalid name format"
        return self._by_name.get(name), None


# ---------------------------------------------------------------------------
# Identity report
# ---------------------------------------------------------------------------

@dataclass
class IdentityReport:
    """Outcome of the ENS identity check for one PR author."""

    author_handle: str
    author_address: str | None = None
    author_ens_name: str | None = None
    # verified | unverified | mismatch | unavailable | unknown
    status: str = "unknown"
    is_maintainer: bool = False
    maintainer_ens_name: str | None = None
    # identity_unverified | identity_mismatch | identity_unavailable | None
    risk_flag: str | None = None
    note: str = ""
    agent_ens_name: str | None = None
    agent_ens_verified: bool | None = None
    agent_ens_note: str | None = None


def _is_maintainer(handle: str, maintainers: dict | None) -> bool:
    return bool(maintainers) and handle in maintainers


def build_identity_report(
    author_handle: str,
    resolver,
    agent_ens_name: str | None = None,
    agent_name_note: str | None = None,
    identity_map: dict[str, str] | None = None,
    maintainers: dict[str, str] | None = None,
) -> IdentityReport:
    """Build the identity report for a PR author. Never raises.

    :param author_handle: GitHub handle of the PR author.
    :param resolver: object with ``resolve_address`` / ``resolve_name``
        (``ENSResolver`` or ``FixtureResolver``).
    :param agent_ens_name: this agent's configured ENS name (env
        ``GATEKEEP_ENS_NAME``); shown as configured, verified by a
        forward lookup when possible.
    :param agent_name_note: caller-supplied note for the agent name
        (used by the demo to label its fixture name).
    :param identity_map: GitHub handle -> ETH address on file.
    :param maintainers: GitHub handle -> expected ENS name.
    """
    report = IdentityReport(author_handle=author_handle)
    report.agent_ens_name = (agent_ens_name or "").strip() or None
    report.agent_ens_note = agent_name_note
    report.is_maintainer = _is_maintainer(author_handle, maintainers)
    if report.is_maintainer:
        report.maintainer_ens_name = (maintainers or {}).get(author_handle)

    try:
        # Agent name: verify by forward resolution when possible.
        if report.agent_ens_name and agent_name_note is None:
            _addr, error = resolver.resolve_name(report.agent_ens_name)
            if error is not None:
                report.agent_ens_verified = None
                report.agent_ens_note = "not checked (resolver error)"
            elif _addr:
                report.agent_ens_verified = True
                report.agent_ens_note = f"resolves to {_addr}"
            else:
                report.agent_ens_verified = False
                report.agent_ens_note = "unverified — does not resolve"

        address = (identity_map or {}).get(author_handle)
        if not address:
            report.status = "unknown"
            report.risk_flag = "identity_unverified"
            report.note = "no address on file for this author"
            return report
        report.author_address = address.strip().lower()

        name, error = resolver.resolve_address(report.author_address)
        if error is not None:
            report.status = "unavailable"
            report.risk_flag = "identity_unavailable"
            report.note = f"resolver error: {error}"
            return report
        if not name:
            report.status = "unverified"
            report.risk_flag = "identity_unverified"
            report.note = "address on file, no ENS name registered"
            return report
        report.author_ens_name = name

        if report.is_maintainer and report.maintainer_ens_name:
            expected = report.maintainer_ens_name.strip().lower()
            if expected != name.lower():
                report.status = "mismatch"
                report.risk_flag = "identity_mismatch"
                report.note = (
                    f"expected {report.maintainer_ens_name}, "
                    f"resolved {name}"
                )
                return report
        report.status = "verified"
        report.note = (
            "maintainer identity matches" if report.is_maintainer
            else "identity verified (not a maintainer)"
        )
        return report
    except Exception as exc:  # identity must never kill triage
        report.status = "unavailable"
        report.risk_flag = "identity_unavailable"
        report.note = f"identity check failed: {exc}"
        return report


# ---------------------------------------------------------------------------
# Review-comment rendering
# ---------------------------------------------------------------------------

def _iget(report, name: str, default=None):
    """Field access that works for both dataclass instances and dicts."""
    if isinstance(report, dict):
        return report.get(name, default)
    return getattr(report, name, default)


def format_identity_section(report) -> str:
    """Render the "Identity (ENS)" markdown section for a review comment.

    Accepts an ``IdentityReport`` or a plain dict with the same keys.
    Never echoes untrusted PR text: every value comes from operator
    configuration or the resolver, never from the PR body.
    """
    author = _iget(report, "author_handle", "")
    status = _iget(report, "status", "unknown")
    agent_name = _iget(report, "agent_ens_name")
    agent_note = _iget(report, "agent_ens_note")
    author_ens = _iget(report, "author_ens_name")
    address = _iget(report, "author_address")
    is_maintainer = _iget(report, "is_maintainer", False)
    maintainer_ens = _iget(report, "maintainer_ens_name")
    risk_flag = _iget(report, "risk_flag")
    note = _iget(report, "note", "")

    lines = ["### Identity (ENS)", ""]
    if agent_name:
        agent_line = f"- **Agent:** `{agent_name}`"
        if agent_note:
            agent_line += f" ({agent_note})"
        lines.append(agent_line)
    else:
        lines.append("- **Agent:** _no ENS name configured_")

    if status == "verified":
        role = "maintainer" if is_maintainer else "contributor"
        lines.append(
            f"- **PR author:** @{author} — ENS `{author_ens}` "
            f"(verified, {role})"
        )
    elif status == "unverified":
        lines.append(
            f"- **PR author:** @{author} — address `{address}` on file, "
            "no ENS name registered"
        )
    elif status == "mismatch":
        lines.append(
            f"- **PR author:** @{author} — ENS `{author_ens}` does not "
            f"match the expected maintainer name `{maintainer_ens}`"
        )
    elif status == "unavailable":
        lines.append(
            f"- **PR author:** @{author} — identity could not be "
            f"evaluated ({note})"
        )
    else:  # unknown
        lines.append(
            f"- **PR author:** @{author} — no address on file, "
            "identity unknown"
        )

    if is_maintainer and status == "verified":
        lines.append(
            f"- **Maintainer match:** author is a known maintainer "
            f"(`{maintainer_ens}`)."
        )
    elif is_maintainer:
        lines.append(
            "- **Maintainer match:** author claims a maintainer handle, "
            "but the identity could not be verified — see above."
        )
    else:
        lines.append("- **Maintainer match:** author is not a maintainer.")

    if risk_flag:
        lines.append(
            f"- **Identity flag:** `{risk_flag}` — escalated for human "
            "review."
        )
    if note and status in ("verified", "unverified", "unknown",
                           "mismatch", "unavailable"):
        lines.append(f"- **Note:** {note}")
    lines.append("")
    lines.append(
        "An ENS name is a display hint only — it never overrides the "
        "policy engine or the deny-list, and it never causes an "
        "auto-approval."
    )
    return "\n".join(lines)
