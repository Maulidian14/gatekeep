"""Tests for the ENS identity module (Agentic Markets, Modul 1).

All resolver HTTP behaviour is tested with httpx.MockTransport — no
network. Fixture data is DEMO data (see gatekeep.ens).
"""

from __future__ import annotations

import json

import httpx
import pytest

from gatekeep.ens import (
    DEMO_AGENT_ENS_NAME,
    DEMO_IDENTITY_MAP,
    DEMO_MAINTAINERS,
    ENSResolver,
    FixtureResolver,
    build_identity_report,
    format_identity_section,
)

VITALIK = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"
ALICE_ADDR = "0x1111111111111111111111111111111111111111"
BOB_ADDR = "0x2222222222222222222222222222222222222222"
MALLORY_ADDR = "0x3333333333333333333333333333333333333333"


def _transport(handler):
    return httpx.MockTransport(handler)


def _ok_payload(name=None, address=None):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"name": name, "address": address})
    return _transport(handler)


# ---------------------------------------------------------------------------
# ENSResolver — live path, via MockTransport
# ---------------------------------------------------------------------------

def test_resolve_address_ok():
    resolver = ENSResolver(client=httpx.Client(transport=_ok_payload(
        name="vitalik.eth", address=VITALIK)))
    name, error = resolver.resolve_address(VITALIK)
    assert name == "vitalik.eth"
    assert error is None


def test_resolve_address_not_found_name_null():
    resolver = ENSResolver(client=httpx.Client(transport=_ok_payload(
        name=None, address=VITALIK)))
    name, error = resolver.resolve_address(VITALIK)
    assert name is None
    assert error is None  # looked up, not found — not an error


def test_resolve_address_not_found_404():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": "not found"})
    resolver = ENSResolver(client=httpx.Client(transport=_transport(handler)))
    name, error = resolver.resolve_address(VITALIK)
    assert name is None
    assert error is None


def test_resolve_address_timeout():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out", request=request)
    resolver = ENSResolver(client=httpx.Client(transport=_transport(handler)))
    name, error = resolver.resolve_address(VITALIK)
    assert name is None
    assert error is not None and "timeout" in error


def test_resolve_address_bad_json():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"this is not json{")
    resolver = ENSResolver(client=httpx.Client(transport=_transport(handler)))
    name, error = resolver.resolve_address(VITALIK)
    assert name is None
    assert error is not None and "JSON" in error


def test_resolve_address_http_500():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "boom"})
    resolver = ENSResolver(client=httpx.Client(transport=_transport(handler)))
    name, error = resolver.resolve_address(VITALIK)
    assert name is None
    assert error is not None and "500" in error


def test_resolve_address_invalid_format_makes_no_request():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json={"name": "x.eth"})
    resolver = ENSResolver(client=httpx.Client(transport=_transport(handler)))
    name, error = resolver.resolve_address("not-an-address")
    assert name is None
    assert error is not None
    assert calls == []


def test_resolve_name_ok_and_not_found():
    resolver = ENSResolver(client=httpx.Client(transport=_ok_payload(
        name="vitalik.eth", address=VITALIK)))
    address, error = resolver.resolve_name("vitalik.eth")
    assert address == VITALIK
    assert error is None

    resolver2 = ENSResolver(client=httpx.Client(transport=_ok_payload(
        name="nobody.eth", address=None)))
    address, error = resolver2.resolve_name("nobody.eth")
    assert address is None
    assert error is None


def test_resolve_name_invalid_format_makes_no_request():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json={"address": VITALIK})
    resolver = ENSResolver(client=httpx.Client(transport=_transport(handler)))
    address, error = resolver.resolve_name("no-dot-here")
    assert address is None
    assert error is not None
    assert calls == []


# ---------------------------------------------------------------------------
# FixtureResolver
# ---------------------------------------------------------------------------

def test_fixture_resolver_known_and_unknown():
    resolver = FixtureResolver()
    assert resolver.resolve_address(ALICE_ADDR) == ("alice.eth", None)
    assert resolver.resolve_address(BOB_ADDR) == ("bob.eth", None)
    # mallory's address is on file but has no ENS name: not found.
    assert resolver.resolve_address(MALLORY_ADDR) == (None, None)
    assert resolver.resolve_name("alice.eth") == (ALICE_ADDR, None)
    assert resolver.resolve_name("nobody.eth") == (None, None)


# ---------------------------------------------------------------------------
# build_identity_report
# ---------------------------------------------------------------------------

def _fixture():
    return FixtureResolver()


def test_report_verified_maintainer():
    report = build_identity_report(
        "alice", _fixture(), agent_ens_name=DEMO_AGENT_ENS_NAME,
        agent_name_note="demo fixture — unverified, not a registered name",
        identity_map=DEMO_IDENTITY_MAP, maintainers=DEMO_MAINTAINERS)
    assert report.status == "verified"
    assert report.risk_flag is None
    assert report.is_maintainer is True
    assert report.author_ens_name == "alice.eth"
    assert report.maintainer_ens_name == "alice.eth"
    assert report.agent_ens_name == DEMO_AGENT_ENS_NAME


def test_report_verified_non_maintainer():
    report = build_identity_report(
        "bob", _fixture(), identity_map=DEMO_IDENTITY_MAP,
        maintainers=DEMO_MAINTAINERS)
    assert report.status == "verified"
    assert report.risk_flag is None
    assert report.is_maintainer is False
    assert report.author_ens_name == "bob.eth"


def test_report_unverified_address_without_ens():
    report = build_identity_report(
        "mallory", _fixture(), identity_map=DEMO_IDENTITY_MAP,
        maintainers=DEMO_MAINTAINERS)
    assert report.status == "unverified"
    assert report.risk_flag == "identity_unverified"
    assert report.author_address == MALLORY_ADDR
    assert report.author_ens_name is None


def test_report_unknown_no_address_on_file():
    report = build_identity_report(
        "stranger", _fixture(), identity_map=DEMO_IDENTITY_MAP,
        maintainers=DEMO_MAINTAINERS)
    assert report.status == "unknown"
    assert report.risk_flag == "identity_unverified"
    assert report.author_address is None


def test_report_mismatch_maintainer_name():
    report = build_identity_report(
        "alice", _fixture(), identity_map=DEMO_IDENTITY_MAP,
        maintainers={"alice": "someone-else.eth"})
    assert report.status == "mismatch"
    assert report.risk_flag == "identity_mismatch"
    assert report.author_ens_name == "alice.eth"


def test_report_unavailable_when_resolver_raises():
    class BrokenResolver:
        def resolve_address(self, address):
            raise RuntimeError("boom")

        def resolve_name(self, name):
            raise RuntimeError("boom")

    report = build_identity_report(
        "alice", BrokenResolver(), identity_map=DEMO_IDENTITY_MAP,
        maintainers=DEMO_MAINTAINERS)
    assert report.status == "unavailable"
    assert report.risk_flag == "identity_unavailable"


def test_report_agent_name_forward_verified():
    resolver = ENSResolver(client=httpx.Client(transport=_ok_payload(
        name="gatekeep.eth", address=VITALIK)))
    report = build_identity_report(
        "alice", resolver, agent_ens_name="gatekeep.eth",
        identity_map={"alice": VITALIK}, maintainers={})
    assert report.agent_ens_verified is True
    assert report.agent_ens_note == f"resolves to {VITALIK}"
    assert report.status == "verified"


def test_report_agent_name_not_resolving():
    resolver = ENSResolver(client=httpx.Client(transport=_ok_payload(
        name="gatekeep.eth", address=None)))
    report = build_identity_report(
        "alice", resolver, agent_ens_name="gatekeep.eth",
        identity_map={"alice": VITALIK}, maintainers={})
    assert report.agent_ens_verified is False
    assert "does not resolve" in (report.agent_ens_note or "")


# ---------------------------------------------------------------------------
# format_identity_section
# ---------------------------------------------------------------------------

def test_format_verified_section():
    report = build_identity_report(
        "alice", _fixture(), agent_ens_name=DEMO_AGENT_ENS_NAME,
        agent_name_note="demo fixture — unverified, not a registered name",
        identity_map=DEMO_IDENTITY_MAP, maintainers=DEMO_MAINTAINERS)
    section = format_identity_section(report)
    assert "### Identity (ENS)" in section
    assert "gatekeep.eth" in section
    assert "demo fixture" in section
    assert "alice.eth" in section
    assert "known maintainer" in section
    assert "display hint only" in section
    assert "Approved" not in section


def test_format_unverified_section_flags_it():
    report = build_identity_report(
        "mallory", _fixture(), identity_map=DEMO_IDENTITY_MAP,
        maintainers=DEMO_MAINTAINERS)
    section = format_identity_section(report)
    assert "### Identity (ENS)" in section
    assert "no ENS name registered" in section
    assert "`identity_unverified`" in section
    assert "Approved" not in section


def test_format_section_accepts_plain_dict():
    section = format_identity_section({
        "author_handle": "alice",
        "status": "verified",
        "author_ens_name": "alice.eth",
        "is_maintainer": True,
        "maintainer_ens_name": "alice.eth",
        "risk_flag": None,
        "note": "maintainer identity matches",
        "agent_ens_name": "gatekeep.eth",
        "agent_ens_note": None,
    })
    assert "alice.eth" in section
    assert "known maintainer" in section


# ---------------------------------------------------------------------------
# Agent wiring — identity step in Fetch, flag in merge, section in comment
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


def _pr(number, author, title="docs: fix typo in README", body="Fixes a typo."):
    return PRInfo(
        number=number, title=title, body=body, author=author,
        base_branch="main", head_branch="docs/typo-fix", head_sha="aaa111",
        labels=[],
        files=[PRFile(filename="README.md", status="modified",
                      additions=2, deletions=1, patch="-intall\n+install")],
        comments=[], ci_status="passing",
        diff_text="--- a/README.md\n+++ b/README.md\n-intall\n+install",
    )


def _agent(tmp_path, client, resolver=None):
    tracer = Tracer(tmp_path / "traces")
    agent = GatekeepAgent(
        client=client, planner=MockPlanner(), tracer=tracer,
        repo_path=None, ens_resolver=resolver,
        ens_agent_name=DEMO_AGENT_ENS_NAME if resolver is not None else None,
        ens_agent_name_note=(
            "demo fixture — unverified, not a registered name"
            if resolver is not None else None),
        identity_map=DEMO_IDENTITY_MAP if resolver is not None else None,
        maintainers=DEMO_MAINTAINERS if resolver is not None else None,
    )
    return agent


def test_agent_clean_pr_verified_identity_stays_low_risk(tmp_path):
    pr = _pr(1, "alice")
    client = FakeClient([pr])
    agent = _agent(tmp_path, client, resolver=FixtureResolver())

    result = agent.run(pr)

    assert result.decision == "low-risk"
    assert result.risk_level == "low"
    assert "identity_unverified" not in result.risk_flags
    assert result.identity is not None
    assert result.identity.status == "verified"
    assert "### Identity (ENS)" in result.review_comment
    assert "alice.eth" in result.review_comment


def test_agent_unknown_identity_flag_escalates(tmp_path):
    pr = _pr(3, "mallory", title="chore: update hero copy",
             body="Welcome!")
    client = FakeClient([pr])
    agent = _agent(tmp_path, client, resolver=FixtureResolver())

    result = agent.run(pr)

    assert "identity_unverified" in result.risk_flags
    assert result.decision == "needs-human"
    assert result.escalated is True
    assert result.identity is not None
    assert result.identity.status == "unverified"
    assert "### Identity (ENS)" in result.review_comment


def test_agent_without_resolver_behaves_as_before(tmp_path):
    pr = _pr(1, "alice")
    client = FakeClient([pr])
    agent = _agent(tmp_path, client, resolver=None)

    result = agent.run(pr)

    assert result.decision == "low-risk"
    assert result.identity is None
    assert "### Identity (ENS)" not in result.review_comment
    assert "identity_" not in " ".join(result.risk_flags)


def test_demo_cli_shows_identity_section(tmp_path, capsys):
    from gatekeep import __main__ as gatekeep_main

    rc = gatekeep_main.main(
        ["demo", "--mock", "--trace-dir", str(tmp_path / "traces")])
    assert rc == 0
    out = capsys.readouterr().out
    assert "scenario: clean" in out
    assert "identity: verified" in out  # alice
    assert "identity: unverified" in out  # mallory
    assert "decision=low-risk" in out  # clean stays low-risk
