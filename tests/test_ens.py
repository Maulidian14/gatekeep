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
