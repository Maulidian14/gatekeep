"""Unit tests for http_util (no network)."""

import os

import httpx

from gatekeep import http_util


def test_sanitized_proxy_url_plain():
    url = "http://proxy.example:3128"
    assert http_util.sanitized_proxy_url(url) == url


def test_sanitized_proxy_url_encodes_special_chars():
    raw = "http://user:p]a:ss@proxy.example:3128"
    out = http_util.sanitized_proxy_url(raw)
    assert out is not None
    assert "p]a" not in out  # raw ']' must be encoded
    assert "proxy.example:3128" in out
    httpx.URL(out)  # must parse cleanly now


def test_sanitized_proxy_url_bad_input():
    assert http_util.sanitized_proxy_url(None) is None
    assert http_util.sanitized_proxy_url("") is None
    assert http_util.sanitized_proxy_url("not a url") is None


def test_proxy_from_env_prefers_https(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    monkeypatch.setenv("HTTP_PROXY", "http://other.example:8080")
    assert http_util.proxy_from_env() == "http://proxy.example:3128"


def test_proxy_from_env_none_when_unset(monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    assert http_util.proxy_from_env() is None


def test_make_client_constructs_with_broken_proxy(monkeypatch):
    # Simulate this sandbox: proxy userinfo httpx cannot parse raw.
    monkeypatch.setenv("HTTPS_PROXY", "http://user:p]a:ss@hatch-egress-proxy:3128")
    client = http_util.make_client(timeout=5)
    assert isinstance(client, httpx.Client)
    client.close()
