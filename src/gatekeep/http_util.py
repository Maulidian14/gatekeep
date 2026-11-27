"""Shared httpx client factory.

Some sandboxes export a proxy URL whose userinfo contains characters that
httpx's URL parser rejects (e.g. an unencoded ``]`` in the password). We
rebuild the proxy URL with percent-encoded userinfo and pass it explicitly
with ``trust_env=False``. On a machine without a proxy this is a no-op:
``proxy=None`` behaves like a direct connection.

TLS verification uses the system default SSL context (not certifi): sandbox
egress proxies that terminate TLS with a locally-trusted CA work, and
ordinary machines keep normal system-store verification.
"""

from __future__ import annotations

import os
import ssl
from urllib.parse import quote

import httpx

_PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")
_CONTEXT: ssl.SSLContext | None = None


def _default_context() -> ssl.SSLContext:
    global _CONTEXT
    if _CONTEXT is None:
        _CONTEXT = ssl.create_default_context()
    return _CONTEXT


def sanitized_proxy_url(raw: str | None) -> str | None:
    """Percent-encode proxy userinfo; return None when unusable.

    Parsed by hand (not urlsplit): urlsplit rejects a ``]`` inside the
    userinfo, which is exactly the case this function must survive.
    """
    if not raw:
        return None
    scheme, sep, rest = raw.partition("://")
    if not sep or scheme.lower() not in ("http", "https"):
        return None
    authority = rest.split("/", 1)[0]
    if not authority:
        return None
    if "@" in authority:
        userinfo, _, hostport = authority.rpartition("@")
        if ":" in userinfo:
            user, _, password = userinfo.partition(":")
            userinfo = quote(user, safe="") + ":" + quote(password, safe="")
        else:
            userinfo = quote(userinfo, safe="")
        netloc = userinfo + "@" + hostport
    else:
        netloc = authority
    hostport = netloc.rsplit("@", 1)[-1]
    if ":" in hostport:
        _, _, port = hostport.rpartition(":")
        if not port.isdigit():
            return None
    return f"{scheme.lower()}://{netloc}"


def proxy_from_env() -> str | None:
    """First usable proxy URL from the environment, or None."""
    for name in _PROXY_VARS:
        url = sanitized_proxy_url(os.environ.get(name))
        if url is None:
            continue
        try:
            httpx.URL(url)  # validate httpx can parse it
        except Exception:
            continue
        return url
    return None


def make_client(**kwargs) -> httpx.Client:
    """httpx.Client honouring the (sanitized) proxy env, if any."""
    kwargs.setdefault("verify", _default_context())
    return httpx.Client(proxy=proxy_from_env(), trust_env=False, **kwargs)


def post(url: str, **kwargs) -> httpx.Response:
    """One-shot POST via a managed client (same exceptions as httpx.post)."""
    timeout = kwargs.pop("timeout", 60)
    with make_client(timeout=timeout) as client:
        return client.post(url, **kwargs)
