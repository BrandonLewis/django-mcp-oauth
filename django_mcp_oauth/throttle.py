"""The token endpoint's attempt limit.

Two buckets in Django's default cache, per fixed window of
``MCP_OAUTH_TOKEN_RATE_WINDOW`` seconds:

- the ``client_id`` a request names (``MCP_OAUTH_TOKEN_RATE_LIMIT``) counts
  **failed** client authentications only, so a client's secret can't be
  guessed from many addresses. Successes don't count: client ids aren't
  secret, and counting good requests would let anyone who knows one keep it
  at 429. Failures still can, for a window at a time; that is the price of a
  per-client limit.
- the client's address (``MCP_OAUTH_TOKEN_IP_RATE_LIMIT``) counts every
  request, so one address can't spray guesses across many clients.

The two cover for each other: a forged address can't reset a client's count,
and naming fresh client_ids doesn't reset an address's. The address comes
from ``MCP_OAUTH_CLIENT_IP_HEADER`` when that is set and parses as an IP,
otherwise from ``REMOTE_ADDR``; how far it can be trusted depends on the
proxy in front, which is why the client_id bucket doesn't use it. The
client_id is read the way Authlib reads it, so a header Authlib accepts
can't name no client here.

Counts are approximate: ``cache.incr`` is atomic on Redis and Memcached but
not on Django's DatabaseCache or LocMemCache, where concurrent requests can
read the same count. A throttle tolerates that; an exact quota would not.
"""

from __future__ import annotations

import hashlib
import ipaddress
import time

from authlib.oauth2.rfc6749.util import extract_basic_authorization
from django.core.cache import cache

from django_mcp_oauth import conf


def client_address(request) -> str:
    """The address the per-address bucket keys on."""
    header = conf.client_ip_header()
    if header:
        try:
            return str(ipaddress.ip_address(request.META.get(header, "").strip()))
        except ValueError:
            pass
    return request.META.get("REMOTE_ADDR") or "unknown"


def named_client_id(request) -> str:
    """The client_id a token request names: HTTP Basic, decoded as Authlib
    decodes it, else the ``client_id`` form field. Unauthenticated here --
    only used to pick a bucket and for the log."""
    client_id, _ = extract_basic_authorization(request.headers)
    return client_id or request.POST.get("client_id", "")


def retry_after() -> int:
    """Seconds left in the current window."""
    window = conf.token_rate_window()
    return max(1, window - int(time.time()) % window)


def _bucket(kind: str, value: str, window: int) -> str:
    digest = hashlib.sha256(value.encode()).hexdigest()[:32]
    return f"mcp_oauth:token:{kind}:{digest}:{int(time.time()) // window}"


def _count(kind: str, value: str, window: int) -> int:
    key = _bucket(kind, value, window)
    if cache.add(key, 1, window * 2):
        return 1
    try:
        return cache.incr(key)
    except ValueError:
        # Expired between add and incr: this request opens the window.
        cache.add(key, 1, window * 2)
        return 1


def refuse(request) -> bool:
    """True when this request is over a limit: its address's count (this
    request included) or its client_id's failures so far."""
    window = conf.token_rate_window()
    limit = conf.token_ip_rate_limit()
    over_ip = bool(limit) and _count("ip", client_address(request), window) > limit
    limit = conf.token_rate_limit()
    client_id = named_client_id(request)
    over_client = bool(limit and client_id) and cache.get(_bucket("client", client_id, window), 0) >= limit
    return over_ip or over_client


def record_failure(request) -> None:
    """Count a failed client authentication against the client_id named."""
    client_id = named_client_id(request)
    if conf.token_rate_limit() and client_id:
        _count("client", client_id, conf.token_rate_window())
