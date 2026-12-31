"""The token endpoint's attempt limit.

Each POST /oauth/token counts against two buckets in Django's default cache,
per fixed window of ``MCP_OAUTH_TOKEN_RATE_WINDOW`` seconds:

- the ``client_id`` the request names (``MCP_OAUTH_TOKEN_RATE_LIMIT``), so a
  client's secret can't be guessed from many addresses; and
- the client's address (``MCP_OAUTH_TOKEN_IP_RATE_LIMIT``), so one address
  can't spray guesses across many clients.

The two cover for each other: a forged address can't reset a client's count,
and naming fresh client_ids doesn't reset an address's. The address comes
from ``MCP_OAUTH_CLIENT_IP_HEADER`` when that is set and parses as an IP,
otherwise from ``REMOTE_ADDR``; how far it can be trusted depends on the
proxy in front, which is why the client_id bucket doesn't use it.

Counts are approximate: ``cache.incr`` is atomic on Redis and Memcached but
not on Django's DatabaseCache or LocMemCache, where concurrent requests can
read the same count. A throttle tolerates that; an exact quota would not.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import time
from urllib.parse import unquote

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
    """The client_id a token request names: HTTP Basic (RFC 6749 §2.3.1,
    form-encoded) or the ``client_id`` form field. Unauthenticated here --
    only used to pick a bucket and for the log."""
    auth = request.META.get("HTTP_AUTHORIZATION", "")
    scheme, _, value = auth.partition(" ")
    if scheme.lower() == "basic" and value:
        try:
            decoded = base64.b64decode(value.strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            decoded = ""
        client_id, sep, _ = decoded.partition(":")
        if sep:
            return unquote(client_id)
    return request.POST.get("client_id", "")


def _bucket(kind: str, value: str, window: int) -> str:
    digest = hashlib.sha256(value.encode()).hexdigest()[:32]
    return f"mcp_oauth:token:{kind}:{digest}:{int(time.time()) // window}"


def _over(kind: str, value: str, limit: int, window: int) -> bool:
    if not limit or not value:
        return False
    key = _bucket(kind, value, window)
    if cache.add(key, 1, window * 2):
        return 1 > limit
    try:
        count = cache.incr(key)
    except ValueError:
        # Expired between add and incr: this request opens the window.
        cache.add(key, 1, window * 2)
        count = 1
    return count > limit


def refuse(request) -> bool:
    """Count this request; True when either of its buckets is over limit."""
    window = conf.token_rate_window()
    over_client = _over("client", named_client_id(request), conf.token_rate_limit(), window)
    over_ip = _over("ip", client_address(request), conf.token_ip_rate_limit(), window)
    return over_client or over_ip
