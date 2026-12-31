"""Cloudflare Turnstile verification."""

import ipaddress
import json
import re
import threading
import time
import urllib.request
from urllib.parse import urlparse, urlencode

from flask import g, request

from i18n import N_

from portal.auditlog import audit
from portal.security import _hash
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
TURNSTILE_SITE_KEY_RE = re.compile(r"[0-9A-Za-z_-]{8,100}")
TURNSTILE_TOKEN_MAX = 2048
TURNSTILE_ERROR = N_("Anti-bot check failed. Reload the page and try again.")


def turnstile_enabled() -> bool:
    if not (_conf.TURNSTILE_SITE_KEY and _conf.TURNSTILE_SECRET_KEY):
        return False
    try:
        return bool(urlparse(_conf.APP_URL).hostname) if _conf.APP_URL else False
    except ValueError:
        return False


def turnstile_context() -> dict:
    if not turnstile_enabled():
        return {}
    g.turnstile = True
    return {"turnstile_site_key": _conf.TURNSTILE_SITE_KEY}


# Tokens Cloudflare already accepted, so that the same form delivered twice
# (browser or proxy retry, back/forward cache) is not refused as a duplicate.
# Bound to the client IP and kept no longer than a token is valid.
TURNSTILE_TOKEN_TTL = 10  # only absorbs an accidental double submit
_turnstile_seen: dict[str, tuple[str, float]] = {}
_turnstile_seen_lock = threading.Lock()


def _turnstile_seen_ok(token: str, ip: str) -> bool:
    now = time.monotonic()
    with _turnstile_seen_lock:
        for k in [k for k, (_, exp) in _turnstile_seen.items() if exp <= now]:
            del _turnstile_seen[k]
        entry = _turnstile_seen.pop(_hash(token), None)  # one extra use at most
    return entry is not None and entry[0] == ip


def _turnstile_remember(token: str, ip: str):
    with _turnstile_seen_lock:
        _turnstile_seen[_hash(token)] = (ip, time.monotonic() + TURNSTILE_TOKEN_TTL)


def turnstile_ok(ip: str, action: str = None) -> bool:
    if not turnstile_enabled():
        return True
    token = request.form.get("cf-turnstile-response", "")
    if not token or len(token) > TURNSTILE_TOKEN_MAX:
        audit("turnstile", "missing_token", ip)
        return False
    if _turnstile_seen_ok(token, ip):
        audit("turnstile", "reused", ip)
        return True
    fields = {"secret": _conf.TURNSTILE_SECRET_KEY, "response": token}
    try:
        ipaddress.ip_address(ip)
        fields["remoteip"] = ip
    except ValueError:
        pass
    req = urllib.request.Request(
        TURNSTILE_VERIFY_URL, data=urlencode(fields).encode(), method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        # Fixed HTTPS Cloudflare endpoint.
        with urllib.request.urlopen(req, timeout=5) as r:  # nosec B310
            result = json.loads(r.read(65536).decode("utf-8"))
    except Exception as e:
        audit("turnstile", "unreachable", ip, error=type(e).__name__)
        return False
    if not isinstance(result, dict):
        audit("turnstile", "rejected", ip, codes="invalid_response")
        return False
    if result.get("success") is True:
        host = urlparse(_conf.APP_URL).hostname if _conf.APP_URL else None
        answer_host = result.get("hostname")
        if (not host or not isinstance(answer_host, str)
                or answer_host.lower() != host.lower()):
            audit("turnstile", "rejected", ip, codes="hostname-mismatch")
            return False
        if action is not None:
            answer_action = result.get("action")
            if answer_action is not None and answer_action != action:
                audit("turnstile", "rejected", ip, codes="action-mismatch")
                return False
        _turnstile_remember(token, ip)
        return True
    codes = ",".join(str(c) for c in (result.get("error-codes") or [])[:5])
    audit("turnstile", "rejected", ip, codes=codes)
    return False
