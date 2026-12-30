"""Request security: CSP, hashing, client IP, origin checks, admin auth, rate limiter."""

import hashlib
import hmac
import ipaddress
import re
import secrets
import threading
import time
from urllib.parse import urlparse

from flask import abort, request, session
from flask_limiter import Limiter

from portal.webapp import app
from portal.settings import ADMIN_ALLOWED_NETS
from portal.auditlog import audit
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

CSP_HOST_RE = re.compile(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?")


def _csp(turnstile: bool, admin: bool = False) -> str:
    img = "'self'"
    if _conf.LOGO_URL:
        parsed = urlparse(_conf.LOGO_URL)
        if parsed.scheme in ("http", "https") and CSP_HOST_RE.fullmatch(parsed.netloc):
            img += f" {parsed.scheme}://{parsed.netloc}"
    if turnstile and not admin:
        extra = ("script-src 'self' https://challenges.cloudflare.com; "
                 "frame-src https://challenges.cloudflare.com; ")
    else:
        extra = "script-src 'self'; "
    return ("default-src 'none'; " + extra +
            "style-src 'self'; "
            "font-src 'self'; "
            f"img-src {img}; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


def safe_path(path: str) -> str:
    """Request path for the logs, without the secret of a reset or invite link."""
    for prefix in ("/reset/", "/invite/"):
        if path.startswith(prefix):
            return prefix + "***"
    return path


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _code_hash(code: str) -> str:
    return hmac.new(app.secret_key.encode(), code.encode(), hashlib.sha256).hexdigest()


def _parse_ip(value):
    """Parse an IP address, normalizing IPv4-mapped IPv6 to IPv4."""
    ip = ipaddress.ip_address(value)
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped is not None else ip


def _is_trusted_hop(addr: str) -> bool:
    try:
        ip = _parse_ip(addr)
    except ValueError:
        return False
    return any(ip in net for net in _conf.TRUSTED_PROXY_NETS)


# Published Cloudflare edge ranges (https://www.cloudflare.com/ips/).
# CF-Connecting-IP is only honoured when the request really came through one
# of them; otherwise anyone reaching the reverse proxy directly could forge it.
CLOUDFLARE_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)]


def _is_cloudflare(ip) -> bool:
    if isinstance(ip, str):
        try:
            ip = _parse_ip(ip)
        except ValueError:
            return False
    return any(ip in net for net in CLOUDFLARE_NETS)


def _network_client_ip() -> str:
    """Client IP from the TCP peer and trusted X-Forwarded-For hops only.

    Unlike get_client_ip(), CF-Connecting-IP is never honoured here: it is a request
    header that anyone able to reach the proxy from a Cloudflare address can set, so
    it must not decide who reaches the admin area. An X-Forwarded-For entry that is
    not an IP address gives "" (refused): falling back to the proxy's own, usually
    private, address would open the admin area to everyone behind that proxy.
    """
    # Placeholder only when REMOTE_ADDR is absent; never used to bind.
    remote = request.remote_addr or "0.0.0.0"  # nosec B104
    if not _is_trusted_hop(remote):
        try:
            return str(_parse_ip(remote))
        except ValueError:
            return remote
    for hop in reversed([h.strip() for h in (request.headers.get("X-Forwarded-For") or "").split(",")
                         if h.strip()]):
        try:
            ip = _parse_ip(hop)
        except ValueError:
            return ""
        if not _is_trusted_hop(hop):
            return str(ip)
    try:
        return str(_parse_ip(remote))
    except ValueError:
        return remote


def get_client_ip() -> str:
    # Placeholder only when REMOTE_ADDR is absent; never used to bind.
    remote = request.remote_addr or "0.0.0.0"  # nosec B104
    if not _is_trusted_hop(remote):
        try:
            return str(_parse_ip(remote))
        except ValueError:
            return remote
    hops = [h.strip() for h in (request.headers.get("X-Forwarded-For") or "").split(",")
            if h.strip()]
    client = None
    for hop in reversed(hops):
        try:
            ip = _parse_ip(hop)
        except ValueError:
            break
        if not _is_trusted_hop(hop):
            client = ip
            break
    if client is None:
        try:
            return str(_parse_ip(remote))
        except ValueError:
            return remote
    if _is_cloudflare(client):
        try:
            return str(_parse_ip((request.headers.get("CF-Connecting-IP") or "").strip()))
        except ValueError:
            pass
    return str(client)


def _rate_limit_key() -> str:
    """Client IP, grouped by /64 for IPv6: a single client usually owns a whole /64
    and could otherwise get a fresh quota with every address in it."""
    client = get_client_ip()
    try:
        ip = ipaddress.ip_address(client)
    except ValueError:
        return client
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((int(ip), 64), strict=False))
    return client


limiter = Limiter(
    _rate_limit_key,
    app=app,
    default_limits=[],
    storage_uri="memory://",
)


def _request_hosts() -> set:
    hosts = set()
    host = (request.host or "").strip().lower()
    if host:
        hosts.add(host)
    if _conf._APP_NETLOC:
        hosts.add(_conf._APP_NETLOC.strip().lower())
    return hosts


def _is_same_origin(source: str) -> bool:
    try:
        parsed = urlparse(source)
    except ValueError:
        return False
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False
    request_scheme = (request.scheme or "http").lower()
    if scheme != request_scheme:
        return False
    netloc = (parsed.netloc or "").strip().lower()
    return bool(netloc) and netloc in _request_hosts()


def _origin_ok() -> bool:
    source = (request.headers.get("Origin")
              or request.headers.get("Referer") or "").strip()
    if not source:
        # Browsers always send Origin on POST; only tolerate its absence on
        # public forms (non-browser clients), never on the admin area.
        return not request.path.startswith("/admin")
    return _is_same_origin(source)


def _admin_ip_ok() -> bool:
    forwarded = request.headers.get("X-Forwarded-For") or request.headers.get("CF-Connecting-IP")
    if forwarded and not _is_trusted_hop(request.remote_addr or ""):
        return False
    try:
        ip = _parse_ip(_network_client_ip())
    except ValueError:
        return False
    return any(ip in net for net in ADMIN_ALLOWED_NETS)


def _admin_open_to_all() -> bool:
    """True when the administrator chose to leave the filtering of /admin to a proxy.

    Never before an administrator exists: anyone could claim the setup form.
    """
    return _conf.ADMIN_PUBLIC and bool(_conf.ADMIN_PASSWORD_HASH)


def _pw_fingerprint() -> str:
    return _hash(_conf.ADMIN_PASSWORD_HASH or "")[:24]


# Sessions closed with "Log out". The cookie itself is self-contained, so without this
# a copy of it would keep working until it expires.
_closed_sessions: dict = {}  # session id -> monotonic time after which the cookie is expired anyway
_closed_sessions_lock = threading.Lock()


def _close_admin_session():
    sid = session.get("sid")
    if _is_admin():
        now = time.monotonic()
        with _closed_sessions_lock:
            for k in [k for k, until in _closed_sessions.items() if until <= now]:
                del _closed_sessions[k]
            _closed_sessions[sid] = now + app.permanent_session_lifetime.total_seconds() + 60
    session.clear()


def _is_admin() -> bool:
    sid = session.get("sid")
    return (bool(session.get("admin"))
            and bool(sid) and sid not in _closed_sessions
            and session.get("pw") == _pw_fingerprint()
            and session.get("epoch") == _conf.SESSION_EPOCH)


def _open_admin_session(username: str):
    session.clear()
    session.permanent = True
    session["admin"] = True
    session["sid"] = secrets.token_urlsafe(16)
    session["admin_user"] = username
    session["pw"] = _pw_fingerprint()
    session["epoch"] = _conf.SESSION_EPOCH
    session["since"] = int(time.time())
    session["ip"] = get_client_ip()


_DENIED_AUDIT_LOCK = threading.Lock()
_denied_audit: dict = {}


def _should_audit_denied(ip: str) -> bool:
    """Bound denied-admin audit writes (at most 10 per IP per minute)."""
    now = time.monotonic()
    with _DENIED_AUDIT_LOCK:
        if len(_denied_audit) > 1000:
            for key in list(_denied_audit):
                if not _denied_audit[key] or now - _denied_audit[key][-1] > 60:
                    del _denied_audit[key]
        recent = [t for t in _denied_audit.get(ip, []) if now - t < 60]
        if len(recent) >= 10:
            _denied_audit[ip] = recent
            return False
        recent.append(now)
        _denied_audit[ip] = recent
        return True


@app.before_request
def _restrict_admin():
    if request.path == "/admin" or request.path.startswith("/admin/"):
        if not _admin_open_to_all() and not _admin_ip_ok():
            client_ip = get_client_ip()
            if _should_audit_denied(client_ip):
                audit("admin_access", "ip_denied", client_ip, path=safe_path(request.path))
            abort(404)
