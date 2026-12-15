"""Request security: CSP, hashing, client IP, origin checks, admin auth, rate limiter."""

import hashlib
import hmac
import ipaddress
import time
from urllib.parse import urlparse

from flask import abort, request, session
from flask_limiter import Limiter

from portal.webapp import app
from portal.settings import ADMIN_ALLOWED_NETS
from portal.auditlog import audit
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

def _csp(turnstile: bool, admin: bool = False) -> str:
    img = "'self'"
    for url in (_conf.LOGO_URL, _conf.FAVICON_URL, _conf.BACKGROUND_URL):
        parsed = urlparse(url) if url else None
        if parsed and parsed.scheme in ("http", "https") and parsed.netloc:
            origin = f"{parsed.scheme}://{parsed.netloc}"
            if origin not in img:
                img += f" {origin}"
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


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _code_hash(code: str) -> str:
    return hmac.new(app.secret_key.encode(), code.encode(), hashlib.sha256).hexdigest()


def _is_trusted_hop(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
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
    return any(ip in net for net in CLOUDFLARE_NETS)


def _network_client_ip() -> str:
    """Client IP from the TCP peer and trusted X-Forwarded-For hops only.

    Unlike get_client_ip(), CF-Connecting-IP is never honoured here: it is a request
    header that anyone able to reach the proxy from a Cloudflare address can set, so
    it must not decide who reaches the admin area.
    """
    remote = request.remote_addr or "0.0.0.0"  # nosec B104 - placeholder address, not a bind
    if not _is_trusted_hop(remote):
        return remote
    for hop in reversed([h.strip() for h in (request.headers.get("X-Forwarded-For") or "").split(",")
                         if h.strip()]):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            break
        if not _is_trusted_hop(hop):
            return hop
    return remote


def get_client_ip() -> str:
    remote = request.remote_addr or "0.0.0.0"  # nosec B104 - placeholder address, not a bind
    if not _is_trusted_hop(remote):
        return remote
    hops = [h.strip() for h in (request.headers.get("X-Forwarded-For") or "").split(",")
            if h.strip()]
    client = None
    for hop in reversed(hops):
        try:
            ip = ipaddress.ip_address(hop)
        except ValueError:
            break
        if not _is_trusted_hop(hop):
            client = ip
            break
    if client is None:
        return remote
    if _is_cloudflare(client):
        try:
            return str(ipaddress.ip_address(
                (request.headers.get("CF-Connecting-IP") or "").strip()))
        except ValueError:
            pass
    return str(client)


limiter = Limiter(
    get_client_ip,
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
        ip = ipaddress.ip_address(_network_client_ip())
    except ValueError:
        return False
    return any(ip in net for net in ADMIN_ALLOWED_NETS)


def _pw_fingerprint() -> str:
    return _hash(_conf.ADMIN_PASSWORD_HASH or "")[:24]


def _is_admin() -> bool:
    return (bool(session.get("admin"))
            and session.get("pw") == _pw_fingerprint()
            and session.get("epoch") == _conf.SESSION_EPOCH)


def _open_admin_session(username: str):
    session.clear()
    session.permanent = True
    session["admin"] = True
    session["admin_user"] = username
    session["pw"] = _pw_fingerprint()
    session["epoch"] = _conf.SESSION_EPOCH
    session["since"] = int(time.time())
    session["ip"] = get_client_ip()


@app.before_request
def _restrict_admin():
    if request.path == "/admin" or request.path.startswith("/admin/"):
        if not _admin_ip_ok():
            audit("admin_access", "ip_denied", get_client_ip(), path=request.path)
            abort(404)
