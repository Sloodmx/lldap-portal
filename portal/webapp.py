"""Flask application object, proxy handling and session cookie interface."""

import ipaddress
import os

from flask import Flask, request
from flask_babel import Babel
from i18n import get_lang
from flask.sessions import SecureCookieSessionInterface
from werkzeug.middleware.proxy_fix import ProxyFix

from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

os.umask(0o077)

# Import name and root path of the former single-file app.py: keeps the
# templates/ and static/ folders and the "app" name unchanged.
app = Flask("app", root_path=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
babel = Babel(app, locale_selector=get_lang)


def _asset_url(rel_path: str) -> str:
    """Return /static/<rel_path> with an mtime ?v= query string for cache busting."""
    clean = rel_path.lstrip("/")
    full = os.path.join(app.root_path, "static", clean)
    try:
        ver = int(os.path.getmtime(full))
    except OSError:
        return f"/static/{clean}"
    return f"/static/{clean}?v={ver}"


@app.context_processor
def _inject_ui():
    return {"lang": get_lang(), "logo_url": _conf.LOGO_URL, "asset_url": _asset_url}


_proxy_fix = ProxyFix(app.wsgi_app, x_for=0, x_proto=1, x_host=1)


class _TrustedProxyFix:
    def __init__(self, inner, fixed):
        self._inner = inner
        self._fixed = fixed

    def __call__(self, environ, start_response):
        remote = (environ.get("REMOTE_ADDR") or "").strip()
        try:
            addr = ipaddress.ip_address(remote)
            mapped = getattr(addr, "ipv4_mapped", None)
            if mapped is not None:
                addr = mapped
        except ValueError:
            addr = None
        if addr is not None and any(addr in net for net in _conf.TRUSTED_PROXY_NETS):
            return self._fixed(environ, start_response)
        return self._inner(environ, start_response)


app.wsgi_app = _TrustedProxyFix(app.wsgi_app, _proxy_fix)

app.config.update(
    # The admin settings form submits every field of every tab at once; with 20
    # roles and two 2000-character email bodies (accents URL-encoded), 16 KiB was
    # too small.  Keep a bounded limit well above the worst legitimate payload.
    MAX_CONTENT_LENGTH=128 * 1024,
    RATELIMIT_HEADERS_ENABLED=True,
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=3600,
    SESSION_REFRESH_EACH_REQUEST=False,
)


class _RequestAwareSessionInterface(SecureCookieSessionInterface):
    def get_cookie_secure(self, app):
        if request.is_secure:
            return True
        if _conf._APP_SCHEME == "https":
            # On direct plain-HTTP LAN access to /admin (not the configured
            # public host), omit Secure so browsers send the session cookie
            # back instead of looping on /admin/login.
            is_admin = request.path == "/admin" or request.path.startswith("/admin/")
            pub_host = (_conf._APP_NETLOC or "").lower()
            if is_admin and pub_host and (request.host or "").lower() != pub_host:
                return False
            return True
        return False


app.session_interface = _RequestAwareSessionInterface()
