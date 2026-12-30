"""Response headers, error handlers, index and health check."""

import logging
import os
import threading
import time

from flask import abort, g, make_response, redirect, render_template, request, url_for
from flask_babel import gettext as _

from portal.webapp import app
from portal.settings import DataDirError, _data_dir_writable
from portal.auditlog import audit
from portal.security import _admin_ip_ok, _csp, get_client_ip, safe_path
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    is_admin_path = request.path == "/admin" or request.path.startswith("/admin/")
    # Never leak /reset/<token> or /invite/<code> paths through Referer headers
    # to static assets, reverse proxies or CDN access logs. Use strict-origin
    # on public token routes (strips paths, never downgrades https->http, and
    # avoids browsers sending "Origin: null" on form POSTs as no-referrer does).
    # On /admin (no secret tokens in URLs), use same-origin.
    resp.headers.setdefault("Referrer-Policy", "same-origin" if is_admin_path else "strict-origin")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    pub_host = (_conf._APP_NETLOC or "").lower()
    is_lan_http_admin = (
        is_admin_path
        and not request.is_secure
        and pub_host
        and (request.host or "").lower() != pub_host
    )
    if request.is_secure or (_conf._APP_SCHEME == "https" and not is_lan_http_admin):
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    resp.headers.setdefault(
        "Content-Security-Policy",
        _csp(bool(g.get("turnstile")), admin=is_admin_path))
    if request.path.startswith(("/invite/", "/verify", "/admin", "/reset/",
                                "/password-reset")):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def _log_exception(exc_info):
    # Flask's default message contains the full path, so a crash on /reset/<token>
    # would write a working link to the container logs.
    app.logger.error("Exception on %s [%s]", safe_path(request.path), request.method,
                     exc_info=exc_info)


app.log_exception = _log_exception


@app.errorhandler(DataDirError)
def data_dir_handler(e):
    audit("data_dir", "error", get_client_ip(), path=safe_path(request.path))
    logging.getLogger("app").error("data folder: %s", e)
    admin_ctx = request.path.startswith("/admin")
    body = render_template(
        "invite.html", app_name=_conf.APP_NAME, state="invalid",
        error=str(e) if admin_ctx else _("Service temporarily unavailable. Try again later."),
        title=_("Settings not saved") if admin_ctx else _("Service unavailable"),
        show_config_hint=admin_ctx,
        uid=os.environ.get("APP_UID", "1000"), gid=os.environ.get("APP_GID", "1000"))
    resp = make_response(body, 500)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(429)
def ratelimit_handler(e):
    audit("rate_limited", "rate_limited", get_client_ip(), path=safe_path(request.path))
    return _("Too many attempts. Try again later."), 429


@app.route("/")
def index():
    if not request.is_secure and _admin_ip_ok():
        return redirect(url_for("admin_home"))
    if _conf.PASSWORD_RESET_ENABLED:
        return redirect(url_for("forgot_password"))
    if _conf.LOGIN_URL:
        return redirect(_conf.LOGIN_URL)
    abort(404)


_health_lock = threading.Lock()
_health_cache = (0.0, False)


def _health_writable() -> bool:
    global _health_cache
    now = time.monotonic()
    with _health_lock:
        at, ok = _health_cache
        if now - at < 2.0:
            return ok
    ok = _data_dir_writable()
    with _health_lock:
        _health_cache = (time.monotonic(), ok)
    return ok


@app.route("/healthz")
def healthz():
    if not _health_writable():
        return {"status": "error"}, 503
    return {"status": "ok"}
