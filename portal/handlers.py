"""Response headers, error handlers, index and health check."""

import logging
import os

from flask import g, make_response, redirect, render_template, request, url_for
from i18n import t

from portal.webapp import app
from portal.settings import DataDirError, _data_dir_writable
from portal.auditlog import audit
from portal.security import _csp, get_client_ip, safe_path
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.is_secure:
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    resp.headers.setdefault(
        "Content-Security-Policy",
        _csp(bool(g.get("turnstile")),
             admin=request.path == "/admin" or request.path.startswith("/admin/")))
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
        error=str(e) if admin_ctx else t("Service temporarily unavailable. Try again later."),
        title=t("Settings not saved") if admin_ctx else t("Service unavailable"),
        show_config_hint=admin_ctx,
        uid=os.environ.get("APP_UID", "1000"), gid=os.environ.get("APP_GID", "1000"))
    resp = make_response(body, 500)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(429)
def ratelimit_handler(e):
    audit("rate_limited", "rate_limited", get_client_ip(), path=safe_path(request.path))
    return t("Too many attempts. Try again later."), 429


@app.route("/")
def index():
    return redirect(url_for("forgot_password"))


@app.route("/healthz")
def healthz():
    if not _data_dir_writable():
        return {"status": "error"}, 503
    return {"status": "ok"}
