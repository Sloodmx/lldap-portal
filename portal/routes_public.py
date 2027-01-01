"""Public routes: invite signup, email verification and password reset."""

import logging
import math
import secrets
import threading
import time

from flask import abort, make_response, redirect, render_template, request, url_for
from flask_babel import force_locale, gettext as _

from portal.webapp import app
from portal.settings import DataDirError, _cookie_secure
from portal.constants import (
    CODE_RE, CODE_RESEND_SECONDS, CONFLICT_MSG, CONTROL_CHARS_RE, INVITE_CODE_RE,
    MIN_PASSWORD_LEN, SIGNUP_COOKIE, SIGNUP_TTL)
from portal.auditlog import audit
from portal.security import _hash, _origin_ok, get_client_ip, limiter
from portal.storage import (
    _signups, _signups_lock, address_locked, address_send_allowed,
    address_send_available, check_code, code_resend_wait, commit_new_code,
    create_account_from_signup, find_invite_by_code, finish_signup, get_signup,
    record_account, record_address_failure, refund_address_send,
    release_code_send, reserve_code_send, start_signup)
from portal import tasks
from portal.directory import ldap_user_exists, set_ldap_password
from portal.mail import _smtp_error_detail, send_code_email, send_welcome_email
from portal.validation import _reset_password_problem, _signup_problem, mask_email
from portal.turnstile import TURNSTILE_ERROR, turnstile_context, turnstile_ok
from portal.reset import (
    MAX_IDENTIFIER_LEN, RESET_PUBLIC_ERROR, RESET_TOKEN_RE, _forgot_page,
    _notify_password_changed, _process_reset, _reset_page, _token_ref, begin_reset,
    finish_reset, forget_resets, peek_reset, reset_problem, validate_reset_account)
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

def _new_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _group_uuids(apps: list) -> list:
    """Group UUIDs behind an invitation, whose entries are UUIDs or older role keys."""
    out = []
    groups = None
    for a in apps:
        role = _conf.APP_GROUPS.get(a)
        if role is None:
            out.append((a or "").strip().lower())
            continue
        if groups is None:
            from portal.directory import lldap_list_groups
            try:
                groups = lldap_list_groups()
            except Exception:
                groups = []
        ref = (role["group"] or "").strip().lower()
        out.extend(g["uuid"] for g in groups
                   if g["uuid"] and ref in (g["uuid"], g["name"].lower(), str(g["id"])))
    return out


def _service_links(apps: list) -> list:
    """Links of the granted groups, or the general service link when they have none."""
    from portal.storage import all_group_meta
    from portal.stub_groups import expand_group_refs
    real_apps, _stub_ids = expand_group_refs(apps)
    try:
        meta = all_group_meta()
    except DataDirError as e:
        logging.getLogger("app").warning("group metadata unavailable: %s", e)
        meta = {}
    seen = set()
    out = []
    for key in _group_uuids(real_apps) if meta else []:
        for link in (meta.get(key) or {}).get("links") or []:
            url = link["url"]
            if url in seen or not url.startswith("https://"):
                continue
            seen.add(url)
            entry = {"label": link["label"], "url": url}
            info_url = (link.get("info_url") or "").strip()
            if info_url.startswith("https://"):
                entry["info_url"] = info_url
            out.append(entry)
    if not out and _conf.SERVICE_URL:
        out.append({"label": _conf.SERVICE_LABEL, "url": _conf.SERVICE_URL})
    return out


def _service_entries(apps: list) -> list:
    """All granted services/groups in one flat list (with optional url and info_url)."""
    from portal.storage import all_group_meta
    from portal.stub_groups import expand_group_refs
    real_apps, _stub_ids = expand_group_refs(apps)
    try:
        meta = all_group_meta()
    except DataDirError as e:
        logging.getLogger("app").warning("group metadata unavailable: %s", e)
        meta = {}
    keys = _group_uuids(real_apps)
    lldap_names = None
    seen_urls = set()
    seen_labels = set()
    out = []
    for key in keys:
        gmeta = meta.get(key) or {}
        glinks = [
            l for l in (gmeta.get("links") or [])
            if (l.get("url") or "").startswith("https://")
        ]
        if glinks:
            for link in glinks:
                url = link["url"]
                if url in seen_urls:
                    continue
                seen_urls.add(url)
                label = (link.get("label") or "").strip()
                info_url = (link.get("info_url") or "").strip()
                if not info_url.startswith("https://"):
                    info_url = ""
                if label:
                    seen_labels.add(label.lower())
                out.append({"label": label, "url": url, "info_url": info_url})
        else:
            label = (gmeta.get("label") or "").strip()
            if not label:
                if lldap_names is None:
                    from portal.storage import read_groups_snapshot
                    try:
                        snap = read_groups_snapshot() or {}
                    except DataDirError:
                        snap = {}
                    lldap_names = {
                        str(gu).strip().lower(): str((entry or {}).get("name") or "").strip()
                        for gu, entry in snap.items()
                        if isinstance(entry, dict)
                    }
                label = lldap_names.get(key, "")
            if label and label.lower() not in seen_labels:
                seen_labels.add(label.lower())
                out.append({"label": label, "url": "", "info_url": ""})
    if not out and _conf.SERVICE_URL:
        out.append({"label": _conf.SERVICE_LABEL, "url": _conf.SERVICE_URL, "info_url": ""})
    return out


def _service_preview(apps: list) -> list:
    """Service labels and optional public 'Learn more' URLs (never private URLs)."""
    items = []
    seen = set()
    for entry in _service_entries(apps):
        label = (entry.get("label") or "").strip()
        if not label:
            continue
        info_url = (entry.get("info_url") or "").strip()
        if not info_url.startswith("https://"):
            info_url = ""
        key = (label.lower(), info_url)
        if key in seen:
            continue
        seen.add(key)
        items.append({"label": label, "info_url": info_url})
    return items


def _send_welcome_safe(email: str, username: str, service_links: list,
                       login_url: str, lang: str = None):
    try:
        send_welcome_email(email, username, service_links,
                           login_url=login_url, lang=lang)
    except Exception as e:
        logging.getLogger("app").warning("welcome email failed for %s: %s", username, e)


def _set_signup_cookie(resp, token: str):
    resp.set_cookie(SIGNUP_COOKIE, token, max_age=SIGNUP_TTL,
                    secure=_cookie_secure() or request.is_secure,
                    httponly=True, samesite="Strict", path="/")


def _invite_page(state: str, status: int = 200, **ctx):
    return make_response(render_template("invite.html", app_name=_conf.APP_NAME,
                                         state=state, login_url=_conf.LOGIN_URL, **ctx),
                         status)


def _invalid_signup_page(status: int = 410):
    resp = _invite_page("invalid", status)
    resp.delete_cookie(SIGNUP_COOKIE, path="/")
    return resp


def _form_page(code: str, error=None, username="", email="",
               status=200, error_field=None):
    inv = find_invite_by_code(code)
    service_items = _service_preview(inv.get("apps") or []) if inv else []
    return _invite_page("form", status, action=url_for("invite_flow", code=code),
                        error=error, error_field=error_field,
                        username=username, email=email, rules=password_rules(),
                        service_items=service_items,
                        **turnstile_context())


def _verify_page(s: dict, error=None, info=None, status=200):
    wait = max(0, math.ceil(CODE_RESEND_SECONDS - (time.time() - s.get("last_sent", 0))))
    service_items = _service_preview(s.get("apps") or [])
    return _invite_page("verify", status, email=s["email"], masked_email=mask_email(s["email"]),
                        resend_wait=wait, can_restart=bool(s.get("invite_code")),
                        service_items=service_items,
                        error=error, info=info)


def password_rules() -> list:
    """Rules shown live under the password field (kept in sync with password_policy_problem)."""
    return [
        ("length", _("At least %(n)s characters", n=MIN_PASSWORD_LEN)),
        ("upper", _("One uppercase letter")),
        ("digit", _("One digit")),
        ("special", _("One special character (! ? # - …)")),
    ]


@app.route("/password-reset", methods=["GET"])
def forgot_password():
    if not _conf.PASSWORD_RESET_ENABLED:
        abort(404)
    return _forgot_page()


@app.route("/password-reset", methods=["POST"])
@limiter.limit("5 per minute; 10 per hour; 20 per day")
def forgot_password_submit():
    if not _conf.PASSWORD_RESET_ENABLED:
        abort(404)
    ip = get_client_ip()
    if not _origin_ok():
        audit("reset_request", "origin_rejected", ip)
        return _("Origin not allowed."), 403

    # Validate the fields and the configuration BEFORE spending the single-use
    # Turnstile token (same order as the invitation form).
    query_input = (request.form.get("email") or "").strip().lower()
    if not query_input:
        audit("reset_request", "empty_input", ip)
        return _forgot_page(error=_("Email or username is required."), status=400)
    if len(query_input) > MAX_IDENTIFIER_LEN or CONTROL_CHARS_RE.search(query_input):
        audit("reset_request", "invalid_input", ip)
        return _forgot_page(error=_("Email or username is invalid."), status=400)

    problem = reset_problem()
    if problem:
        audit("reset_request", "not_configured", ip, detail=problem)
        return _forgot_page(error=_(RESET_PUBLIC_ERROR), status=503)

    if not turnstile_ok(ip, action="password_reset"):
        return _forgot_page(error=_(TURNSTILE_ERROR), status=400)

    if not tasks.spawn(_process_reset, query_input, ip):
        audit("reset_request", "busy", ip)
    return make_response(render_template(
        "forgot_sent.html", app_name=_conf.APP_NAME, email=query_input, login_url=_conf.LOGIN_URL,
        cooldown_minutes=max(1, math.ceil(_conf.RESET_COOLDOWN / 60)),
        cooldown_seconds=int(_conf.RESET_COOLDOWN)))


@app.route("/reset/<token>", methods=["GET", "POST"])
@limiter.limit("20 per minute; 60 per hour")
def reset_password(token):
    if not _conf.PASSWORD_RESET_ENABLED:
        abort(404)
    ip = get_client_ip()

    if not RESET_TOKEN_RE.fullmatch(token):
        audit("reset_link", "invalid_format", ip)
        return _reset_page("invalid", 400)

    ref = _token_ref(token)

    account = peek_reset(token)
    if request.method == "GET":
        if account is None:
            audit("reset_link", "invalid_token", ip, token=ref)
            return _reset_page("invalid", 410)
        audit("reset_link", "opened", ip, token=ref)
        return _reset_page("form", token=token, account=account)

    if not _origin_ok():
        audit("password_change", "origin_rejected", ip, token=ref)
        return _("Origin not allowed."), 403

    if account is None:
        audit("password_change", "invalid_token", ip, token=ref)
        return _reset_page("invalid", 410)

    password = request.form.get("password", "")
    confirm = request.form.get("confirm", "")
    found = _reset_password_problem(password, confirm)
    if found:
        field, problem = found
        audit("password_change", "invalid_password", ip, token=ref, reason=field)
        return _reset_page("form", 400, token=token, account=account, error=problem,
                           error_field=field)

    entry = begin_reset(token)
    if entry is None:
        audit("password_change", "invalid_token", ip, token=ref)
        return _reset_page("invalid", 410)

    success = False
    try:
        valid, reason = validate_reset_account(entry)
        if not valid:
            finish_reset(token, True)
            audit("password_change", "invalid_token", ip, token=ref,
                  username=entry["uid"], reason=reason)
            return _reset_page("invalid", 410)
        set_ldap_password(entry["dn"], password, _conf.RESET_BIND_DN, _conf.RESET_BIND_PASSWORD)
        success = True
    except Exception as e:
        audit("password_change", "ldap_failed", ip, token=ref,
              username=entry["uid"], error=type(e).__name__)
        return _reset_page(
            "form", 502, token=token, account=entry["uid"],
            error=_("Could not update the password. Try again in a few moments."))
    finally:
        finish_reset(token, success)
    audit("password_change", "password_set", ip, token=ref, username=entry["uid"])
    notified = False
    if _conf.NOTIFY_PASSWORD_CHANGE and entry.get("mail"):
        notified = tasks.spawn(_notify_password_changed, entry["mail"], entry["uid"], ip)
    return _reset_page("done", notified=notified)


@app.route("/invite/<code>", methods=["GET", "POST"])
@limiter.limit("30 per minute; 200 per hour")
def invite_flow(code):
    ip = get_client_ip()

    if not INVITE_CODE_RE.fullmatch(code):
        audit("invite", "invalid_invite", ip, reason="format")
        return _invite_page("invalid", 400)

    if request.method == "POST" and not _origin_ok():
        audit("invite", "origin_rejected", ip)
        return _("Origin not allowed."), 403

    inv = find_invite_by_code(code)
    if inv is None:
        audit("invite", "invalid_invite", ip)
        return _invite_page("invalid", 410)

    if request.method == "GET":
        audit("invite", "opened", ip, invite=inv["id"], name=inv.get("name") or None)
        return _form_page(code)

    username = (request.form.get("username") or "").strip().lower()
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm", "")
    display_name = username

    # Check the fields first: a typo must not use up the anti-bot token.
    found = _signup_problem(username, email, password, confirm)
    if found is not None:
        field, problem, reason = found
        audit("signup", "invalid_form", ip, invite=inv["id"], reason=reason)
        return _form_page(code, error=problem, error_field=field,
                          username=username, email=email, status=400)

    if not turnstile_ok(ip, action="invite"):
        return _form_page(code, error=_(TURNSTILE_ERROR), username=username,
                          email=email, status=400)

    problem = None
    try:
        if ldap_user_exists(username) or ldap_user_exists(email):
            problem = _(CONFLICT_MSG)
            audit("signup", "conflict", ip, invite=inv["id"], username=username)
    except Exception as e:
        audit("signup", "ldap_failed", ip, error=type(e).__name__)
        return _form_page(code,
                          error=_("Service temporarily unavailable. Try again in a few moments."),
                          username=username, email=email, status=502)

    if address_locked(email) or not address_send_available(email):
        audit("signup", "address_limited", ip, invite=inv["id"])
        return _form_page(code,
                          error=_("Too many code requests. Try again later."),
                          username=username, email=email, status=429)
    if not reserve_code_send(inv["id"]):
        audit("signup", "address_limited", ip, invite=inv["id"])
        return _form_page(code,
                          error=_("Too many code requests. Try again later."),
                          username=username, email=email, status=429)
    if not address_send_allowed(email):
        release_code_send(inv["id"])
        audit("signup", "address_limited", ip, invite=inv["id"])
        return _form_page(code,
                          error=_("Too many code requests. Try again later."),
                          username=username, email=email, status=429)

    code_digits = _new_code()
    try:
        send_code_email(email, display_name, code_digits,
                        lang=(inv.get("lang") or None))
    except Exception as e:
        refund_address_send(email)
        release_code_send(inv["id"])
        with force_locale("en"):
            audit_detail = _smtp_error_detail(e)
        audit("signup", "mail_failed", ip, error=type(e).__name__,
              detail=audit_detail)
        return _form_page(code,
                          error=_("Could not send the email. Try again in a few moments."),
                          username=username, email=email, status=502)

    token = start_signup(inv, username, display_name, email, password, code_digits,
                         invite_code=code)
    audit("signup", "code_sent", ip, username=username, invite=inv["id"],
          name=inv.get("name") or None)
    resp = _verify_page(get_signup(token) or {"email": email, "last_sent": time.time()})
    _set_signup_cookie(resp, token)
    return resp


@app.route("/verify", methods=["POST"])
@limiter.limit("30 per minute; 120 per hour")
def verify_code():
    ip = get_client_ip()
    if not _origin_ok():
        audit("signup", "origin_rejected", ip)
        return _("Origin not allowed."), 403

    token = request.cookies.get(SIGNUP_COOKIE, "")
    s = get_signup(token)
    if s is None:
        return _invalid_signup_page()

    digits = (request.form.get("code") or "").strip()
    if not CODE_RE.fullmatch(digits):
        return _verify_page(s, error=_("Enter the 6-digit code."), status=400)

    if address_locked(s["email"]):
        return _verify_page(s, error=_("Too many attempts. Try again later."), status=429)

    result = check_code(token, digits)
    if result == "ok":
        audit("signup", "code_ok", ip, username=s["username"])
        try:
            outcome = create_account_from_signup(s, ip)
        except DataDirError:
            finish_signup(token, False)
            raise
        except Exception as e:
            finish_signup(token, False)
            audit("signup", "ldap_failed", ip, username=s["username"],
                  error=type(e).__name__)
            return _verify_page(
                s, status=502,
                error=_("Could not create the account. Try again in a few moments."),
            )
        if outcome == "exhausted":
            finish_signup(token, True)
            audit("signup", "invite_exhausted", ip, username=s["username"],
                  invite=s["invite_id"])
            return _invalid_signup_page()
        if outcome == "conflict":
            finish_signup(token, True)
            resp = _verify_page(
                s, status=409,
                error=_("An account with this username or email already exists."),
            )
            resp.delete_cookie(SIGNUP_COOKIE, path="/")
            return resp
        if outcome == "failed":
            finish_signup(token, False)
            return _verify_page(
                s, status=502,
                error=_("Could not create the account. Try again in a few moments."),
            )
        finish_signup(token, True)
        forget_resets(s["username"])
        try:
            record_account(s, ip)
        except DataDirError as e:
            logging.getLogger("app").error("account not recorded: %s", e)
        audit("signup", "account_created", ip, username=s["username"],
              apps=",".join(s["apps"]), invite=s["invite_id"],
              name=s.get("invite_name") or None)
        service_links = _service_links(s["apps"])
        done_items = _service_entries(s["apps"])
        if _conf.WELCOME_EMAIL and s.get("email") and (service_links or _conf.LOGIN_URL):
            tasks.spawn(_send_welcome_safe, s["email"], s["username"],
                        service_links, _conf.LOGIN_URL, s.get("lang") or None)
        resp = _invite_page("done", username=s["username"],
                            service_links=service_links,
                            done_items=done_items)
        resp.delete_cookie(SIGNUP_COOKIE, path="/")
        return resp
    if result == "busy":
        return _verify_page(s, error=_("This code is already being verified."),
                            status=409)
    if result == "wrong":
        record_address_failure(s["email"])
        audit("signup", "wrong_code", ip, username=s["username"])
        return _verify_page(s, error=_("Incorrect code."), status=400)
    if result == "expired":
        return _verify_page(s, error=_("This code has expired. Request a new one."), status=400)
    if result == "locked":
        record_address_failure(s["email"])
        audit("signup", "locked", ip, username=s["username"])
        return _invalid_signup_page()
    return _invalid_signup_page()


@app.route("/verify/resend", methods=["POST"])
@limiter.limit("10 per minute; 30 per hour")
def resend_code():
    ip = get_client_ip()
    if not _origin_ok():
        audit("signup", "origin_rejected", ip)
        return _("Origin not allowed."), 403

    token = request.cookies.get(SIGNUP_COOKIE, "")
    s = get_signup(token)
    if s is None:
        return _invalid_signup_page()

    if address_locked(s["email"]):
        return _verify_page(s, status=429,
                            error=_("Too many code requests for this address. Try again later."))
    wait = code_resend_wait(token)
    if wait < 0:
        return _invalid_signup_page()
    if wait > 0:
        return _verify_page(
            s, status=429,
            error=_("Wait %(n)s more seconds before requesting a new code.", n=wait))
    if not address_send_allowed(s["email"]):
        return _verify_page(s, status=429,
                            error=_("Too many code requests for this address. Try again later."))
    new_code = _new_code()
    try:
        send_code_email(s["email"], s.get("display_name") or s["username"],
                        new_code, lang=s.get("lang") or None)
    except Exception as e:
        refund_address_send(s["email"])
        with force_locale("en"):
            audit_detail = _smtp_error_detail(e)
        audit("signup", "mail_failed", ip, username=s["username"],
              error=type(e).__name__, detail=audit_detail)
        return _verify_page(s, status=502,
                            error=_("Could not send the email. Try again later."))
    if not commit_new_code(token, new_code):
        return _invalid_signup_page()
    audit("signup", "code_resent", ip, username=s["username"])
    fresh = get_signup(token) or s
    return _verify_page(fresh, info=_("A new code has been sent."))


@app.route("/verify/restart", methods=["POST"])
@limiter.limit("10 per minute; 30 per hour")
def restart_signup():
    ip = get_client_ip()
    if not _origin_ok():
        audit("signup", "origin_rejected", ip)
        return _("Origin not allowed."), 403
    token = request.cookies.get(SIGNUP_COOKIE, "")
    s = get_signup(token)
    if s is None or not s.get("invite_code"):
        return _invalid_signup_page()
    with _signups_lock:
        current = _signups.get(_hash(token))
        if current is not None and not current["busy"]:
            del _signups[_hash(token)]
    audit("signup", "restarted", ip, invite=s["invite_id"])
    resp = redirect(url_for("invite_flow", code=s["invite_code"]))
    resp.delete_cookie(SIGNUP_COOKIE, path="/")
    return resp
