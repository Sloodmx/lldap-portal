"""Admin routes: dashboard, settings, invites, accounts and audit log."""

import hmac
import ipaddress
import json
import os
import re
import time
from urllib.parse import urlparse

from flask import abort, make_response, redirect, render_template, request, session, url_for
from i18n import t
from werkzeug.security import check_password_hash, generate_password_hash

from portal.webapp import app
from portal.settings import (
    ACCENT_DEFAULT, AUDIT_LOG_FORMATS, BUTTON_BORDER_DEFAULT, DATA_DIR, HEX_COLOR_RE,
    MAIL_BODY_MAX, MAIL_SUBJECT_MAX, MAX_ROLES, ROLE_GROUP_MAX, ROLE_KEY_RE,
    ROLE_LABEL_MAX, SECRET_KEYS, SERVICE_ACCOUNT_RE, SETTINGS_PATH, SMTP_DEFAULT_PORTS,
    SMTP_SECURITY_CHOICES, _data_dir_writable, _role_key, config_status,
    data_files_status, get_settings, resolve_roles, roles_value, update_settings)
from portal.constants import CONTROL_CHARS_RE, EMAIL_RE, INVITE_ID_RE, MAX_PASSWORD_LEN, USERNAME_RE
from portal.auditlog import audit
from portal.security import (
    _close_admin_session, _is_admin, _open_admin_session, _origin_ok, get_client_ip, limiter)
from portal.storage import (
    accounts_by_invite, clean_invite_name, create_invite, get_account, list_accounts,
    list_invites, purge_inactive_invites, remove_accounts, revoke_invite,
    set_account_state)
from portal.directory import (
    DELETE_USER, REMOVE_FROM_GROUP, _graphql, _guard_managed_user, group_id_for,
    sync_accounts)
from portal.mail import _smtp_error_detail, send_test_email
from portal.reset import forget_resets
from portal.validation import password_policy_problem
from portal.turnstile import TURNSTILE_SITE_KEY_RE
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

MAIL_BODY_FIELDS = ("mail_code_body", "mail_reset_body")
MAIL_SUBJECT_FIELDS = ("mail_code_subject", "mail_reset_subject")
CONTROL_NO_NL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")

SETTINGS_TEXT_FIELDS = (
    "app_name", "app_url", "logo_url", "default_lang", "trusted_proxies", "accent_color",
    "button_border_color", "mail_accent_color", "mail_background_color", "mail_outer_color",
    "mail_text_color",
    "mail_code_subject", "mail_reset_subject",
    "smtp_host", "smtp_user", "smtp_from",
    "lldap_url", "lldap_base_dn", "lldap_admin_username", "lldap_http_url",
    "reset_bind_user", "reset_allowed_groups", "login_url", "service_url", "service_label",
    "turnstile_site_key",
)
SETTINGS_INT_FIELDS = {
    "smtp_port": (1, 65535), "smtp_timeout": (1, 120), "ldap_timeout": (1, 120),
    "reset_cooldown": (30, 86400),
}

ROLE_ERROR_EMPTY = "A role needs a display name and an LLDAP group."
ROLE_ERROR_LABEL = "Display name invalid: 1 to {n} characters."
ROLE_ERROR_GROUP = "LLDAP group name invalid: 1 to {n} characters."
ROLE_ERROR_TOO_MANY = "{n} roles maximum."
ROLE_ERROR_RESERVED = ("This LLDAP group is reserved for directory administration: "
                       "choose another group.")
RESERVED_GROUP_NAMES = {"1", "2", "3", "lldap_admin", "lldap_password_manager",
                        "lldap_strict_readonly"}
RESERVED_GROUP_IDS = {1, 2, 3}
ROLE_ERROR_DUPLICATE = "This display name is already used by another role."


ROLE_FIELD_LABEL = "role_label"
ROLE_FIELD_GROUP = "role_group"
ROLE_FIELD_KEY = "role_key"


def _roles_from_form(form) -> tuple:
    labels = form.getlist(ROLE_FIELD_LABEL)
    groups = form.getlist(ROLE_FIELD_GROUP)
    keys = form.getlist(ROLE_FIELD_KEY)
    roles, used_keys, seen = [], set(), set()
    for i, raw_label in enumerate(labels):
        label = (raw_label or "").strip()[:ROLE_LABEL_MAX]
        group = ((groups[i] if i < len(groups) else "") or "").strip()[:ROLE_GROUP_MAX]
        key = ((keys[i] if i < len(keys) else "") or "").strip()
        if not label and not group:
            continue
        if not label or not group:
            return None, t(ROLE_ERROR_EMPTY)
        if len((raw_label or "").strip()) > ROLE_LABEL_MAX:
            return None, t(ROLE_ERROR_LABEL, n=ROLE_LABEL_MAX)
        if len(((groups[i] if i < len(groups) else "") or "").strip()) > ROLE_GROUP_MAX:
            return None, t(ROLE_ERROR_GROUP, n=ROLE_GROUP_MAX)
        if group.lower() in RESERVED_GROUP_NAMES:
            return None, t(ROLE_ERROR_RESERVED)
        if label.lower() in seen:
            return None, t(ROLE_ERROR_DUPLICATE)
        seen.add(label.lower())
        if len(roles) >= MAX_ROLES:
            return None, t(ROLE_ERROR_TOO_MANY, n=MAX_ROLES)
        if not ROLE_KEY_RE.fullmatch(key) or key in used_keys:
            key = _role_key(label, used_keys)
        used_keys.add(key)
        roles.append({"key": key, "label": label, "group": group})
    return roles, None


ENDPOINT_SECRETS = {
    "smtp_host": ("smtp_pass",),
    "lldap_http_url": ("lldap_admin_password",),
    "lldap_url": ("lldap_admin_password", "reset_bind_password"),
}


def _endpoint_id(field: str, value) -> tuple:
    value = (value or "").strip().lower()
    if field == "smtp_host":
        return (value,)
    try:
        parsed = urlparse(value)
        # The scheme counts: https -> http would send the saved secret in clear text.
        return (parsed.scheme, parsed.hostname or "", parsed.port)
    except ValueError:
        return (value,)


def _current_password_ok(form) -> bool:
    current = form.get("admin_current_password", "")
    try:
        return (len(current) <= MAX_PASSWORD_LEN
                and check_password_hash(_conf.ADMIN_PASSWORD_HASH, current))
    except ValueError:
        return False


SETTINGS_INFO_MESSAGES = ("Settings saved.", "Other sessions signed out.")
DASHBOARD_DONE_MESSAGES = {
    "access_removed": "Access removed: the account is no longer in the role groups.",
    "deleted": "Account deleted from LLDAP.",
}


def _admin_dashboard(error=None, new_link=None, status=200, info=None):
    sync_accounts()
    invites = list_invites()
    by_invite = accounts_by_invite()
    for inv in invites:
        inv["accounts"] = by_invite.get(inv["id"], [])
    accounts = list_accounts()
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="dashboard",
        invites=invites,
        stats={
            "active_invites": sum(1 for i in invites if i["active"]),
            "accounts": sum(1 for a in accounts if a["state"] == "active"),
            "accounts_total": len(accounts),
            "roles": len(_conf.APP_ROLES),
        },
        info=info,
        apps=[(k, v["label"]) for k, v in _conf.APP_GROUPS.items()],
        roles=list(_conf.APP_ROLES),
        error=error, new_link=new_link,
        status_items=config_status(), config_ok=all(ok for _, ok in config_status()),
        settings_saved=os.path.exists(SETTINGS_PATH),
        settings_path=SETTINGS_PATH,
    ), status)


def _admin_accounts_page(error=None, info=None, status=200):
    synced = sync_accounts(force=True)
    accounts = list_accounts()
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="accounts",
        accounts=accounts, error=error, info=info, sync_failed=synced is None,
        stats={"accounts": sum(1 for a in accounts if a["state"] == "active"),
               "accounts_total": len(accounts)},
    ), status)


def _admin_login_page(error=None, username="", status=200):
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="login",
        admin_username=_conf.ADMIN_USERNAME, username=username, error=error), status)


def _admin_setup_page(error=None, username="", status=200):
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="setup",
        username=username, error=error), status)


def _setup_blocked_page():
    return make_response(render_template(
        "invite.html", app_name=_conf.APP_NAME, state="invalid", title=t("Service unavailable"),
        error=t("The settings file exists but cannot be read. Restore it from a backup or fix its "
                "permissions, then restart the container.")), 503)


def _smtp_summary() -> list:
    labels = {"starttls": "STARTTLS", "ssl": "SSL", "none": "aucune"}
    return [
        ("Host", _conf.SMTP_HOST or "(empty)"),
        ("Port", str(_conf.SMTP_PORT)),
        ("Security", labels.get(_conf.SMTP_SECURITY, _conf.SMTP_SECURITY)),
        ("User", _conf.SMTP_USER or "(empty: no authentication attempted)"),
        ("Password", "set" if _conf.SMTP_PASS else "(empty)"),
        ("Sender", _conf.SMTP_FROM or "(empty: the user is used as sender)"),
    ]


TAB_KEYS = ("general", "smtp", "ldap", "reset", "turnstile", "roles", "admin", "diag")


def _requested_tab() -> str:
    tab = request.form.get("settings_tab") or request.args.get("tab") or ""
    return tab if tab in TAB_KEYS else "general"


def _admin_settings_page(cfg=None, error=None, info=None, status=200,
                         smtp_diagnostic=None):
    cfg = cfg or get_settings()
    shown = {k: ("" if k in SECRET_KEYS else v) for k, v in cfg.items()}
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="settings",
        values=shown,
        has_secret={k: bool(cfg[k]) for k in SECRET_KEYS},
        smtp_choices=SMTP_SECURITY_CHOICES,
        status_items=config_status(cfg),
        settings_path=SETTINGS_PATH,
        data_dir=DATA_DIR,
        data_dir_writable=_data_dir_writable(),
        data_files=data_files_status(),
        smtp_diagnostic=smtp_diagnostic,
        smtp_summary=_smtp_summary() if smtp_diagnostic else None,
        roles=resolve_roles(cfg),
        max_roles=MAX_ROLES,
        turnstile_active=bool(cfg["turnstile_site_key"] and cfg["turnstile_secret_key"]),
        tab=_requested_tab(),
        audit_formats=AUDIT_LOG_FORMATS,
        session_since=time.strftime("%Y-%m-%d %H:%M",
                                    time.localtime(session.get("since") or time.time())),
        session_ip=session.get("ip") or "",
        error=error, info=info,
    ), status)


@app.route("/admin", methods=["GET"])
def admin_home():
    if not _is_admin():
        if not _conf.ADMIN_PASSWORD_HASH:
            if _conf.SETTINGS_UNREADABLE:
                return _setup_blocked_page()
            return _admin_setup_page()
        return _admin_login_page()
    return _admin_dashboard()


@app.route("/admin/setup", methods=["POST"])
@limiter.limit("5 per minute; 20 per hour")
def admin_setup():
    ip = get_client_ip()
    if _conf.ADMIN_PASSWORD_HASH:
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        audit("admin_setup", "origin_rejected", ip)
        return t("Origin not allowed."), 403

    if _conf.SETTINGS_UNREADABLE:
        audit("admin_setup", "failed", ip, reason="settings_unreadable")
        return _setup_blocked_page()

    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm", "")

    problem = None
    if not USERNAME_RE.fullmatch(username):
        problem = t("Invalid username: 3 to 32 characters, lowercase letters, digits, "
                    "dot, hyphen or underscore.")
    elif password != confirm:
        problem = t("The two passwords do not match.")
    elif password_policy_problem(password) is not None:
        problem = password_policy_problem(password)
    elif len(password) > MAX_PASSWORD_LEN or CONTROL_CHARS_RE.search(password):
        problem = t("Invalid password.")
    if problem:
        return _admin_setup_page(error=problem, username=username, status=400)

    update_settings({
        "admin_username": username,
        "admin_password_hash": generate_password_hash(password),
    })
    _open_admin_session(username)
    audit("admin_setup", "ok", ip, username=username)
    return redirect(url_for("admin_home"))



# Admin login failures from every IP together: the IP-keyed limiter alone can be dodged by
# rotating addresses, this caps guesses against the single admin account.
ADMIN_FAIL_MAX, ADMIN_FAIL_WINDOW = 20, 900
_ADMIN_FAILS: list = []


def _admin_login_locked() -> bool:
    now = time.monotonic()
    while _ADMIN_FAILS and now - _ADMIN_FAILS[0] > ADMIN_FAIL_WINDOW:
        _ADMIN_FAILS.pop(0)
    return len(_ADMIN_FAILS) >= ADMIN_FAIL_MAX


@app.route("/admin/login", methods=["POST"])
@limiter.limit("5 per minute; 20 per hour")
def admin_login():
    ip = get_client_ip()
    if not _conf.ADMIN_PASSWORD_HASH:
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        audit("admin_login", "origin_rejected", ip)
        return t("Origin not allowed."), 403

    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password", "")
    if len(password) > MAX_PASSWORD_LEN:
        audit("admin_login", "failed", ip, username=username, reason="too_long")
        return _admin_login_page(
            error="Invalid username or password.",
            username=username, status=401)
    user_ok = hmac.compare_digest(username.encode(), _conf.ADMIN_USERNAME.encode())
    try:
        pass_ok = check_password_hash(_conf.ADMIN_PASSWORD_HASH, password)
    except ValueError:
        pass_ok = False
    if _admin_login_locked():
        audit("admin_login", "locked", ip, username=username)
        return _admin_login_page(
            error="Invalid username or password.",
            username=username, status=429)
    if not (user_ok and pass_ok):
        _ADMIN_FAILS.append(time.monotonic())
        audit("admin_login", "failed", ip, username=username)
        return _admin_login_page(
            error="Invalid username or password.",
            username=username, status=401)
    _open_admin_session(_conf.ADMIN_USERNAME)
    audit("admin_login", "ok", ip, username=username)
    return redirect(url_for("admin_home"))


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    if not _origin_ok():
        return t("Origin not allowed."), 403
    _close_admin_session()
    return redirect(url_for("admin_home"))


@app.route("/admin/settings", methods=["GET"])
def admin_settings():
    if not _is_admin():
        return redirect(url_for("admin_home"))
    info = request.args.get("info")
    return _admin_settings_page(
        info=t(info) if info in SETTINGS_INFO_MESSAGES else None)


@app.route("/admin/settings", methods=["POST"])
@limiter.limit("20 per hour")
def admin_save_settings():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        audit("settings", "origin_rejected", ip)
        return t("Origin not allowed."), 403

    cfg = get_settings()
    form = request.form

    old_security = cfg["smtp_security"]

    for key in SETTINGS_TEXT_FIELDS:
        if key in form:
            cfg[key] = CONTROL_CHARS_RE.sub(" ", form.get(key) or "").strip()

    for key, (lo, hi) in SETTINGS_INT_FIELDS.items():
        raw = (form.get(key) or "").strip()
        if raw == "":
            continue
        try:
            value = int(raw)
        except ValueError:
            return _admin_settings_page(cfg, error=t("Invalid numeric value: {field}.", field=key),
                                        status=400)
        if not lo <= value <= hi:
            return _admin_settings_page(cfg, error=t("Value out of range: {field}.", field=key),
                                        status=400)
        cfg[key] = value

    for key, default in (("accent_color", ACCENT_DEFAULT),
                         ("button_border_color", BUTTON_BORDER_DEFAULT),
                         ("mail_background_color", "#141416"),
                         ("mail_outer_color", "#121212"),
                         ("mail_text_color", "#ffffff")):
        if not cfg[key]:
            cfg[key] = default
        elif not HEX_COLOR_RE.fullmatch(cfg[key]):
            return _admin_settings_page(cfg, error=t("Invalid colour: use the form #rrggbb."),
                                        status=400)
    if cfg["mail_accent_color"] and not HEX_COLOR_RE.fullmatch(cfg["mail_accent_color"]):
        return _admin_settings_page(cfg, error=t("Invalid colour: use the form #rrggbb."),
                                    status=400)

    for key in MAIL_BODY_FIELDS:
        if key in form:
            text = (form.get(key) or "").replace("\r\n", "\n").replace("\r", "\n")
            cfg[key] = CONTROL_NO_NL_RE.sub(" ", text).strip()
    for key in MAIL_SUBJECT_FIELDS:
        if len(cfg[key] or "") > MAIL_SUBJECT_MAX:
            return _admin_settings_page(cfg, error=t("Email subject too long (max {n} characters)."
                                                     , n=MAIL_SUBJECT_MAX), status=400)
    for key in MAIL_BODY_FIELDS:
        if len(cfg[key] or "") > MAIL_BODY_MAX:
            return _admin_settings_page(cfg, error=t("Email text too long (max {n} characters)."
                                                     , n=MAIL_BODY_MAX), status=400)

    security = (form.get("smtp_security") or "").strip()
    if security in {k for k, _ in SMTP_SECURITY_CHOICES}:
        cfg["smtp_security"] = security

    log_format = (form.get("audit_log_format") or "").strip()
    if log_format in AUDIT_LOG_FORMATS:
        cfg["audit_log_format"] = log_format
    if "notify_password_change_present" in form:
        cfg["notify_password_change"] = form.get("notify_password_change") == "1"

    if "smtp_port" in form:
        raw_port = (form.get("smtp_port") or "").strip()
        if raw_port == "" or (cfg["smtp_security"] != old_security
                              and int(raw_port) == SMTP_DEFAULT_PORTS.get(old_security)):
            cfg["smtp_port"] = SMTP_DEFAULT_PORTS.get(cfg["smtp_security"], 587)

    new_secrets = set()
    for key in SECRET_KEYS:
        new_value = (form.get(key) or "").strip()
        if new_value:
            cfg[key] = new_value
            new_secrets.add(key)

    # A stored secret is never sent to a new destination unless it is typed
    # again: otherwise a hijacked admin session could point the SMTP or LLDAP
    # address at its own server and collect the saved passwords.
    old_cfg = get_settings()
    for endpoint, secrets_needed in ENDPOINT_SECRETS.items():
        extra = ("smtp_port", "smtp_security") if endpoint == "smtp_host" else ()
        if _endpoint_id(endpoint, cfg.get(endpoint)) + tuple(str(cfg.get(k)) for k in extra) == \
                _endpoint_id(endpoint, old_cfg.get(endpoint)) + tuple(str(old_cfg.get(k)) for k in extra):
            continue
        missing = [k for k in secrets_needed
                   if old_cfg.get(k) and k not in new_secrets]
        if missing:
            return _admin_settings_page(
                cfg, error=t("Changing {field} requires typing the related password(s) "
                             "again: {secrets}.", field=endpoint,
                             secrets=", ".join(missing)),
                status=400)

    for key in ("reset_bind_user", "lldap_admin_username"):
        if cfg.get(key) and not SERVICE_ACCOUNT_RE.fullmatch(cfg[key]):
            return _admin_settings_page(
                cfg, error=f"Identifiant de compte invalide : {key}.", status=400)

    if cfg["turnstile_site_key"] and not TURNSTILE_SITE_KEY_RE.fullmatch(cfg["turnstile_site_key"]):
        return _admin_settings_page(
            cfg, error=t("Invalid Turnstile site key (letters, digits, - and _)."),
            status=400)
    if len(cfg["turnstile_secret_key"]) > 256:
        return _admin_settings_page(cfg, error=t("Invalid Turnstile secret key."), status=400)

    admin_user = (form.get("admin_username") or "").strip().lower()
    new_pass = form.get("admin_new_password", "")
    if (admin_user and admin_user != _conf.ADMIN_USERNAME) or new_pass:
        if not _current_password_ok(form):
            audit("settings", "failed", ip, admin=session.get("admin_user"),
                  reason="current_password")
            return _admin_settings_page(
                cfg, error=t("Enter the current administrator password to change "
                             "the administrator username or password."), status=400)
    # Reset links are built from the public URL: a hijacked admin session must not be
    # able to send every user's reset token to another site.
    if (old_cfg.get("app_url")
            and _endpoint_id("app_url", cfg["app_url"]) != _endpoint_id("app_url", old_cfg["app_url"])
            and not _current_password_ok(form)):
        audit("settings", "failed", ip, admin=session.get("admin_user"), reason="current_password")
        return _admin_settings_page(
            cfg, error=t("Changing the public URL requires the current administrator password "
                         "(Admin access tab)."), status=400)
    if admin_user:
        if not USERNAME_RE.fullmatch(admin_user):
            return _admin_settings_page(
                cfg, error=t("Invalid admin username: 3 to 32 characters."), status=400)
        cfg["admin_username"] = admin_user

    if new_pass:
        if new_pass != form.get("admin_confirm_password", ""):
            return _admin_settings_page(
                cfg, error=t("The two passwords do not match."), status=400)
        policy = password_policy_problem(new_pass)
        if policy:
            return _admin_settings_page(cfg, error=policy, status=400)
        if len(new_pass) > MAX_PASSWORD_LEN or CONTROL_CHARS_RE.search(new_pass):
            return _admin_settings_page(cfg, error=t("Invalid password."), status=400)
        cfg["admin_password_hash"] = generate_password_hash(new_pass)

    if ROLE_FIELD_LABEL in form:
        roles, role_error = _roles_from_form(form)
        if role_error:
            return _admin_settings_page(cfg, error=role_error, status=400)
        cfg["roles"] = roles_value(roles)

    if cfg["app_url"]:
        parsed = urlparse(cfg["app_url"])
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return _admin_settings_page(
                cfg, error=t("Invalid public URL: e.g. https://auth.example.com"), status=400)
    if cfg["lldap_url"]:
        parsed = urlparse(cfg["lldap_url"])
        if parsed.scheme not in ("ldap", "ldaps") or not parsed.hostname:
            return _admin_settings_page(
                cfg, error="URL LDAP invalide : ex. ldap://lldap:3890", status=400)
    if cfg["lldap_http_url"]:
        parsed = urlparse(cfg["lldap_http_url"])
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return _admin_settings_page(
                cfg, error="URL GraphQL invalide : ex. http://lldap:17170", status=400)
    if cfg["logo_url"]:
        parsed = urlparse(cfg["logo_url"])
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return _admin_settings_page(
                cfg, error=t("Invalid logo URL: it must start with https://"), status=400)
    if cfg["service_url"]:
        parsed = urlparse(cfg["service_url"])
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return _admin_settings_page(
                cfg, error=t("Invalid service link: it must start with https://"), status=400)
    if cfg["login_url"]:
        parsed = urlparse(cfg["login_url"])
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return _admin_settings_page(
                cfg, error=t("Invalid sign-in page: e.g. https://auth.example.com"), status=400)
    for part in (cfg["trusted_proxies"] or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            ipaddress.ip_network(part, strict=False)
        except ValueError:
            return _admin_settings_page(
                cfg, error=t("Invalid proxy network: {part}", part=part), status=400)

    update_settings(cfg)
    audit("settings", "saved", ip, admin=session.get("admin_user"))
    return redirect(url_for("admin_settings", info="Settings saved.",
                            tab=_requested_tab()))


@app.route("/theme.css", methods=["GET"])
def theme_css():
    r, g, b = (int(_conf.ACCENT_COLOR[i:i + 2], 16) for i in (1, 3, 5))
    hover = "#%02x%02x%02x" % tuple(int(c * 0.7) for c in (r, g, b))
    bright = "#%02x%02x%02x" % tuple(int(c + (255 - c) * 0.3) for c in (r, g, b))
    css = (":root{"
           f"--accent:{_conf.ACCENT_COLOR};--accent-hover:{hover};--accent-bright:{bright};"
           f"--accent-soft:rgba({r},{g},{b},.14);--accent-glow:rgba({r},{g},{b},.08);"
           f"--accent-glow-strong:rgba({r},{g},{b},.35);"
           f"--focus-ring:0 0 0 2px {_conf.ACCENT_COLOR};"
           f"--button-border:{_conf.BUTTON_BORDER_COLOR};"
           "}")
    resp = make_response(css)
    resp.headers["Content-Type"] = "text/css; charset=utf-8"
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.route("/admin/settings/test-email", methods=["POST"])
@limiter.limit("10 per hour")
def admin_test_email():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return t("Origin not allowed."), 403

    to_email = (request.form.get("test_email") or "").strip().lower()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        return _admin_settings_page(error="Invalid email address.", status=400)
    try:
        send_test_email(to_email)
    except Exception as e:
        detail = _smtp_error_detail(e)
        audit("settings", "mail_failed", ip, error=type(e).__name__,
              detail=_smtp_error_detail(e, lang="en"))
        return _admin_settings_page(
            error=t("Sending failed ({error}). {detail}", error=type(e).__name__, detail=detail),
            smtp_diagnostic=detail,
            status=502)
    audit("settings", "test_mail_sent", ip)
    return _admin_settings_page(info=t("Test email sent to {to}.", to=to_email))


@app.route("/admin/invites", methods=["POST"])
def admin_create_invite():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return t("Origin not allowed."), 403

    apps = sorted({a for a in request.form.getlist("apps") if a in _conf.APP_GROUPS})
    if not apps:
        return _admin_dashboard(error=t("Choose at least one role."), status=400)
    name = clean_invite_name(request.form.get("name"))
    try:
        uses = int(request.form.get("uses", "1"))
        days = int(request.form.get("days", "7"))
    except ValueError:
        return _admin_dashboard(error=t("Invalid values."), status=400)
    if not (1 <= uses <= 100 and 1 <= days <= 365):
        return _admin_dashboard(error=t("Uses: 1 to 100. Duration: 1 to 365 days."),
                                status=400)

    inv_id, code = create_invite(apps, uses, days, name)
    audit("invite_create", "created", ip, invite=inv_id, name=name or None,
          apps=",".join(apps), uses=uses, days=days)
    base = _conf.APP_URL or request.host_url.rstrip("/")
    return _admin_dashboard(new_link=f"{base}/invite/{code}")


@app.route("/admin/invites/purge", methods=["POST"])
def admin_purge_invites():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return t("Origin not allowed."), 403
    removed = purge_inactive_invites()
    audit("invite_purge", "purged", ip, removed=removed,
          admin=session.get("admin_user"))
    return redirect(url_for("admin_home"))


@app.route("/admin/invites/<inv_id>/revoke", methods=["POST"])
def admin_revoke_invite(inv_id):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return t("Origin not allowed."), 403
    if not INVITE_ID_RE.fullmatch(inv_id):
        abort(404)
    if revoke_invite(inv_id):
        audit("invite_revoke", "revoked", ip, invite=inv_id)
    return redirect(url_for("admin_home"))


def _managed_account_or_404(username: str) -> dict:
    if not USERNAME_RE.fullmatch(username or ""):
        abort(404)
    acc = get_account(username)
    if acc is None:
        abort(404)
    return acc


def _role_group_ids() -> set:
    ids = set()
    for role in _conf.APP_ROLES:
        try:
            ids.add(group_id_for(role["group"]))
        except LookupError:
            continue
    return ids


@app.route("/admin/accounts", methods=["GET"])
def admin_accounts():
    if not _is_admin():
        return redirect(url_for("admin_home"))
    done = request.args.get("done")
    return _admin_accounts_page(
        info=t(DASHBOARD_DONE_MESSAGES[done]) if done in DASHBOARD_DONE_MESSAGES else None)


@app.route("/admin/accounts/<username>/remove-access", methods=["POST"])
@limiter.limit("30 per hour")
def admin_account_remove_access(username):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return t("Origin not allowed."), 403
    _managed_account_or_404(username)
    try:
        groups = _guard_managed_user(username)
        managed = _role_group_ids()
        removed = []
        for gid, name in groups:
            if gid in managed:
                _graphql(REMOVE_FROM_GROUP, {"u": username, "g": gid})
                removed.append(name or str(gid))
    except PermissionError as e:
        audit("account_access", "refused", ip, username=username, reason=str(e),
              admin=session.get("admin_user"))
        return _admin_accounts_page(error=t("This account is protected and cannot be changed here."),
                                   status=403)
    except Exception as e:
        audit("account_access", "ldap_failed", ip, username=username, error=type(e).__name__,
              admin=session.get("admin_user"))
        return _admin_accounts_page(error=t("LLDAP could not be reached. Try again in a few moments."),
                                   status=502)
    set_account_state(username, "access_removed")
    audit("account_access", "removed", ip, username=username, groups=",".join(removed) or "none",
          admin=session.get("admin_user"))
    return redirect(url_for("admin_accounts", done="access_removed"))


@app.route("/admin/accounts/<username>/delete", methods=["POST"])
@limiter.limit("30 per hour")
def admin_account_delete(username):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return t("Origin not allowed."), 403
    _managed_account_or_404(username)
    if request.form.get("confirm_username", "").strip().lower() != username:
        return _admin_accounts_page(error=t("Type the username to confirm the deletion."),
                                    status=400)
    try:
        _guard_managed_user(username)
        _graphql(DELETE_USER, {"u": username})
    except PermissionError as e:
        audit("account_delete", "refused", ip, username=username, reason=str(e),
              admin=session.get("admin_user"))
        return _admin_accounts_page(error=t("This account is protected and cannot be changed here."),
                                   status=403)
    except Exception as e:
        audit("account_delete", "ldap_failed", ip, username=username, error=type(e).__name__,
              admin=session.get("admin_user"))
        return _admin_accounts_page(error=t("LLDAP could not be reached. Try again in a few moments."),
                                   status=502)
    forget_resets(username)
    remove_accounts([username])
    audit("account_delete", "deleted", ip, username=username, admin=session.get("admin_user"))
    return redirect(url_for("admin_accounts", done="deleted"))


AUDIT_LINE_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}[ T][0-9:,.+\-]+) \[AUDIT\] \[(?P<level>[A-Z]+)\] "
    r"(?P<event>\S+) result=(?P<result>\S+) ip=(?P<ip>\S+)(?: (?P<rest>.*))?$")
AUDIT_PAIR_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=("([^"]*)"|\S+)')
AUDIT_SCAN_BYTES = 8 * 1024 * 1024
AUDIT_PAGE_SIZES = (50, 100, 250, 500)
AUDIT_LEVELS = ("INFO", "WARNING", "ERROR")


def _parse_audit_line(line: str):
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            data = json.loads(line)
        except ValueError:
            return None
        if not isinstance(data, dict) or "event" not in data:
            return None
        fields = {k: str(v) for k, v in data.items()
                  if k not in ("time", "level", "event", "result", "ip", "source")}
        return {"time": str(data.get("time", "")), "level": str(data.get("level", "")),
                "event": str(data.get("event", "")), "result": str(data.get("result", "")),
                "ip": str(data.get("ip", "")), "fields": fields}
    m = AUDIT_LINE_RE.match(line)
    if not m:
        return None
    fields = {}
    for key, raw, quoted in AUDIT_PAIR_RE.findall(m.group("rest") or ""):
        fields[key] = quoted if raw.startswith('"') else raw
    return {"time": m.group("time").replace("T", " ").split(",")[0][:19],
            "level": m.group("level"), "event": m.group("event"),
            "result": m.group("result"), "ip": m.group("ip"), "fields": fields}


def _audit_tail_lines() -> list:
    """Newest-first lines from the audit log and its rotations, capped in size."""
    lines, budget = [], AUDIT_SCAN_BYTES
    for path in [_conf.AUDIT_LOG_PATH] + [f"{_conf.AUDIT_LOG_PATH}.{i}" for i in range(1, 11)]:
        if budget <= 0:
            break
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as f:
                if size > budget:
                    f.seek(size - budget)
                    f.readline()
                chunk = f.read(budget)
        except OSError:
            continue
        budget -= len(chunk)
        lines.extend(reversed(chunk.decode("utf-8", "replace").split("\n")))
    return lines


def read_audit(filters: dict, limit: int):
    q = (filters.get("q") or "").lower()
    events, results, matched, entries = set(), set(), 0, []
    for line in _audit_tail_lines():
        entry = _parse_audit_line(line)
        if entry is None:
            continue
        events.add(entry["event"])
        results.add(entry["result"])
        if filters.get("event") and entry["event"] != filters["event"]:
            continue
        if filters.get("result") and entry["result"] != filters["result"]:
            continue
        if filters.get("level") and entry["level"] != filters["level"]:
            continue
        if filters.get("ip") and entry["ip"] != filters["ip"]:
            continue
        if q and q not in line.lower():
            continue
        matched += 1
        if len(entries) < limit:
            entries.append(entry)
    return entries, matched, sorted(events), sorted(results)


@app.route("/admin/audit", methods=["GET"])
def admin_audit():
    if not _is_admin():
        return redirect(url_for("admin_home"))
    args = request.args
    filters = {
        "q": CONTROL_CHARS_RE.sub("", args.get("q", ""))[:100].strip(),
        "event": args.get("event", "")[:64],
        "result": args.get("result", "")[:64],
        "level": args.get("level", "") if args.get("level") in AUDIT_LEVELS else "",
        "ip": "",
    }
    try:
        filters["ip"] = str(ipaddress.ip_address(args.get("ip", "").strip()))
    except ValueError:
        pass
    try:
        limit = int(args.get("limit", "100"))
    except ValueError:
        limit = 100
    if limit not in AUDIT_PAGE_SIZES:
        limit = 100
    entries, matched, events, results = read_audit(filters, limit)
    for e in entries:
        e["ip_link"] = url_for("admin_audit", **{**{k: v for k, v in filters.items() if v},
                                                  "ip": e["ip"]})
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="audit",
        entries=entries, matched=matched, events=events, results=results,
        levels=AUDIT_LEVELS, filters=filters, limit=limit, page_sizes=AUDIT_PAGE_SIZES,
        audit_path=_conf.AUDIT_LOG_PATH, audit_exists=os.path.exists(_conf.AUDIT_LOG_PATH)))


@app.route("/admin/sessions/revoke", methods=["POST"])
@limiter.limit("10 per hour")
def admin_revoke_sessions():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return t("Origin not allowed."), 403
    user = session.get("admin_user") or _conf.ADMIN_USERNAME
    update_settings({"session_epoch": _conf.SESSION_EPOCH + 1})
    _open_admin_session(user)
    audit("admin_sessions", "revoked", ip, admin=user, epoch=_conf.SESSION_EPOCH)
    return redirect(url_for("admin_settings", tab="admin", info="Other sessions signed out."))
