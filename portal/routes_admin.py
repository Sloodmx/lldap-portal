"""Admin routes: dashboard, settings, invites, accounts and audit log."""

import functools
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from urllib.parse import urlparse

from flask import abort, make_response, redirect, render_template, request, session, url_for
from flask_babel import force_locale, gettext as _
from i18n import N_, SUPPORTED_LANGS, get_mail_lang
from werkzeug.security import check_password_hash, generate_password_hash

from portal.webapp import app
from portal.settings import (
    ACCENT_DEFAULT, AUDIT_LOG_FORMATS, BUTTON_BORDER_DEFAULT, DATA_DIR, HEX_COLOR_RE, DataDirError,
    MAIL_BODY_MAX, MAIL_SUBJECT_MAX, MAX_ROLES, ROLE_GROUP_MAX, ROLE_KEY_RE,
    ROLE_LABEL_MAX, SECRET_KEYS, SERVICE_ACCOUNT_RE, SETTINGS_PATH, SMTP_DEFAULT_PORTS,
    SMTP_SECURITY_CHOICES, _data_dir_writable, _role_key, _settings_lock,
    config_status, data_files_status, get_settings, normalize_role_group,
    resolve_roles, roles_value, update_settings)
from portal.constants import CONTROL_CHARS_RE, EMAIL_RE, INVITE_ID_RE, MAX_PASSWORD_LEN, USERNAME_RE
from portal.auditlog import audit
from portal.security import (
    _close_admin_session, _is_admin, _open_admin_session, _origin_ok, get_client_ip, limiter)
from portal.storage import (
    accounts_by_invite, all_group_meta, clean_invite_name, create_invite, get_account,
    get_group_meta, list_accounts, list_invites,
    purge_inactive_invites, regenerate_invite, remove_accounts, revoke_all_invites,
    revoke_invite, set_account_state, set_group_meta)
from portal.directory import (
    ADD_TO_GROUP, DELETE_USER, REMOVE_FROM_GROUP, _graphql,
    _guard_managed_user, _is_reserved_group, lldap_list_groups,
    lldap_list_users, notify_poll_interval_changed, sync_accounts, sync_groups)
from portal.access_notify import queue_group_links_change, queue_user_groups_change
from portal.stub_groups import (
    apply_stub_diff, compute_stub_diff, delete_stub_group_record,
    derived_links_for_stub, dismiss_pending_sync, get_stub_group, is_stub_ref,
    list_pending_sync, list_stub_groups, load_stub_store, retry_pending_sync,
    save_stub_group, set_member_stubs, stub_id_from_ref, stub_ref,
)
from portal.mail import _smtp_error_detail, send_test_email
from portal.reset import forget_resets
from portal.validation import password_policy_problem
from portal.turnstile import TURNSTILE_SITE_KEY_RE, turnstile_enabled
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")

MAIL_BODY_FIELDS = (
    "mail_code_body", "mail_reset_body", "mail_welcome_body", "mail_access_change_body",
    "mail_groups_added_body", "mail_groups_removed_body",
    "mail_links_added_body", "mail_links_updated_body", "mail_links_removed_body",
)
MAIL_SUBJECT_FIELDS = (
    "mail_code_subject", "mail_reset_subject", "mail_welcome_subject", "mail_access_change_subject",
    "mail_groups_added_subject", "mail_groups_removed_subject",
    "mail_links_added_subject", "mail_links_updated_subject", "mail_links_removed_subject",
)
CONTROL_NO_NL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
SERVICE_LINK_MAX = 200
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

SETTINGS_TEXT_FIELDS = (
    "app_name", "app_url", "logo_url", "default_lang", "mail_lang", "trusted_proxies", "accent_color",
    "button_border_color", "mail_accent_color", "mail_background_color", "mail_outer_color",
    "mail_text_color",
    "mail_code_subject", "mail_reset_subject", "mail_welcome_subject", "mail_access_change_subject",
    "mail_groups_added_subject", "mail_groups_removed_subject",
    "mail_links_added_subject", "mail_links_updated_subject", "mail_links_removed_subject",
    "smtp_host", "smtp_user", "smtp_from",
    "lldap_url", "lldap_base_dn", "lldap_admin_username", "lldap_http_url",
    "lldap_public_url",
    "reset_bind_user", "reset_allowed_groups", "login_url", "service_url", "service_label",
    "turnstile_site_key",
)
SETTINGS_INT_FIELDS = {
    "smtp_port": (1, 65535), "smtp_timeout": (1, 120), "ldap_timeout": (1, 120),
    "lldap_poll_interval": (1, 86400),
    "reset_cooldown": (30, 86400), "access_change_delay": (0, 86400),
}

ROLE_ERROR_EMPTY = N_("A role needs a display name and an LLDAP group.")
ROLE_ERROR_LABEL = N_("Display name invalid: 1 to %(n)s characters.")
ROLE_ERROR_GROUP = N_("LLDAP group name invalid: 1 to %(n)s characters.")
ROLE_ERROR_TOO_MANY = N_("%(n)s roles maximum.")
ROLE_ERROR_RESERVED = N_("This LLDAP group is reserved for directory administration: "
                       "choose another group.")
RESERVED_GROUP_NAMES = {"1", "2", "3", "lldap_admin", "lldap_password_manager",
                        "lldap_strict_readonly"}
RESERVED_GROUP_IDS = {1, 2, 3}
ROLE_ERROR_DUPLICATE = N_("This display name is already used by another role.")


ROLE_FIELD_LABEL = "role_label"
ROLE_FIELD_GROUP = "role_group"
ROLE_FIELD_KEY = "role_key"

FIELD_MAX_LENGTH = {
    "app_name": 40, "app_url": 200, "logo_url": 300, "service_url": 200,
    "service_label": 40, "trusted_proxies": 400, "smtp_host": 200,
    "smtp_user": 200, "smtp_from": 254, "lldap_url": 200, "lldap_base_dn": 200,
    "lldap_http_url": 200, "lldap_public_url": 200, "lldap_admin_username": 64, "reset_bind_user": 64,
    "reset_allowed_groups": 300, "login_url": 200, "turnstile_site_key": 100,
    "mail_code_subject": MAIL_SUBJECT_MAX, "mail_reset_subject": MAIL_SUBJECT_MAX, "mail_welcome_subject": MAIL_SUBJECT_MAX, "mail_access_change_subject": MAIL_SUBJECT_MAX,
    "mail_groups_added_subject": MAIL_SUBJECT_MAX, "mail_groups_removed_subject": MAIL_SUBJECT_MAX,
    "mail_links_added_subject": MAIL_SUBJECT_MAX, "mail_links_updated_subject": MAIL_SUBJECT_MAX, "mail_links_removed_subject": MAIL_SUBJECT_MAX,
    "mail_code_body": MAIL_BODY_MAX, "mail_reset_body": MAIL_BODY_MAX, "mail_welcome_body": MAIL_BODY_MAX, "mail_access_change_body": MAIL_BODY_MAX,
    "mail_groups_added_body": MAIL_BODY_MAX, "mail_groups_removed_body": MAIL_BODY_MAX,
    "mail_links_added_body": MAIL_BODY_MAX, "mail_links_updated_body": MAIL_BODY_MAX, "mail_links_removed_body": MAIL_BODY_MAX,
}
STEP_UP_MESSAGE = N_("Enter the current administrator password to change the "
                   "administrator username, password, public URL, trusted proxies or access to /admin.")
URL_BAD_CHARS_RE = re.compile(r"[\x00-\x20\x7f-\x9f\\]")


def _parse_setting_url(value: str, schemes: tuple, allow_query: bool = False):
    value = (value or "").strip()
    if not value:
        return None
    if URL_BAD_CHARS_RE.search(value):
        raise ValueError("invalid characters")
    parsed = urlparse(value)
    if parsed.scheme.lower() not in schemes or not parsed.hostname:
        raise ValueError("invalid scheme or host")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("userinfo refused")
    if not allow_query and (parsed.query or parsed.fragment):
        raise ValueError("query or fragment refused")
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("invalid port")
    return parsed


def _url_identity(value: str, schemes: tuple, allow_query: bool = False) -> tuple:
    value = (value or "").strip()
    if not value:
        return ("",)
    try:
        parsed = _parse_setting_url(value, schemes, allow_query)
    except ValueError:
        return ("invalid", value)
    if parsed is None:
        return ("",)
    port = parsed.port
    if port is None:
        port = {"https": 443, "http": 80, "ldaps": 636, "ldap": 389}.get(
            parsed.scheme.lower())
    return (parsed.scheme.lower(), parsed.hostname.lower(), port,
            parsed.path.rstrip("/") or "/",
            parsed.query if allow_query else "",
            parsed.fragment if allow_query else "")


def _serialized_settings(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with _settings_lock:
            return fn(*args, **kwargs)
    return wrapper


def _roles_from_form(form) -> tuple:
    labels = form.getlist(ROLE_FIELD_LABEL)
    groups = form.getlist(ROLE_FIELD_GROUP)
    keys = form.getlist(ROLE_FIELD_KEY)
    roles, used_keys, seen = [], set(), set()
    for i, raw_label in enumerate(labels):
        raw_label = (raw_label or "").strip()
        raw_group = ((groups[i] if i < len(groups) else "") or "").strip()
        label = raw_label[:ROLE_LABEL_MAX]
        key = ((keys[i] if i < len(keys) else "") or "").strip()
        if not label and not raw_group:
            continue
        if not label or not raw_group:
            return None, _(ROLE_ERROR_EMPTY)
        if len(raw_label) > ROLE_LABEL_MAX:
            return None, _(ROLE_ERROR_LABEL, n=ROLE_LABEL_MAX)
        if len(raw_group) > ROLE_GROUP_MAX:
            return None, _(ROLE_ERROR_GROUP, n=ROLE_GROUP_MAX)
        group = normalize_role_group(raw_group)
        if group is None:
            if (raw_group.lower() in RESERVED_GROUP_NAMES
                    or (raw_group.isascii() and raw_group.isdigit())):
                return None, _(ROLE_ERROR_RESERVED)
            return None, _(ROLE_ERROR_GROUP, n=ROLE_GROUP_MAX)
        if label.lower() in seen:
            return None, _(ROLE_ERROR_DUPLICATE)
        seen.add(label.lower())
        if len(roles) >= MAX_ROLES:
            return None, _(ROLE_ERROR_TOO_MANY, n=MAX_ROLES)
        if not ROLE_KEY_RE.fullmatch(key) or key in used_keys:
            # Never reuse a key generated for a deleted role: old invitations
            # must not silently match a newly created role with the same label.
            base = _role_key(label, used_keys)
            while True:
                suffix = "-" + secrets.token_hex(3)
                candidate = base[:32 - len(suffix)] + suffix
                if candidate not in used_keys:
                    key = candidate
                    break
        used_keys.add(key)
        roles.append({"key": key, "label": label, "group": group})
    return roles, None


ENDPOINT_SECRETS = {
    "smtp_host": ("smtp_pass",),
    "lldap_http_url": ("lldap_admin_password",),
    "lldap_url": ("lldap_admin_password", "reset_bind_password"),
}


def _endpoint_id(field: str, value) -> tuple:
    value = (value or "").strip()
    if field == "smtp_host":
        return (value.lower(),)
    if field == "app_url":
        return _url_identity(value, ("http", "https"))
    if field == "lldap_url":
        return _url_identity(value, ("ldap", "ldaps"))
    if field == "lldap_http_url":
        return _url_identity(value, ("http", "https"))
    return (value.lower(),)


def _current_password_ok(form) -> bool:
    if _admin_login_locked():
        return False
    current = form.get("admin_current_password", "")
    try:
        ok = (len(current) <= MAX_PASSWORD_LEN
              and check_password_hash(_conf.ADMIN_PASSWORD_HASH, current))
    except ValueError:
        ok = False
    if not ok:
        _record_admin_failure()
    return ok


SETTINGS_INFO_MESSAGES = (N_("Settings saved."), N_("Other sessions signed out."))
DASHBOARD_DONE_MESSAGES = {
    "access_removed": N_("Access removed: the account was removed from the groups granted by the portal."),
    "groups_updated": N_("Groups updated in LLDAP."),
    "group_saved": N_("Group settings saved."),
    "deleted": N_("Account deleted from LLDAP."),
}


def _group_label_map() -> dict:
    """Map lowercased group UUID (or legacy name) -> optional friendly label."""
    out = {}
    try:
        meta = all_group_meta()
    except DataDirError as e:
        logging.getLogger("app").warning("group metadata unavailable: %s", e)
        meta = {}
    for k, v in meta.items():
        if v.get("label"):
            out[k] = v["label"]
    for role in _conf.APP_ROLES:
        ref = (role.get("group") or "").strip().lower()
        label = (role.get("label") or "").strip()
        if ref and label and ref not in out:
            out[ref] = label
    return out


def _format_invite_apps(raw_apps: str, groups_by_uuid: dict, label_map: dict,
                        stubs_by_id: dict = None) -> str:
    """Format stored comma-separated invite apps (UUIDs, stub refs or legacy keys) for admin."""
    parts = [p.strip() for p in (raw_apps or "").split(",") if p.strip()]
    out = []
    for p in parts:
        if is_stub_ref(p):
            sid = stub_id_from_ref(p)
            stub = (stubs_by_id or {}).get(sid)
            if stub:
                out.append(f"{stub['name']} ({_('bundle')})")
            else:
                out.append(p)
            continue
        key = p.lower()
        if key in groups_by_uuid:
            name = groups_by_uuid[key]
            label = label_map.get(key) or label_map.get(name.lower())
            out.append(f"{label} ({name})" if label else name)
        else:
            out.append(p)
    return ", ".join(out) or "-"


def _admin_dashboard(error=None, new_link=None, status=200, info=None):
    sync_accounts()
    invites = list_invites()
    by_invite = accounts_by_invite()
    label_map = _group_label_map()
    groups_by_uuid = {}
    available_groups = []
    groups_loaded = False
    try:
        available_groups = lldap_list_groups()
        groups_loaded = True
        sync_groups(groups=available_groups)
        for g in available_groups:
            if g.get("uuid"):
                groups_by_uuid[g["uuid"].lower()] = g["name"]
    except Exception:
        groups_loaded = False
    try:
        stub_list = list_stub_groups()
    except DataDirError:
        stub_list = []
    stubs_by_id = {s["id"]: s for s in stub_list}
    for inv in invites:
        inv["accounts"] = by_invite.get(inv["id"], [])
        if groups_loaded or stubs_by_id:
            formatted = _format_invite_apps(inv["apps"], groups_by_uuid, label_map, stubs_by_id)
            inv["apps"] = formatted
            inv["apps_list"] = [p.strip() for p in formatted.split(",") if p.strip() and p.strip() != "-"]
    apps = [(stub_ref(s["id"]), f"{s['name']} ({_('bundle')})") for s in stub_list]
    if groups_loaded:
        for g in available_groups:
            if not g.get("uuid"):
                continue
            label = label_map.get(g["uuid"].lower()) or label_map.get(g["name"].lower())
            display = f"{label} ({g['name']})" if label else g["name"]
            apps.append((g["uuid"], display))
    else:
        apps.extend((k, v["label"]) for k, v in _conf.APP_GROUPS.items())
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
        apps=apps,
        lang_choices=_conf.LANG_CHOICES,
        default_mail_lang=get_mail_lang(),
        groups_loaded=groups_loaded,
        roles=list(_conf.APP_ROLES),
        error=error, new_link=new_link,
        status_items=config_status(), config_ok=all(ok for _, ok in config_status()),
        settings_saved=os.path.exists(SETTINGS_PATH),
        settings_path=SETTINGS_PATH,
    ), status)


def _admin_accounts_page(error=None, info=None, status=200):
    synced = sync_accounts(force=True)
    portal_accounts = list_accounts()
    portal_by_user = {a["username"].lower(): a for a in portal_accounts}
    available_groups = []
    group_overview = []
    accounts = []
    lldap_loaded = False
    try:
        lldap_users = lldap_list_users()
        available_groups = lldap_list_groups()
        lldap_loaded = True
    except Exception:
        lldap_users = None

    if lldap_loaded:
        counts = {g["id"]: 0 for g in available_groups}
        for u in lldap_users:
            username = u["username"]
            p = portal_by_user.get(username)
            groups = u["groups"]
            non_reserved = [(gid, name) for gid, name in groups
                            if not _is_reserved_group(gid, name)]
            for gid, _ in non_reserved:
                if gid in counts:
                    counts[gid] += 1
            if u["protected"]:
                state = "protected"
            elif non_reserved:
                state = "active"
            else:
                state = "access_removed"
            apps_label = ", ".join(name or str(gid) for gid, name in groups) or "-"
            raw_created = u.get("created") or ""
            created = raw_created[:16].replace("T", " ") if len(raw_created) >= 16 else (p["created"] if p else "-")
            accounts.append({
                "username": username,
                "uuid": u.get("uuid") or "",
                "display_name": u["display_name"],
                "email": u["email"] or (p["email"] if p else ""),
                "source": "invited" if p else "lldap",
                "invite_name": p["invite_name"] if p else "",
                "created": created,
                "groups": groups,
                "group_ids": [gid for gid, _ in non_reserved],
                "apps": apps_label,
                "protected": u["protected"],
                "state": state,
            })
        group_overview = [
            {"id": g["id"], "name": g["name"], "count": counts.get(g["id"], 0)}
            for g in available_groups
        ]
    else:
        for p in portal_accounts:
            accounts.append({
                **p,
                "uuid": "",
                "display_name": "",
                "source": "invited",
                "groups": [],
                "group_ids": list(p.get("group_ids") or []),
                "protected": False,
            })

    stats = {
        "total": len(accounts),
        "protected": sum(1 for a in accounts if a.get("protected")),
        "invited": sum(1 for a in accounts if a.get("source") == "invited"),
        "accounts": sum(1 for a in accounts if a["state"] == "active"),
        "accounts_total": len(portal_accounts),
    }
    lldap_web_url = _conf.LLDAP_PUBLIC_URL
    if not lldap_web_url.startswith(("http://", "https://")):
        lldap_web_url = ""
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="accounts",
        accounts=accounts, error=error, info=info,
        sync_failed=(synced is None or not lldap_loaded),
        lldap_loaded=lldap_loaded,
        lldap_web_url=lldap_web_url, lldap_configured=bool(_conf.LLDAP_HTTP_URL),
        available_groups=available_groups,
        group_overview=group_overview,
        stats=stats,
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
        "invite.html", app_name=_conf.APP_NAME, state="invalid", title=_("Service unavailable"),
        error=_("The settings file exists but cannot be read. Restore it from a backup or fix its "
                "permissions, then restart the container.")), 503)


def _smtp_summary() -> list:
    labels = {"starttls": "STARTTLS", "ssl": "SSL", "none": _("None")}
    return [
        (N_("Host"), _conf.SMTP_HOST or _("(empty)")),
        (N_("Port"), str(_conf.SMTP_PORT)),
        (N_("Security"), labels.get(_conf.SMTP_SECURITY, _conf.SMTP_SECURITY)),
        (N_("User"), _conf.SMTP_USER or _("(empty: no authentication attempted)")),
        (N_("Password"), _("set") if _conf.SMTP_PASS else _("(empty)")),
        (N_("Sender"), _conf.SMTP_FROM or _("(empty: the user is used as sender)")),
    ]


TAB_KEYS = ("general", "network", "smtp", "ldap", "reset", "turnstile", "admin", "diag")


def _requested_tab() -> str:
    tab = request.form.get("settings_tab") or request.args.get("tab") or ""
    return tab if tab in TAB_KEYS else "general"


def _admin_settings_page(cfg=None, error=None, info=None, status=200,
                         smtp_diagnostic=None, saved=None, highlight_fields=None):
    persisted = saved or get_settings()
    cfg = cfg or persisted
    hidden_keys = set(SECRET_KEYS) | {"admin_password_hash"}
    shown = {k: ("" if k in hidden_keys else v) for k, v in cfg.items()}
    saved_shown = {k: ("" if k in hidden_keys else v) for k, v in persisted.items()}
    try:
        available_groups = lldap_list_groups()
        groups_loaded = True
    except Exception:
        available_groups = []
        groups_loaded = False
    with force_locale(get_mail_lang()):
        mail_placeholders = {
            "mail_code_subject": _("[%(app)s] Verification code", app="{app}"),
            "mail_code_body": _("Hello {name}, here is your verification code for {app}:"),
            "mail_welcome_subject": _("[%(app)s] Your account is ready", app="{app}"),
            "mail_welcome_body": _("Hello {name}, your {app} account is ready. Keep this email handy to access the services available to you:"),
            "mail_access_change_subject": _("[%(app)s] Your access has changed", app="{app}"),
            "mail_access_change_body": _("Hello {name}, your access or service links on {app} have changed:"),
            "mail_groups_added_subject": _("[%(app)s] You were granted new access", app="{app}"),
            "mail_groups_added_body": _("Hello {name}, you were granted new access on {app}:"),
            "mail_groups_removed_subject": _("[%(app)s] Some of your access was removed", app="{app}"),
            "mail_groups_removed_body": _("Hello {name}, some of your access on {app} was removed:"),
            "mail_links_added_subject": _("[%(app)s] New services are available", app="{app}"),
            "mail_links_added_body": _("Hello {name}, new services are now available to you on {app}:"),
            "mail_links_updated_subject": _("[%(app)s] Your service links were updated", app="{app}"),
            "mail_links_updated_body": _("Hello {name}, some of your service links on {app} were updated:"),
            "mail_links_removed_subject": _("[%(app)s] Some services were removed", app="{app}"),
            "mail_links_removed_body": _("Hello {name}, some services on {app} were removed:"),
            "mail_reset_subject": _("[%(app)s] Reset your password", app="{app}"),
            "mail_reset_body": _("Hello {name}, you asked to reset your {app} password. Click the button below:"),
        }
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="settings",
        values=shown,
        saved=saved_shown,
        has_secret={k: bool(cfg[k]) for k in SECRET_KEYS},
        smtp_choices=SMTP_SECURITY_CHOICES,
        lang_choices=_conf.LANG_CHOICES,
        mail_placeholders=mail_placeholders,
        status_items=config_status(cfg),
        settings_path=SETTINGS_PATH,
        settings_saved=os.path.exists(SETTINGS_PATH),
        data_dir=DATA_DIR,
        data_dir_writable=_data_dir_writable(),
        data_files=data_files_status(),
        smtp_diagnostic=smtp_diagnostic,
        smtp_summary=_smtp_summary() if smtp_diagnostic else None,
        roles=resolve_roles(cfg),
        available_groups=available_groups,
        groups_loaded=groups_loaded,
        max_roles=MAX_ROLES,
        turnstile_active=bool(cfg["turnstile_site_key"]
                              and cfg["turnstile_secret_key"] and cfg["app_url"]),
        tab=_requested_tab(),
        highlight_fields=highlight_fields or (),
        audit_formats=AUDIT_LOG_FORMATS,
        session_since=time.strftime("%Y-%m-%d %H:%M",
                                    time.localtime(session.get("since") or time.time())),
        session_ip=session.get("ip") or "",
        error=error, info=info,
    ), status)


_pending_links: dict = {}  # nonce -> (url, expires_monotonic)
_pending_links_lock = threading.Lock()


def _stash_new_link(url: str) -> str:
    now = time.monotonic()
    nonce = secrets.token_urlsafe(16)
    with _pending_links_lock:
        for k, (_, exp) in list(_pending_links.items()):
            if exp <= now:
                _pending_links.pop(k, None)
        _pending_links[nonce] = (url, now + 60)
    return nonce


def _pop_new_link(nonce):
    if not nonce:
        return None
    now = time.monotonic()
    with _pending_links_lock:
        entry = _pending_links.pop(nonce, None)
    if not entry or entry[1] <= now:
        return None
    return entry[0]


@app.route("/admin", methods=["GET"])
def admin_home():
    if not _is_admin():
        if not _conf.ADMIN_PASSWORD_HASH:
            if _conf.SETTINGS_UNREADABLE:
                return _setup_blocked_page()
            return _admin_setup_page()
        return _admin_login_page()
    new_link = _pop_new_link(session.pop("new_link_id", None))
    return _admin_dashboard(new_link=new_link)


@app.route("/admin/setup", methods=["POST"])
@limiter.limit("5 per minute; 20 per hour")
@_serialized_settings
def admin_setup():
    ip = get_client_ip()
    if _conf.ADMIN_PASSWORD_HASH:
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        audit("admin_setup", "origin_rejected", ip)
        return _("Origin not allowed."), 403

    if _conf.SETTINGS_UNREADABLE:
        audit("admin_setup", "failed", ip, reason="settings_unreadable")
        return _setup_blocked_page()

    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm", "")

    problem = None
    if not USERNAME_RE.fullmatch(username):
        problem = _("Invalid username: 3 to 32 characters, lowercase letters, digits, "
                    "dot, hyphen or underscore.")
    elif password != confirm:
        problem = _("The two passwords do not match.")
    elif password_policy_problem(password) is not None:
        problem = password_policy_problem(password)
    elif len(password) > MAX_PASSWORD_LEN or CONTROL_CHARS_RE.search(password):
        problem = _("Invalid password.")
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
_ADMIN_FAILS_LOCK = threading.Lock()


def _admin_login_locked() -> bool:
    now = time.monotonic()
    with _ADMIN_FAILS_LOCK:
        while _ADMIN_FAILS and now - _ADMIN_FAILS[0] > ADMIN_FAIL_WINDOW:
            _ADMIN_FAILS.pop(0)
        return len(_ADMIN_FAILS) >= ADMIN_FAIL_MAX


def _record_admin_failure():
    now = time.monotonic()
    with _ADMIN_FAILS_LOCK:
        while _ADMIN_FAILS and now - _ADMIN_FAILS[0] > ADMIN_FAIL_WINDOW:
            _ADMIN_FAILS.pop(0)
        _ADMIN_FAILS.append(now)


@app.route("/admin/login", methods=["POST"])
@limiter.limit("5 per minute; 20 per hour")
def admin_login():
    ip = get_client_ip()
    if not _conf.ADMIN_PASSWORD_HASH:
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        audit("admin_login", "origin_rejected", ip)
        return _("Origin not allowed."), 403

    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password", "")
    if _admin_login_locked():
        audit("admin_login", "locked", ip, username=username)
        return _admin_login_page(
            error=_("Invalid username or password."),
            username=username, status=429)
    if len(password) > MAX_PASSWORD_LEN:
        audit("admin_login", "failed", ip, username=username, reason="too_long")
        return _admin_login_page(
            error=_("Invalid username or password."),
            username=username, status=401)
    user_ok = hmac.compare_digest(username.encode(), _conf.ADMIN_USERNAME.encode())
    try:
        pass_ok = check_password_hash(_conf.ADMIN_PASSWORD_HASH, password)
    except ValueError:
        pass_ok = False
    if not (user_ok and pass_ok):
        _record_admin_failure()
        audit("admin_login", "failed", ip, username=username)
        return _admin_login_page(
            error=_("Invalid username or password."),
            username=username, status=401)
    if _admin_login_locked():
        audit("admin_login", "locked", ip, username=username)
        return _admin_login_page(
            error=_("Invalid username or password."),
            username=username, status=429)
    _open_admin_session(_conf.ADMIN_USERNAME)
    audit("admin_login", "ok", ip, username=username)
    return redirect(url_for("admin_home"))


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    if not _origin_ok():
        return _("Origin not allowed."), 403
    _close_admin_session()
    return redirect(url_for("admin_home"))


@app.route("/admin/settings", methods=["GET"])
def admin_settings():
    if not _is_admin():
        return redirect(url_for("admin_home"))
    info = request.args.get("info")
    return _admin_settings_page(
        info=_(info) if info in SETTINGS_INFO_MESSAGES else None)


@app.route("/admin/settings", methods=["POST"])
@limiter.limit("20 per hour")
@_serialized_settings
def admin_save_settings():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        audit("settings", "origin_rejected", ip)
        return _("Origin not allowed."), 403

    persisted = get_settings()
    cfg = dict(persisted)
    form = request.form

    def fail(message, status=400, highlight_fields=None):
        return _admin_settings_page(cfg, error=message, status=status, saved=persisted,
                                    highlight_fields=highlight_fields)

    old_security = cfg["smtp_security"]

    for key in SETTINGS_TEXT_FIELDS:
        if key in form:
            cfg[key] = CONTROL_CHARS_RE.sub(" ", form.get(key) or "").strip()

    for key, limit in FIELD_MAX_LENGTH.items():
        if len(cfg.get(key) or "") > limit:
            return fail(_("Value too long: %(field)s (maximum %(n)s characters).",
                          field=key, n=limit))

    for key, (lo, hi) in SETTINGS_INT_FIELDS.items():
        raw = (form.get(key) or "").strip()
        if raw == "":
            continue
        try:
            value = int(raw)
        except ValueError:
            if key == "lldap_poll_interval":
                return fail(_("Invalid numeric value: %(field)s, must be >= 1 and int.", field=key))
            return fail(_("Invalid numeric value: %(field)s.", field=key))
        if not lo <= value <= hi:
            if key == "lldap_poll_interval":
                return fail(_("Invalid numeric value: %(field)s, must be >= 1 and int.", field=key))
            return fail(_("Value out of range: %(field)s.", field=key))
        cfg[key] = value

    for key, default in (("accent_color", ACCENT_DEFAULT),
                         ("button_border_color", BUTTON_BORDER_DEFAULT),
                         ("mail_background_color", "#141416"),
                         ("mail_outer_color", "#121212"),
                         ("mail_text_color", "#ffffff")):
        if not cfg[key]:
            cfg[key] = default
        elif not HEX_COLOR_RE.fullmatch(cfg[key]):
            return fail(_("Invalid colour: use the form #rrggbb."))
    if cfg["mail_accent_color"] and not HEX_COLOR_RE.fullmatch(cfg["mail_accent_color"]):
        return fail(_("Invalid colour: use the form #rrggbb."))

    for key in MAIL_BODY_FIELDS:
        if key in form:
            text_value = (form.get(key) or "").replace("\r\n", "\n").replace("\r", "\n")
            cfg[key] = CONTROL_NO_NL_RE.sub(" ", text_value).strip()
    for key in MAIL_SUBJECT_FIELDS:
        if len(cfg[key] or "") > MAIL_SUBJECT_MAX:
            return fail(_("Email subject too long (max %(n)s characters).", n=MAIL_SUBJECT_MAX))
    for key in MAIL_BODY_FIELDS:
        if len(cfg[key] or "") > MAIL_BODY_MAX:
            return fail(_("Email text too long (max %(n)s characters).", n=MAIL_BODY_MAX))

    security = (form.get("smtp_security") or "").strip()
    if security in {k for k, _ in SMTP_SECURITY_CHOICES}:
        cfg["smtp_security"] = security

    log_format = (form.get("audit_log_format") or "").strip()
    if log_format in AUDIT_LOG_FORMATS:
        cfg["audit_log_format"] = log_format
    if "password_reset_enabled_present" in form:
        cfg["password_reset_enabled"] = form.get("password_reset_enabled") == "1"
    if "admin_public_present" in form:
        cfg["admin_public"] = form.get("admin_public") == "1"
    if "welcome_email_present" in form:
        cfg["welcome_email"] = form.get("welcome_email") == "1"
    if "notify_access_change_present" in form:
        cfg["notify_access_change"] = form.get("notify_access_change") == "1"
    for _notify_key in (
        "notify_groups_added", "notify_groups_removed",
        "notify_links_added", "notify_links_updated", "notify_links_removed",
    ):
        if f"{_notify_key}_present" in form:
            cfg[_notify_key] = form.get(_notify_key) == "1"
    if "notify_password_change_present" in form:
        cfg["notify_password_change"] = form.get("notify_password_change") == "1"

    if "smtp_port" in form:
        raw_port = (form.get("smtp_port") or "").strip()
        if raw_port == "" or (cfg["smtp_security"] != old_security
                              and int(raw_port) == SMTP_DEFAULT_PORTS.get(old_security)):
            cfg["smtp_port"] = SMTP_DEFAULT_PORTS.get(cfg["smtp_security"], 587)

    # Collect new secrets without mutating cfg: validation errors must still
    # show the previously saved state ("saved" tag) and not lose the typed value
    # silently on the next save.
    submitted_secrets = {}
    for key in SECRET_KEYS:
        new_value = (form.get(key) or "").strip()
        if new_value:
            if len(new_value) > 256:
                return fail(_("Value too long: %(field)s (maximum %(n)s characters).",
                              field=key, n=256))
            submitted_secrets[key] = new_value
    new_secrets = set(submitted_secrets)

    if cfg["default_lang"] not in SUPPORTED_LANGS:
        return fail(_("Invalid language: %(lang)s", lang=cfg["default_lang"]))
    cfg["mail_lang"] = (cfg.get("mail_lang") or "").strip().lower()
    if cfg["mail_lang"] and cfg["mail_lang"] not in SUPPORTED_LANGS:
        return fail(_("Invalid language: %(lang)s", lang=cfg["mail_lang"]))

    if cfg["smtp_from"] and (len(cfg["smtp_from"]) > 254
                             or not EMAIL_RE.fullmatch(cfg["smtp_from"])):
        return fail(_("Invalid sender email address."))

    url_specs = (
        ("app_url", ("http", "https"), False, N_("Invalid public URL: e.g. https://auth.example.com")),
        ("lldap_url", ("ldap", "ldaps"), False, N_("Invalid LDAP URL: e.g. ldap://lldap:3890")),
        ("lldap_http_url", ("http", "https"), False, N_("Invalid GraphQL URL: e.g. http://lldap:17170")),
        ("lldap_public_url", ("http", "https"), False,
         N_("Invalid LLDAP public URL: e.g. https://lldap.example.com")),
        ("logo_url", ("https",), True, N_("Invalid logo URL: it must start with https://")),
        ("service_url", ("https",), False, N_("Invalid service link: it must start with https://")),
        ("login_url", ("https",), False, N_("Invalid sign-in page: e.g. https://auth.example.com")),
    )
    for key, schemes, allow_query, message in url_specs:
        try:
            _parse_setting_url(cfg.get(key), schemes, allow_query)
        except ValueError:
            return fail(_(message))

    proxy_values = []
    for part in (cfg["trusted_proxies"] or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            network = ipaddress.ip_network(part, strict=True)
            if network.prefixlen == 0:
                raise ValueError("too broad")
            proxy_values.append(str(network))
        except ValueError:
            return fail(_("Invalid proxy network: %(part)s", part=part))
    proxy_identity = tuple(proxy_values)

    # A stored secret is never sent to a new destination unless it is typed
    # again: otherwise a hijacked admin session could point the SMTP or LLDAP
    # address at its own server and collect the saved passwords.
    for endpoint, secrets_needed in ENDPOINT_SECRETS.items():
        extra = ("smtp_port", "smtp_security") if endpoint == "smtp_host" else ()
        if _endpoint_id(endpoint, cfg.get(endpoint)) + tuple(str(cfg.get(k)) for k in extra) == \
                _endpoint_id(endpoint, persisted.get(endpoint)) + tuple(str(persisted.get(k)) for k in extra):
            continue
        missing = [k for k in secrets_needed
                   if persisted.get(k) and k not in new_secrets]
        if missing:
            return fail(_("Changing %(field)s requires typing the related password(s) "
                          "again: %(secrets)s.", field=endpoint,
                          secrets=", ".join(missing)),
                        highlight_fields=missing)

    for key in ("reset_bind_user", "lldap_admin_username"):
        if cfg.get(key) and not SERVICE_ACCOUNT_RE.fullmatch(cfg[key]):
            return fail(_("Invalid account name: %(field)s.", field=key))

    effective_site = cfg["turnstile_site_key"]
    effective_secret = submitted_secrets.get("turnstile_secret_key",
                                             cfg.get("turnstile_secret_key") or "")
    if effective_site and not TURNSTILE_SITE_KEY_RE.fullmatch(effective_site):
        return fail(_("Invalid Turnstile site key (letters, digits, - and _)."))
    if len(effective_secret) > 256:
        return fail(_("Invalid Turnstile secret key."))
    if effective_site and effective_secret and not cfg["app_url"]:
        return fail(_("Set the public URL before enabling Turnstile."))

    admin_user = (form.get("admin_username") or "").strip().lower()
    new_pass = form.get("admin_new_password", "")
    old_proxy = persisted.get("trusted_proxies") or ""
    try:
        old_proxy_values = []
        for part in old_proxy.replace(";", ",").split(","):
            part = part.strip()
            if part:
                old_proxy_values.append(str(ipaddress.ip_network(part, strict=True)))
        old_proxy_identity = tuple(old_proxy_values)
    except ValueError:
        old_proxy_identity = ("",)
    app_url_changed = (_url_identity(cfg["app_url"], ("http", "https"))
                       != _url_identity(persisted.get("app_url"), ("http", "https")))
    need_step_up = (
        (admin_user and admin_user != _conf.ADMIN_USERNAME)
        or bool(new_pass)
        or app_url_changed
        or proxy_identity != old_proxy_identity
        or cfg["admin_public"] != persisted["admin_public"])
    if need_step_up and not _current_password_ok(form):
        audit("settings", "failed", ip, admin=_conf.ADMIN_USERNAME,
              reason="current_password")
        if _admin_login_locked():
            return fail(_("Too many attempts. Try again later."), status=429)
        return fail(_(STEP_UP_MESSAGE))

    if admin_user:
        if not USERNAME_RE.fullmatch(admin_user):
            return fail(_("Invalid admin username: 3 to 32 characters."))
        cfg["admin_username"] = admin_user

    if new_pass:
        if new_pass != form.get("admin_confirm_password", ""):
            return fail(_("The two passwords do not match."))
        policy = password_policy_problem(new_pass)
        if policy:
            return fail(policy)
        if len(new_pass) > MAX_PASSWORD_LEN or CONTROL_CHARS_RE.search(new_pass):
            return fail(_("Invalid password."))
        cfg["admin_password_hash"] = generate_password_hash(new_pass)

    if ROLE_FIELD_LABEL in form:
        roles, role_error = _roles_from_form(form)
        if role_error:
            return fail(role_error)
        cfg["roles"] = roles_value(roles)

    cfg.update(submitted_secrets)
    update_settings(cfg)
    notify_poll_interval_changed()
    if _is_admin():
        session["admin_user"] = cfg["admin_username"]
    audit("settings", "saved", ip, admin=cfg["admin_username"])
    if cfg["admin_public"] != persisted["admin_public"]:
        audit("settings", "admin_public_on" if cfg["admin_public"] else "admin_public_off",
              ip, admin=cfg["admin_username"])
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
        return _("Origin not allowed."), 403

    to_email = (request.form.get("test_email") or "").strip().lower()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        return _admin_settings_page(error=_("Invalid email address."), status=400)
    try:
        send_test_email(to_email)
    except Exception as e:
        detail = _smtp_error_detail(e)
        with force_locale("en"):
            audit_detail = _smtp_error_detail(e)
        audit("settings", "mail_failed", ip, error=type(e).__name__,
              detail=audit_detail)
        return _admin_settings_page(
            error=_("Sending failed (%(error)s). %(detail)s", error=type(e).__name__, detail=detail),
            smtp_diagnostic=detail,
            status=502)
    audit("settings", "test_mail_sent", ip)
    return _admin_settings_page(info=_("Test email sent to %(to)s.", to=to_email))


@app.route("/admin/invites", methods=["POST"])
@limiter.limit("60 per hour")
def admin_create_invite():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403

    selected = [(a or "").strip() for a in request.form.getlist("apps") if (a or "").strip()]
    try:
        valid_uuids = {g["uuid"].lower() for g in lldap_list_groups() if g.get("uuid")}
    except Exception:
        valid_uuids = set()
    try:
        valid_stub_ids = {s["id"] for s in list_stub_groups()}
    except DataDirError:
        valid_stub_ids = set()
    apps = sorted({
        (stub_ref(stub_id_from_ref(a)) if is_stub_ref(a)
         else (a.lower() if a.lower() in valid_uuids else a))
        for a in selected
        if (is_stub_ref(a) and stub_id_from_ref(a) in valid_stub_ids)
        or a.lower() in valid_uuids
        or a in _conf.APP_GROUPS
    })
    if not apps:
        return _admin_dashboard(error=_("Choose at least one group."), status=400)
    name = clean_invite_name(request.form.get("name"))
    try:
        uses = int(request.form.get("uses", "1"))
        days = int(request.form.get("days", "7"))
    except ValueError:
        return _admin_dashboard(error=_("Invalid values."), status=400)
    if not (1 <= uses <= 100 and 1 <= days <= 365):
        return _admin_dashboard(error=_("Uses: 1 to 100. Duration: 1 to 365 days."),
                                status=400)

    invite_lang = (request.form.get("lang") or "").strip().lower()
    if invite_lang and invite_lang not in SUPPORTED_LANGS:
        return _admin_dashboard(error=_("Invalid language: %(lang)s", lang=invite_lang),
                                status=400)

    inv_id, code = create_invite(apps, uses, days, name, lang=invite_lang)
    audit("invite_create", "created", ip, invite=inv_id, name=name or None,
          apps=",".join(apps), uses=uses, days=days, lang=invite_lang or None)
    base = _conf.APP_URL or request.host_url.rstrip("/")
    session["new_link_id"] = _stash_new_link(f"{base}/invite/{code}")
    return redirect(url_for("admin_home"))


@app.route("/admin/invites/purge", methods=["POST"])
@limiter.limit("60 per hour")
def admin_purge_invites():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    removed = purge_inactive_invites()
    audit("invite_purge", "purged", ip, removed=removed,
          admin=_conf.ADMIN_USERNAME)
    return redirect(url_for("admin_home"))


@app.route("/admin/invites/revoke-all", methods=["POST"])
@limiter.limit("60 per hour")
def admin_revoke_all_invites():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    revoked = revoke_all_invites()
    audit("invite_revoke_all", "revoked", ip, revoked=revoked,
          admin=_conf.ADMIN_USERNAME)
    return redirect(url_for("admin_home"))


@app.route("/admin/invites/<inv_id>/revoke", methods=["POST"])
@limiter.limit("120 per hour")
def admin_revoke_invite(inv_id):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    if not INVITE_ID_RE.fullmatch(inv_id):
        abort(404)
    if revoke_invite(inv_id):
        audit("invite_revoke", "revoked", ip, invite=inv_id)
    return redirect(url_for("admin_home"))


@app.route("/admin/invites/<inv_id>/regenerate", methods=["POST"])
@limiter.limit("60 per hour")
def admin_regenerate_invite(inv_id):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    if not INVITE_ID_RE.fullmatch(inv_id):
        abort(404)
    code = regenerate_invite(inv_id)
    if not code:
        return _admin_dashboard(error=_("This invitation can no longer be regenerated."), status=409)
    audit("invite_regenerate", "regenerated", ip, invite=inv_id, admin=_conf.ADMIN_USERNAME)
    base = _conf.APP_URL or request.host_url.rstrip("/")
    session["new_link_id"] = _stash_new_link(f"{base}/invite/{code}")
    return redirect(url_for("admin_home"))


def _lldap_down_page():
    return _admin_accounts_page(
        error=_("LLDAP could not be reached. Try again in a few moments."), status=502)


def _managed_account_or_404(user_uuid: str):
    """Resolve an account strictly by its immutable LLDAP UUID.

    Returns ``(username, portal_account_or_none)``.
    """
    raw = (user_uuid or "").strip().lower()
    if not UUID_RE.fullmatch(raw):
        abort(404)
    try:
        users = lldap_list_users()
    except Exception:
        abort(_lldap_down_page())
    for u in users:
        if (u.get("uuid") or "").lower() == raw:
            username = u["username"]
            return username, get_account(username)
    abort(404)


def _build_account_row(u: dict, portal_by_user: dict) -> dict:
    username = u["username"]
    p = portal_by_user.get(username)
    groups = u["groups"]
    non_reserved = [(gid, name) for gid, name in groups
                    if not _is_reserved_group(gid, name)]
    if u["protected"]:
        state = "protected"
    elif non_reserved:
        state = "active"
    else:
        state = "access_removed"
    apps_label = ", ".join(name or str(gid) for gid, name in groups) or "-"
    raw_created = u.get("created") or ""
    created = raw_created[:16].replace("T", " ") if len(raw_created) >= 16 else (p["created"] if p else "-")
    return {
        "username": username,
        "uuid": u.get("uuid") or "",
        "display_name": u["display_name"],
        "email": u["email"] or (p["email"] if p else ""),
        "source": "invited" if p else "lldap",
        "invite_name": p["invite_name"] if p else "",
        "created": created,
        "groups": groups,
        "group_ids": [gid for gid, _ in non_reserved],
        "apps": apps_label,
        "protected": u["protected"],
        "state": state,
    }


def _granted_group_ids(acc: dict, available_groups: list) -> set:
    """Groups the portal gave to this account, resolved against the live group list."""
    if not acc:
        return set()
    granted = set()
    for gid in acc.get("group_ids") or []:
        try:
            granted.add(int(gid))
        except (TypeError, ValueError):
            pass
    by_uuid = {}
    by_name = {}
    for g in available_groups:
        gid = g.get("id")
        if gid is None:
            continue
        if g.get("uuid"):
            by_uuid[str(g["uuid"]).strip().lower()] = int(gid)
        if g.get("name"):
            by_name[str(g["name"]).strip().lower()] = int(gid)
    for app_key in acc.get("apps") or []:
        role = _conf.APP_GROUPS.get(app_key)
        ref = (role["group"] if role is not None else app_key or "").strip()
        if not ref:
            continue
        ref_lower = ref.lower()
        if ref.isdigit() and ref.isascii() and int(ref) > 0:
            granted.add(int(ref))
        elif ref_lower in by_uuid:
            granted.add(by_uuid[ref_lower])
        elif ref_lower in by_name:
            granted.add(by_name[ref_lower])
    return granted


def _admin_account_detail_page(user_uuid: str, error=None, info=None, status=200):
    raw = (user_uuid or "").strip().lower()
    if not UUID_RE.fullmatch(raw):
        abort(404)
    portal_accounts = list_accounts()
    portal_by_user = {a["username"].lower(): a for a in portal_accounts}
    available_groups = []
    acc = None
    lldap_loaded = False
    try:
        lldap_users = lldap_list_users()
        available_groups = lldap_list_groups()
        lldap_loaded = True
        for u in lldap_users:
            if (u.get("uuid") or "").lower() == raw:
                acc = _build_account_row(u, portal_by_user)
                raw_acc = get_account(acc["username"])
                if raw_acc:
                    granted_ids = _granted_group_ids(raw_acc, available_groups)
                    acc["granted_groups"] = [
                        name or str(gid)
                        for gid, name in acc["groups"]
                        if gid in granted_ids and not _is_reserved_group(gid, name)
                    ]
                else:
                    acc["granted_groups"] = []
                break
    except Exception:
        return _lldap_down_page()
    if acc is None:
        abort(404)
    try:
        stubs = list_stub_groups()
    except DataDirError:
        stubs = []
    gid_by_uuid = {(g.get("uuid") or "").lower(): g["id"] for g in available_groups if g.get("uuid")}
    gname_by_uuid = {(g.get("uuid") or "").lower(): g["name"] for g in available_groups if g.get("uuid")}
    stub_choices = []
    stub_grant_map = {}
    for s in stubs:
        gids = [gid_by_uuid[gu] for gu in s["groups"] if gu in gid_by_uuid]
        gnames = [gname_by_uuid[gu] for gu in s["groups"] if gu in gname_by_uuid]
        is_member = raw in s["members"]
        stub_choices.append({
            "id": s["id"],
            "name": s["name"],
            "description": s["description"],
            "member": is_member,
            "group_ids": gids,
            "group_names": gnames,
        })
        if is_member:
            for gid in gids:
                stub_grant_map.setdefault(gid, []).append(s["name"])
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="account_detail",
        acc=acc, available_groups=available_groups, lldap_loaded=lldap_loaded,
        stub_choices=stub_choices, stub_grant_map=stub_grant_map,
        error=error, info=info,
    ), status)


def _admin_groups_page(error=None, info=None, status=200):
    legacy_labels = {}
    for role in _conf.APP_ROLES:
        ref = (role.get("group") or "").strip().lower()
        lbl = (role.get("label") or "").strip()
        if ref and lbl:
            legacy_labels[ref] = lbl
    groups = []
    lldap_loaded = False
    try:
        raw_groups = lldap_list_groups(include_reserved=True)
        users = lldap_list_users()
        lldap_loaded = True
        sync_groups(groups=raw_groups, users=users)
    except Exception:
        raw_groups = []
        users = []
    try:
        meta = all_group_meta()
    except DataDirError as e:
        # Keep the page usable: labels and links are missing, LLDAP data is not.
        meta = {}
        error = error or _("groups.json cannot be read, so labels and links are not shown. Fix or delete this file in the data folder. [detail: %(error)s]", error=e)
    if lldap_loaded:
        counts = {g["id"]: 0 for g in raw_groups}
        for u in users:
            for gid, _name in u["groups"]:
                if gid in counts:
                    counts[gid] += 1
        for g in raw_groups:
            uid = (g.get("uuid") or "").lower()
            protected = bool(g.get("protected"))
            m = {} if protected else (meta.get(uid) or {})
            label = "" if protected else (m.get("label") or legacy_labels.get(uid) or legacy_labels.get(g["name"].lower()) or "")
            groups.append({
                "id": g["id"],
                "uuid": uid,
                "name": g["name"],
                "label": label,
                "members": counts.get(g["id"], 0),
                "links_count": len(m.get("links") or []),
                "protected": protected,
            })
    stats = {
        "total": len(groups),
        "protected": sum(1 for g in groups if g["protected"]),
        "labeled": sum(1 for g in groups if g["label"]),
        "with_links": sum(1 for g in groups if g["links_count"] > 0),
    }
    lldap_web_url = _conf.LLDAP_PUBLIC_URL
    if not lldap_web_url.startswith(("http://", "https://")):
        lldap_web_url = ""
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="groups",
        groups=groups, lldap_loaded=lldap_loaded, stats=stats,
        lldap_web_url=lldap_web_url, lldap_configured=bool(_conf.LLDAP_HTTP_URL),
        error=error, info=info,
    ), status)


def _admin_group_detail_page(group_uuid: str, error=None, info=None, status=200):
    raw = (group_uuid or "").strip().lower()
    if not UUID_RE.fullmatch(raw):
        abort(404)
    try:
        raw_groups = lldap_list_groups()
        users = lldap_list_users()
    except Exception:
        abort(502)
    target = next((g for g in raw_groups if (g.get("uuid") or "").lower() == raw), None)
    if target is None:
        abort(404)
    members = [
        {"username": u["username"], "uuid": u.get("uuid") or "",
         "display_name": u["display_name"], "email": u["email"]}
        for u in users
        if any(gid == target["id"] for gid, _ in u["groups"])
    ]
    m = get_group_meta(raw)
    group = {
        "id": target["id"],
        "uuid": raw,
        "name": target["name"],
        "label": m.get("label") or "",
        "links": list(m.get("links") or []),
        "members": members,
    }
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="group_detail",
        group=group, error=error, info=info,
    ), status)


@app.route("/admin/groups", methods=["GET"])
def admin_groups():
    if not _is_admin():
        return redirect(url_for("admin_home"))
    done = request.args.get("done")
    return _admin_groups_page(
        info=_(DASHBOARD_DONE_MESSAGES[done]) if done in DASHBOARD_DONE_MESSAGES else None)


@app.route("/admin/groups/<group_uuid>", methods=["GET"])
def admin_group_detail(group_uuid):
    if not _is_admin():
        return redirect(url_for("admin_home"))
    done = request.args.get("done")
    return _admin_group_detail_page(
        group_uuid,
        info=_(DASHBOARD_DONE_MESSAGES[done]) if done in DASHBOARD_DONE_MESSAGES else None)


@app.route("/admin/groups/<group_uuid>", methods=["POST"])
@limiter.limit("60 per hour")
def admin_group_save(group_uuid):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    raw = (group_uuid or "").strip().lower()
    if not UUID_RE.fullmatch(raw):
        abort(404)
    try:
        raw_groups = lldap_list_groups()
    except Exception:
        return _admin_groups_page(error=_("LLDAP could not be reached. Try again in a few moments."),
                                  status=502)
    target = next((g for g in raw_groups if (g.get("uuid") or "").lower() == raw), None)
    if target is None:
        abort(404)
    label = (request.form.get("label") or "").strip()[:ROLE_LABEL_MAX]
    link_labels = request.form.getlist("link_label")
    link_urls = request.form.getlist("link_url")
    link_info_urls = request.form.getlist("link_info_url")
    links = []
    for i, raw_url in enumerate(link_urls):
        url = (raw_url or "").strip()
        lbl = ((link_labels[i] if i < len(link_labels) else "") or "").strip()
        info_url = ((link_info_urls[i] if i < len(link_info_urls) else "") or "").strip()
        if not url and not lbl and not info_url:
            continue
        if not url:
            return _admin_group_detail_page(
                raw, error=_("Every service link needs a URL."), status=400)
        try:
            _parse_setting_url(url, ("https",), allow_query=True)
        except ValueError:
            return _admin_group_detail_page(
                raw, error=_("Service link URLs must be valid https:// URLs."), status=400)
        if len(url) > SERVICE_LINK_MAX:
            return _admin_group_detail_page(
                raw, error=_("Service link too long (maximum %(n)s characters).", n=SERVICE_LINK_MAX),
                status=400)
        entry = {"label": lbl[:ROLE_LABEL_MAX], "url": url}
        if info_url:
            try:
                _parse_setting_url(info_url, ("https",), allow_query=True)
            except ValueError:
                return _admin_group_detail_page(
                    raw, error=_("Learn more URLs must be valid https:// URLs."), status=400)
            if len(info_url) > SERVICE_LINK_MAX:
                return _admin_group_detail_page(
                    raw, error=_("Learn more URL too long (maximum %(n)s characters).", n=SERVICE_LINK_MAX),
                    status=400)
            entry["info_url"] = info_url
        links.append(entry)
    old_meta = get_group_meta(raw)
    old_links = old_meta.get("links") or []
    set_group_meta(raw, label, links)
    audit("group_meta", "saved", ip, group=target["name"], uuid=raw,
          label=label or None, links=len(links), admin=_conf.ADMIN_USERNAME)
    queue_group_links_change(raw, label or target["name"], old_links, links)
    return redirect(url_for("admin_group_detail", group_uuid=raw, done="group_saved"))


@app.route("/admin/accounts", methods=["GET"])
def admin_accounts():
    if not _is_admin():
        return redirect(url_for("admin_home"))
    done = request.args.get("done")
    return _admin_accounts_page(
        info=_(DASHBOARD_DONE_MESSAGES[done]) if done in DASHBOARD_DONE_MESSAGES else None)


@app.route("/admin/accounts/<user_uuid>", methods=["GET"])
def admin_account_detail(user_uuid):
    if not _is_admin():
        return redirect(url_for("admin_home"))
    done = request.args.get("done")
    return _admin_account_detail_page(
        user_uuid,
        info=_(DASHBOARD_DONE_MESSAGES[done]) if done in DASHBOARD_DONE_MESSAGES else None)


@app.route("/admin/accounts/<user_uuid>/groups", methods=["POST"])
@limiter.limit("60 per hour")
def admin_account_update_groups(user_uuid):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    username, acc = _managed_account_or_404(user_uuid)
    wanted_ids = set()
    for raw in request.form.getlist("group_ids"):
        val = (raw or "").strip()
        if not val.isascii() or not val.isdigit() or int(val) <= 0:
            return _admin_accounts_page(error=_("Invalid group selection."), status=400)
        gid = int(val)
        if gid in RESERVED_GROUP_IDS:
            audit("account_groups", "refused", ip, username=username, reason="reserved_group",
                  admin=_conf.ADMIN_USERNAME)
            return _admin_accounts_page(
                error=_("Reserved LLDAP groups cannot be changed here."), status=403)
        wanted_ids.add(gid)
    try:
        all_groups_list = lldap_list_groups()
        available = {g["id"]: g["name"] for g in all_groups_list}
        gid_by_uuid = {(g.get("uuid") or "").lower(): g["id"] for g in all_groups_list if g.get("uuid")}
        update_stubs = "stub_ids_present" in request.form
        wanted_stub_ids = []
        if update_stubs:
            try:
                stubs_now = list_stub_groups()
            except DataDirError:
                stubs_now = []
            stubs_by_id = {s["id"]: s for s in stubs_now}
            for raw_sid in request.form.getlist("stub_ids"):
                sid = (raw_sid or "").strip().lower()
                if sid in stubs_by_id and sid not in wanted_stub_ids:
                    wanted_stub_ids.append(sid)
            for sid in wanted_stub_ids:
                for gu in stubs_by_id[sid]["groups"]:
                    if gu in gid_by_uuid:
                        wanted_ids.add(gid_by_uuid[gu])
        unknown = sorted(wanted_ids - set(available))
        if unknown:
            return _admin_accounts_page(error=_("Unknown or reserved group selected."), status=400)
        groups = _guard_managed_user(username)
        current_ids = {gid for gid, name in groups if not _is_reserved_group(gid, name)}
        added = []
        removed = []
        for gid in sorted(wanted_ids - current_ids):
            _graphql(ADD_TO_GROUP, {"u": username, "g": gid})
            added.append(available[gid])
        for gid in sorted(current_ids - wanted_ids):
            _graphql(REMOVE_FROM_GROUP, {"u": username, "g": gid})
            removed.append(available.get(gid, str(gid)))
    except PermissionError as e:
        audit("account_groups", "refused", ip, username=username, reason=str(e),
              admin=_conf.ADMIN_USERNAME)
        return _admin_accounts_page(error=_("This account is protected and cannot be changed here."),
                                   status=403)
    except Exception as e:
        audit("account_groups", "ldap_failed", ip, username=username, error=type(e).__name__,
              admin=_conf.ADMIN_USERNAME)
        return _admin_accounts_page(error=_("LLDAP could not be reached. Try again in a few moments."),
                                   status=502)
    stubs_added, stubs_removed = ([], [])
    if update_stubs:
        stubs_added, stubs_removed = set_member_stubs(user_uuid, wanted_stub_ids)
    if acc is not None:
        set_account_state(username, "active" if wanted_ids else "access_removed")
    audit_extra = {}
    if stubs_added or stubs_removed:
        audit_extra["stubs_added"] = ",".join(stubs_added) or "none"
        audit_extra["stubs_removed"] = ",".join(stubs_removed) or "none"
    audit("account_groups", "updated", ip, username=username,
          added=",".join(added) or "none", removed=",".join(removed) or "none",
          admin=_conf.ADMIN_USERNAME, **audit_extra)
    if added or removed:
        try:
            users_now = lldap_list_users()
            groups_now = lldap_list_groups()
            meta_now = all_group_meta()
            user_email = next(
                (u.get("email") or "" for u in users_now if (u.get("username") or "").lower() == username.lower()),
                (acc or {}).get("email") or "",
            )
            by_name = {g["name"]: g for g in groups_now if g.get("name")}
            added_payload = []
            for gname in added:
                gobj = by_name.get(gname) or {}
                guuid = (gobj.get("uuid") or "").lower()
                gmeta = meta_now.get(guuid) or {}
                added_payload.append({
                    "name": gmeta.get("label") or gname,
                    "links": gmeta.get("links") or [],
                })
            removed_payload = []
            for gname in removed:
                gobj = by_name.get(gname) or {}
                guuid = (gobj.get("uuid") or "").lower()
                gmeta = meta_now.get(guuid) or {}
                removed_payload.append(gmeta.get("label") or gname)
            queue_user_groups_change(username, user_email, added_payload, removed_payload)
        except Exception:
            pass
    return redirect(url_for("admin_account_detail", user_uuid=user_uuid, done="groups_updated"))


@app.route("/admin/accounts/<user_uuid>/remove-access", methods=["POST"])
@limiter.limit("30 per hour")
def admin_account_remove_access(user_uuid):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    username, acc = _managed_account_or_404(user_uuid)
    if acc is None:
        return _admin_accounts_page(
            error=_("This account was not created through an invitation, so there are no portal-granted groups to remove."),
            status=400)
    try:
        current_groups = _guard_managed_user(username)
        # Raises when LLDAP is down, so a failed lookup is never reported as a success.
        groups_now = lldap_list_groups()
        granted_ids = set(_granted_group_ids(acc, groups_now))
        member_key = user_uuid.strip().lower()
        stub_uuids = {gu for s in list_stub_groups() if member_key in s["members"] for gu in s["groups"]}
        granted_ids |= {g["id"] for g in groups_now if g.get("uuid") in stub_uuids}
        removed = []
        for gid, name in current_groups:
            if gid in granted_ids and not _is_reserved_group(gid, name):
                _graphql(REMOVE_FROM_GROUP, {"u": username, "g": gid})
                removed.append(name or str(gid))
    except PermissionError as e:
        audit("account_access", "refused", ip, username=username, reason=str(e),
              admin=_conf.ADMIN_USERNAME)
        return _admin_accounts_page(error=_("This account is protected and cannot be changed here."),
                                   status=403)
    except Exception as e:
        audit("account_access", "ldap_failed", ip, username=username, error=type(e).__name__,
              admin=_conf.ADMIN_USERNAME)
        return _admin_accounts_page(error=_("LLDAP could not be reached. Try again in a few moments."),
                                   status=502)
    # Otherwise the next save of the account page would give the access back.
    set_member_stubs(user_uuid, [])
    if acc is not None:
        set_account_state(username, "access_removed")
    audit("account_access", "removed", ip, username=username, groups=",".join(removed) or "none",
          admin=_conf.ADMIN_USERNAME)
    if removed:
        user_email = (acc or {}).get("email") or ""
        queue_user_groups_change(username, user_email, [], removed)
    return redirect(url_for("admin_accounts", done="access_removed"))


@app.route("/admin/accounts/<user_uuid>/delete", methods=["POST"])
@limiter.limit("30 per hour")
def admin_account_delete(user_uuid):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    username, _acc = _managed_account_or_404(user_uuid)
    if request.form.get("confirm_username", "").strip().lower() != username:
        return _admin_accounts_page(error=_("Type the username to confirm the deletion."),
                                    status=400)
    try:
        _guard_managed_user(username)
        _graphql(DELETE_USER, {"u": username})
    except PermissionError as e:
        audit("account_delete", "refused", ip, username=username, reason=str(e),
              admin=_conf.ADMIN_USERNAME)
        return _admin_accounts_page(error=_("This account is protected and cannot be changed here."),
                                   status=403)
    except Exception as e:
        audit("account_delete", "ldap_failed", ip, username=username, error=type(e).__name__,
              admin=_conf.ADMIN_USERNAME)
        return _admin_accounts_page(error=_("LLDAP could not be reached. Try again in a few moments."),
                                   status=502)
    forget_resets(username)
    remove_accounts([username])
    set_member_stubs(user_uuid, [])
    audit("account_delete", "deleted", ip, username=username, admin=_conf.ADMIN_USERNAME)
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


def _canonical_ip(value):
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return None


def read_audit(filters: dict, limit: int, offset: int = 0):
    q = (filters.get("q") or "").lower()
    events, results, matched, entries = set(), set(), 0, []
    wanted_ip = filters.get("ip") or ""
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
        if wanted_ip:
            entry_ip = _canonical_ip(entry["ip"]) or entry["ip"]
            if entry_ip != wanted_ip:
                continue
        if q and q not in line.lower():
            continue
        if matched >= offset and len(entries) < limit:
            entries.append(entry)
        matched += 1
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
    canonical_ip = _canonical_ip(args.get("ip", ""))
    if canonical_ip:
        filters["ip"] = canonical_ip
    try:
        limit = int(args.get("limit", "100"))
    except ValueError:
        limit = 100
    if limit not in AUDIT_PAGE_SIZES:
        limit = 100
    try:
        offset = max(0, int(args.get("offset", "0")))
    except ValueError:
        offset = 0
    entries, matched, events, results = read_audit(filters, limit, offset)
    pages = max(1, (matched + limit - 1) // limit)
    page = min(pages, offset // limit + 1)
    prev_offset = max(0, offset - limit) if offset > 0 else None
    next_offset = offset + limit if offset + limit < matched else None
    for e in entries:
        e_ip = _canonical_ip(e["ip"])
        if e_ip:
            e["ip_link"] = url_for(
                "admin_audit", **{**{k: v for k, v in filters.items() if v},
                                  "limit": limit, "ip": e_ip})
        else:
            e["ip_link"] = None
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="audit",
        entries=entries, matched=matched, events=events, results=results,
        levels=AUDIT_LEVELS, filters=filters, limit=limit, page_sizes=AUDIT_PAGE_SIZES,
        offset=offset, prev_offset=prev_offset, next_offset=next_offset,
        page=page, pages=pages,
        audit_path=_conf.AUDIT_LOG_PATH, audit_exists=os.path.exists(_conf.AUDIT_LOG_PATH)))


@app.route("/admin/sessions/revoke", methods=["POST"])
@limiter.limit("10 per hour")
@_serialized_settings
def admin_revoke_sessions():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    user = _conf.ADMIN_USERNAME
    update_settings({"session_epoch": _conf.SESSION_EPOCH + 1})
    _open_admin_session(user)
    audit("admin_sessions", "revoked", ip, admin=user, epoch=_conf.SESSION_EPOCH)
    return redirect(url_for("admin_settings", tab="admin", info="Other sessions signed out."))


def _admin_stub_groups_page(error=None, info=None, status=200):
    stubs = []
    pending_sync = []
    file_error = None
    try:
        lldap_groups = lldap_list_groups()
        groups_by_uuid = {(g.get("uuid") or "").lower(): g.get("name") or "" for g in lldap_groups if g.get("uuid")}
        lldap_loaded = True
        sync_groups(groups=lldap_groups)
    except Exception:
        lldap_groups = []
        groups_by_uuid = {}
        lldap_loaded = False
    try:
        store = load_stub_store()
        pending_sync = list(store.get("pending_sync") or [])
        stubs = list_stub_groups()
    except DataDirError as e:
        file_error = _("stub_groups.json cannot be read. Fix or delete this file in the data folder. [detail: %(error)s]", error=e)
        error = error or file_error
    try:
        meta = all_group_meta()
    except DataDirError:
        meta = {}
    valid_uuids = set(groups_by_uuid) if lldap_loaded else None
    for s in stubs:
        s["group_names"] = [
            (meta.get(gu) or {}).get("label") or groups_by_uuid.get(gu) or f"{gu} ({_('deleted in LLDAP')})"
            for gu in s["groups"]
        ]
        s["derived_links"] = derived_links_for_stub(s, meta, valid_uuids=valid_uuids)
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="stub_groups",
        stubs=stubs,
        pending_sync=pending_sync,
        lldap_groups=lldap_groups,
        lldap_loaded=lldap_loaded,
        group_meta=meta,
        error=error, info=info,
    ), status)


def _admin_stub_group_detail_page(stub_id: str, error=None, info=None, preview=None,
                                  draft=None, status=200):
    stub = get_stub_group(stub_id)
    if stub is None:
        abort(404)
    try:
        lldap_groups = lldap_list_groups()
        lldap_users = lldap_list_users()
        lldap_loaded = True
        sync_groups(groups=lldap_groups, users=lldap_users)
    except Exception:
        lldap_groups = []
        lldap_users = []
        lldap_loaded = False
    if lldap_loaded:
        stub = get_stub_group(stub_id)
        if stub is None:
            abort(404)
    try:
        meta = all_group_meta()
    except DataDirError:
        meta = {}
    groups_by_uuid = {(g.get("uuid") or "").lower(): g for g in lldap_groups if g.get("uuid")}
    users_by_uuid = {(u.get("uuid") or "").lower(): u for u in lldap_users if u.get("uuid")}
    current_view = dict(stub)
    if draft is not None:
        current_view["name"] = draft["name"]
        current_view["description"] = draft["description"]
        current_view["groups"] = draft["groups"]
        current_view["members"] = draft["members"]
    missing_groups = [gu for gu in current_view["groups"] if lldap_loaded and gu not in groups_by_uuid]
    missing_members = [mu for mu in current_view["members"] if lldap_loaded and mu not in users_by_uuid]
    derived_links = derived_links_for_stub(current_view, meta, valid_uuids=set(groups_by_uuid) if lldap_loaded else None)
    group_choices = [
        (g["uuid"].lower(), ((meta.get(g["uuid"].lower()) or {}).get("label") or g["name"]))
        for g in lldap_groups if g.get("uuid")
    ]
    member_choices = [
        (u["uuid"].lower(), f"{u['username']} ({u['email']})" if u.get("email") else u["username"])
        for u in lldap_users if u.get("uuid") and not u.get("protected")
    ]
    group_member_counts = {}
    for u in lldap_users:
        for gid, _gname in (u.get("groups") or []):
            group_member_counts[gid] = group_member_counts.get(gid, 0) + 1
    portal_usernames = {a["username"].lower() for a in list_accounts()}
    current_group_set = set(current_view["groups"])
    current_member_set = set(current_view["members"])
    group_rows = []
    for g in lldap_groups:
        gu = (g.get("uuid") or "").lower()
        if not gu:
            continue
        gm = meta.get(gu) or {}
        group_rows.append({
            "uuid": gu,
            "name": g["name"],
            "label": gm.get("label") or g["name"],
            "member_count": group_member_counts.get(g["id"], 0),
            "links": [lnk.get("url") for lnk in (gm.get("links") or []) if lnk.get("url")],
            "info_links": [lnk.get("info_url") for lnk in (gm.get("links") or []) if lnk.get("info_url")],
            "assigned": gu in current_group_set,
        })
    member_rows = []
    for u in lldap_users:
        uu = (u.get("uuid") or "").lower()
        if not uu or u.get("protected"):
            continue
        member_rows.append({
            "uuid": uu,
            "username": u["username"],
            "email": u.get("email") or "",
            "source": "invited" if u["username"].lower() in portal_usernames else "lldap",
            "assigned": uu in current_member_set,
        })
    return make_response(render_template(
        "admin.html", app_name=_conf.APP_NAME, state="stub_group_detail",
        stub=current_view,
        stub_id=stub["id"],
        group_choices=group_choices,
        member_choices=member_choices,
        group_rows=group_rows,
        member_rows=member_rows,
        missing_groups=missing_groups,
        missing_members=missing_members,
        derived_links=derived_links,
        lldap_loaded=lldap_loaded,
        pending_sync=list_pending_sync(),
        preview=preview,
        error=error, info=info,
    ), status)


@app.route("/admin/stub-groups", methods=["GET"])
def admin_stub_groups():
    if not _is_admin():
        return redirect(url_for("admin_home"))
    done = request.args.get("done")
    msgs = {
        "created": _("Stub group created."),
        "deleted": _("Stub group deleted."),
        "retried": _("Pending sync retried."),
        "dismissed": _("Pending sync dismissed."),
    }
    return _admin_stub_groups_page(info=msgs.get(done))


@app.route("/admin/stub-groups", methods=["POST"])
@limiter.limit("60 per hour")
def admin_stub_group_create():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    name = (request.form.get("name") or "").strip()
    description = (request.form.get("description") or "").strip()
    group_uuids = [g.strip().lower() for g in request.form.getlist("groups") if g.strip()]
    try:
        available = {g["uuid"].lower() for g in lldap_list_groups() if g.get("uuid")}
        group_uuids = [g for g in group_uuids if g in available]
    except Exception:
        group_uuids = []
    try:
        sid = save_stub_group(None, name, description, group_uuids, [])
    except ValueError as e:
        return _admin_stub_groups_page(error=str(e), status=400)
    audit("stub_group", "created", ip, stub=name, uuid=sid,
          groups=len(group_uuids), admin=_conf.ADMIN_USERNAME)
    return redirect(url_for("admin_stub_group_detail", stub_id=sid, done="created"))


@app.route("/admin/stub-groups/<stub_id>", methods=["GET"])
def admin_stub_group_detail(stub_id):
    if not _is_admin():
        return redirect(url_for("admin_home"))
    done = request.args.get("done")
    msgs = {
        "created": _("Stub group created."),
        "saved": _("Stub group saved and synced to LLDAP."),
    }
    return _admin_stub_group_detail_page(stub_id, info=msgs.get(done))


@app.route("/admin/stub-groups/<stub_id>/preview", methods=["POST"])
def admin_stub_group_preview(stub_id):
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    stub = get_stub_group(stub_id)
    if stub is None:
        abort(404)
    intent = (request.form.get("intent") or "save").strip().lower()
    deleting = intent == "delete"
    name = stub["name"] if deleting else (request.form.get("name") or "").strip()
    description = stub["description"] if deleting else (request.form.get("description") or "").strip()
    new_groups = [] if deleting else [g.strip().lower() for g in request.form.getlist("groups") if g.strip()]
    new_members = [] if deleting else [m.strip().lower() for m in request.form.getlist("members") if m.strip()]
    try:
        all_stubs = load_stub_store()["stubs"]
        lldap_groups = lldap_list_groups()
        lldap_users = lldap_list_users()
    except Exception:
        return _admin_stub_group_detail_page(
            stub_id,
            error=_("LLDAP could not be reached. Try again in a few moments."),
            status=502,
        )
    valid_group_uuids = {(g.get("uuid") or "").lower() for g in lldap_groups if g.get("uuid")}
    if not deleting:
        new_groups = [g for g in new_groups if g in valid_group_uuids]
    plan = compute_stub_diff(stub_id, new_groups, new_members, all_stubs,
                             lldap_users, lldap_groups, deleting=deleting)
    draft = {"name": name, "description": description, "groups": new_groups, "members": new_members}
    return _admin_stub_group_detail_page(
        stub_id,
        preview={"intent": "delete" if deleting else "save", "plan": plan},
        draft=draft,
    )


@app.route("/admin/stub-groups/<stub_id>", methods=["POST"])
@limiter.limit("60 per hour")
def admin_stub_group_save(stub_id):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    stub = get_stub_group(stub_id)
    if stub is None:
        abort(404)
    name = (request.form.get("name") or "").strip()
    description = (request.form.get("description") or "").strip()
    new_groups = [g.strip().lower() for g in request.form.getlist("groups") if g.strip()]
    new_members = [m.strip().lower() for m in request.form.getlist("members") if m.strip()]
    try:
        all_stubs = load_stub_store()["stubs"]
        lldap_groups = lldap_list_groups()
        lldap_users = lldap_list_users()
    except Exception:
        return _admin_stub_group_detail_page(
            stub_id,
            error=_("LLDAP could not be reached. Try again in a few moments."),
            status=502,
        )
    valid_group_uuids = {(g.get("uuid") or "").lower() for g in lldap_groups if g.get("uuid")}
    new_groups = [g for g in new_groups if g in valid_group_uuids]
    plan = compute_stub_diff(stub_id, new_groups, new_members, all_stubs,
                             lldap_users, lldap_groups, deleting=False)
    try:
        save_stub_group(stub_id, name, description, new_groups, new_members)
    except ValueError as e:
        return _admin_stub_group_detail_page(stub_id, error=str(e), status=400)
    res = apply_stub_diff(plan, reason=f"stub_edit:{name}", ip=ip, admin_user=_conf.ADMIN_USERNAME)
    audit("stub_group", "saved", ip, stub=name, uuid=stub_id,
          applied=res["applied"], failed=len(res["failed"]), admin=_conf.ADMIN_USERNAME)
    if res["failed"]:
        return _admin_stub_group_detail_page(
            stub_id,
            error=_("Saved, but %(n)s LLDAP update(s) failed and were queued for retry.", n=len(res["failed"])),
            status=502,
        )
    return redirect(url_for("admin_stub_group_detail", stub_id=stub_id, done="saved"))


@app.route("/admin/stub-groups/<stub_id>/delete", methods=["POST"])
@limiter.limit("30 per hour")
def admin_stub_group_delete(stub_id):
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    stub = get_stub_group(stub_id)
    if stub is None:
        abort(404)
    try:
        all_stubs = load_stub_store()["stubs"]
        lldap_groups = lldap_list_groups()
        lldap_users = lldap_list_users()
    except Exception:
        return _admin_stub_group_detail_page(
            stub_id,
            error=_("LLDAP could not be reached. Try again in a few moments."),
            status=502,
        )
    plan = compute_stub_diff(stub_id, [], [], all_stubs, lldap_users, lldap_groups, deleting=True)
    res = apply_stub_diff(plan, reason=f"stub_deleted:{stub['name']}", ip=ip, admin_user=_conf.ADMIN_USERNAME)
    delete_stub_group_record(stub_id)
    audit("stub_group", "deleted", ip, stub=stub["name"], uuid=stub_id,
          applied=res["applied"], failed=len(res["failed"]), admin=_conf.ADMIN_USERNAME)
    if res["failed"]:
        return _admin_stub_groups_page(
            error=_("Deleted stub group, but %(n)s LLDAP removal(s) failed and were queued for retry.", n=len(res["failed"])),
            status=502,
        )
    return redirect(url_for("admin_stub_groups", done="deleted"))


@app.route("/admin/stub-groups/retry-sync", methods=["POST"])
@limiter.limit("30 per hour")
def admin_stub_groups_retry_sync():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    try:
        res = retry_pending_sync(ip=ip, admin_user=_conf.ADMIN_USERNAME)
    except Exception:
        return _admin_stub_groups_page(
            error=_("LLDAP could not be reached. Try again in a few moments."),
            status=502,
        )
    if res["failed"]:
        return _admin_stub_groups_page(
            error=_("Retried: %(applied)s applied, %(dropped)s resolved, %(failed)s still failing.",
                    applied=res["applied"], dropped=res["dropped"], failed=res["failed"]),
            status=502,
        )
    return redirect(url_for("admin_stub_groups", done="retried"))


@app.route("/admin/stub-groups/dismiss-sync", methods=["POST"])
@limiter.limit("30 per hour")
def admin_stub_groups_dismiss_sync():
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return _("Origin not allowed."), 403
    idx = request.form.get("index")
    dismiss_pending_sync(None if idx in (None, "", "all") else idx)
    return redirect(url_for("admin_stub_groups", done="dismissed"))
