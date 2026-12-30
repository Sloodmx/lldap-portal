"""Settings: environment defaults, settings.json, roles and runtime configuration."""

import ipaddress
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import unicodedata
from urllib.parse import urlparse

from flask_babel import gettext as _
from i18n import N_, set_default_language, set_mail_language

from portal.webapp import app
from portal.fsutil import atomic_write_text
from portal._lazy import LazyModule

_auditlog = LazyModule("portal.auditlog")

LOGO_URL = ""
ACCENT_DEFAULT = "#b10008"
ACCENT_COLOR = ACCENT_DEFAULT
BUTTON_BORDER_DEFAULT = "#2e2e2e"
BUTTON_BORDER_COLOR = BUTTON_BORDER_DEFAULT
HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{6}")
MAIL_TEMPLATES: dict = {}
MAIL_SUBJECT_MAX = 150
MAIL_BODY_MAX = 2000


DATA_DIR = (os.environ.get("DATA_DIR") or "/app/data").rstrip("/") or "/app/data"
SETTINGS_PATH = os.environ.get("SETTINGS_PATH") or os.path.join(DATA_DIR, "settings.json")


def _data_dir_hint() -> str:
    uid = os.environ.get("APP_UID", "1000")
    gid = os.environ.get("APP_GID", "1000")
    return _(
        "Cannot write to the data folder (%(path)s). The container does not have "
        "write permission. On the host, run “sudo chown -R %(uid)s:%(gid)s ./data”, "
        "then restart the container (or adjust APP_UID/APP_GID and the “user:” "
        "line in the compose file).",
        path=DATA_DIR, uid=uid, gid=gid)


def _data_dir_writable() -> bool:
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        # A unique name: parallel health checks must not delete each other's file.
        with tempfile.NamedTemporaryFile(dir=DATA_DIR, prefix=".write-test-") as f:
            f.write(b"ok")
        return True
    except OSError:
        return False


def _load_secret_key() -> str:
    env = (os.environ.get("SECRET_KEY") or "").strip()
    if env:
        return env
    path = os.path.join(DATA_DIR, ".secret_key")
    try:
        with open(path, encoding="utf-8") as f:
            key = f.read().strip()
        if key:
            return key
    except OSError:
        pass
    key = secrets.token_hex(32)
    try:
        atomic_write_text(path, key)
    except OSError as e:
        logging.getLogger("app").warning("session key not persisted: %s", e)
    return key


app.secret_key = _load_secret_key()


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or "").strip() or default


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


ENV_DEFAULTS = {
    "app_name": _env("APP_NAME", "LLDAP Portal"),
    "default_lang": _env("DEFAULT_LANG", "en").lower(),
    "mail_lang": _env("MAIL_LANG", "").lower(),
    "logo_url": _env("APP_LOGO_URL"),
    "accent_color": _env("APP_ACCENT_COLOR", "#b10008"),
    "button_border_color": _env("APP_BUTTON_BORDER_COLOR", "#2e2e2e"),
    "mail_accent_color": "",
    "mail_background_color": "#141416",
    "mail_outer_color": "#121212",
    "mail_text_color": "#ffffff",
    "mail_code_subject": "",
    "mail_code_body": "",
    "mail_reset_subject": "",
    "mail_reset_body": "",
    "mail_welcome_subject": "",
    "mail_welcome_body": "",
    "mail_access_change_subject": "",
    "mail_access_change_body": "",
    "mail_groups_added_subject": "",
    "mail_groups_added_body": "",
    "mail_groups_removed_subject": "",
    "mail_groups_removed_body": "",
    "mail_links_added_subject": "",
    "mail_links_added_body": "",
    "mail_links_updated_subject": "",
    "mail_links_updated_body": "",
    "mail_links_removed_subject": "",
    "mail_links_removed_body": "",
    "app_url": _env("APP_URL"),
    "invites_path": _env("INVITES_PATH", os.path.join(DATA_DIR, "invites.json")),
    "audit_log_path": _env("AUDIT_LOG_PATH", os.path.join(DATA_DIR, "audit.log")),
    "smtp_host": _env("SMTP_HOST"),
    "smtp_port": _env_int("SMTP_PORT", 587),
    "smtp_security": _env("SMTP_SECURITY",
                          "ssl" if _env_int("SMTP_PORT", 587) == 465 else "starttls"),
    "smtp_user": _env("SMTP_USER"),
    "smtp_pass": _env("SMTP_PASS"),
    "smtp_from": _env("SMTP_FROM"),
    "smtp_timeout": _env_int("SMTP_TIMEOUT", 10),
    "trusted_proxies": _env("TRUSTED_PROXIES"),
    "admin_username": _env("ADMIN_USERNAME", "admin").lower(),
    "admin_password_hash": _env("ADMIN_PASSWORD_HASH"),
    "lldap_url": _env("LLDAP_URL"),
    "lldap_base_dn": _env("LLDAP_BASE_DN"),
    "lldap_admin_username": _env("LLDAP_ADMIN_USERNAME", "admin"),
    "lldap_admin_password": _env("LLDAP_ADMIN_PASSWORD"),
    "lldap_http_url": _env("LLDAP_HTTP_URL"),
    "lldap_public_url": _env("LLDAP_PUBLIC_URL"),
    "ldap_timeout": _env_int("LDAP_TIMEOUT", 5),
    "lldap_poll_interval": max(1, _env_int("LLDAP_POLL_INTERVAL_SECONDS", 60)),
    "roles": "",
    "reset_bind_user": _env("RESET_BIND_USER"),
    "reset_bind_password": _env("RESET_BIND_PASSWORD"),
    "reset_allowed_groups": _env("RESET_ALLOWED_GROUPS"),
    "reset_cooldown": _env_int("RESET_COOLDOWN_SECONDS", 600),
    "login_url": _env("LOGIN_URL"),
    "service_url": _env("SERVICE_URL"),
    "service_label": _env("SERVICE_LABEL"),
    "turnstile_site_key": _env("TURNSTILE_SITE_KEY"),
    "turnstile_secret_key": _env("TURNSTILE_SECRET_KEY"),
    "audit_log_format": _env("AUDIT_LOG_FORMAT", "text").lower(),
    # Off by default, but on for installs set up only with environment variables.
    "password_reset_enabled": bool(_env("RESET_BIND_USER")),
    "notify_password_change": True,
    "welcome_email": True,
    # Off by default: upgrading must not start emailing existing users.
    "notify_access_change": False,
    "notify_groups_added": True,
    "notify_groups_removed": True,
    "notify_links_added": True,
    "notify_links_updated": True,
    "notify_links_removed": True,
    "access_change_delay": _env_int("ACCESS_CHANGE_DELAY_SECONDS", 3600),
    "admin_public": False,
    "session_epoch": 0,
}

SECRET_KEYS = frozenset({"smtp_pass", "lldap_admin_password", "reset_bind_password",
                         "turnstile_secret_key"})

SMTP_DEFAULT_PORTS = {"starttls": 587, "ssl": 465, "none": 25}

SMTP_SECURITY_CHOICES = (
    ("starttls", N_("STARTTLS (port 587)")),
    ("ssl", N_("SSL/TLS direct (port 465)")),
    ("none", N_("None (local network only)")),
)

LANG_CHOICES = (("en", "English"), ("fr", "Français"), ("it", "Italiano"))

_settings_lock = threading.RLock()
_settings: dict = dict(ENV_DEFAULTS)


APP_NAME = ""
APP_URL = ""
_APP_NETLOC = ""
_APP_SCHEME = ""
INVITES_PATH = ""
AUDIT_LOG_PATH = ""
SMTP_HOST = ""
SMTP_PORT = 587
SMTP_SECURITY = "starttls"
SMTP_USER = ""
SMTP_PASS = ""
SMTP_FROM = ""
SMTP_TIMEOUT = 10
TRUSTED_PROXY_NETS: list = []
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD_HASH = ""
LDAP_USE_SSL = False
LDAP_HOST = None
LDAP_PORT = 389
LDAP_BASE_DN = ""
LDAP_TIMEOUT = 5
LLDAP_HTTP_URL = ""
LLDAP_PUBLIC_URL = ""
LLDAP_ADMIN_USERNAME = ""
LDAP_BIND_DN = ""
LDAP_BIND_PASSWORD = ""
APP_GROUPS: dict = {}
APP_ROLES: list = []
RESET_BIND_USER = ""
RESET_BIND_DN = ""
RESET_BIND_PASSWORD = ""
RESET_ALLOWED_GROUPS: list = []
RESET_COOLDOWN = 600
LOGIN_URL = ""
SERVICE_URL = ""
SERVICE_LABEL = ""
TURNSTILE_SITE_KEY = ""
TURNSTILE_SECRET_KEY = ""
AUDIT_LOG_FORMATS = ("text", "json")
AUDIT_LOG_FORMAT = "text"
PASSWORD_RESET_ENABLED = False
NOTIFY_PASSWORD_CHANGE = True
WELCOME_EMAIL = True
NOTIFY_ACCESS_CHANGE = False
NOTIFY_GROUPS_ADDED = True
NOTIFY_GROUPS_REMOVED = True
NOTIFY_LINKS_ADDED = True
NOTIFY_LINKS_UPDATED = True
NOTIFY_LINKS_REMOVED = True
ACCESS_CHANGE_DELAY = 3600
ADMIN_PUBLIC = False
SESSION_EPOCH = 0
ACCOUNTS_PATH = os.environ.get("ACCOUNTS_PATH") or os.path.join(DATA_DIR, "accounts.json")

_GROUP_CACHE: dict = {"at": 0.0, "map": {}}
_GROUP_CACHE_LOCK = threading.Lock()
_GROUP_CACHE_TTL = 300


def _cookie_secure() -> bool:
    return _APP_SCHEME == "https"


def _coerce(key: str, value):
    default = ENV_DEFAULTS[key]
    if key == "roles":
        if value is None or (isinstance(value, str) and not value.strip()):
            return ""
        return roles_value(parse_roles(value))
    if isinstance(default, bool):
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)
    if isinstance(default, int):
        try:
            return int(value)
        except (TypeError, ValueError):
            return default
    if not isinstance(value, str):
        return default
    return value.strip()


def _parse_networks(value: str) -> list:
    nets = []
    for part in (value or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=True))
        except ValueError:
            logging.getLogger("app").warning("proxy ignored (invalid format): %s", part)
    return nets


def ldap_tls_options() -> tuple:
    """(verify the ldaps:// certificate, CA file or None), from the environment."""
    verify = _env("LDAP_TLS_VERIFY", "true").lower() not in ("0", "false", "no", "off")
    return verify, _env("LDAP_CA_FILE") or None


ADMIN_ALLOWED_NETS = _parse_networks(_env(
    "ADMIN_ALLOWED_NETS",
    "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"))

SERVICE_ACCOUNT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

MAX_ROLES = 20
ROLE_LABEL_MAX = 40
ROLE_GROUP_MAX = 64
ROLE_KEY_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


def _role_key(label: str, taken: set) -> str:
    text = unicodedata.normalize("NFKD", label or "")
    text = "".join(c for c in text if not unicodedata.combining(c))
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "role"
    base = base[:32]
    key, n = base, 2
    while key in taken:
        suffix = f"-{n}"
        key = base[:32 - len(suffix)] + suffix
        n += 1
    return key


RESERVED_GROUP_NAMES = frozenset({"lldap_admin", "lldap_password_manager",
                                   "lldap_strict_readonly"})
RESERVED_GROUP_IDS = frozenset({1, 2, 3})


def normalize_role_group(group: str):
    """Canonical numeric group reference or None when reserved/invalid."""
    group = (group or "").strip()
    if not group:
        return None
    if group.isdigit():
        if not group.isascii():
            return None
        gid = int(group)
        if gid in RESERVED_GROUP_IDS or gid <= 0:
            return None
        return str(gid)
    if group.lower() in RESERVED_GROUP_NAMES:
        return None
    return group


def parse_roles(raw) -> list:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else []
        except ValueError:
            return []
    if not isinstance(raw, list):
        return []
    out, keys, labels = [], set(), set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        label = str(item.get("label") or "").strip()[:ROLE_LABEL_MAX]
        raw_group = str(item.get("group") or "").strip()
        group = normalize_role_group(raw_group)
        if not label or group is None or label.lower() in labels:
            continue
        if len(raw_group) > ROLE_GROUP_MAX:
            continue
        key = str(item.get("key") or "").strip()
        if not ROLE_KEY_RE.fullmatch(key) or key in keys:
            key = _role_key(label, keys)
        keys.add(key)
        labels.add(label.lower())
        out.append({"key": key, "label": label, "group": group})
    return out[:MAX_ROLES]


def roles_value(roles: list) -> str:
    return json.dumps(roles, ensure_ascii=False)


def resolve_roles(cfg: dict) -> list:
    raw = cfg.get("roles")
    if isinstance(raw, str):
        if not raw.strip():
            return []
        try:
            json.loads(raw)
        except ValueError:
            return []
    elif not isinstance(raw, list) or not raw:
        return []
    return parse_roles(raw)


def role_apps(roles: list) -> dict:
    return {r["key"]: {"label": r["label"], "group": r["group"]}
            for r in roles}


# True when settings.json exists but could not be used. The defaults then have no
# administrator password, which must not reopen the first-run setup page to anyone.
SETTINGS_UNREADABLE = False


_MISSING = object()


def _stored_type_ok(key: str, value) -> bool:
    default = ENV_DEFAULTS[key]
    if isinstance(default, bool):
        return isinstance(value, bool)
    if isinstance(default, int):
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, str)


def load_settings() -> dict:
    global SETTINGS_UNREADABLE
    cfg = dict(ENV_DEFAULTS)
    unreadable = False
    stored = _MISSING
    try:
        with open(SETTINGS_PATH, encoding="utf-8") as f:
            stored = json.load(f)
    except FileNotFoundError:
        stored = _MISSING
    except (OSError, ValueError) as e:
        logging.getLogger("app").error("settings file unreadable (%s): %s",
                                       SETTINGS_PATH, e)
        unreadable = True
    if stored is not _MISSING and not unreadable:
        if not isinstance(stored, dict):
            logging.getLogger("app").error("settings file invalid (%s): not a JSON object",
                                           SETTINGS_PATH)
            unreadable = True
        else:
            for key in ENV_DEFAULTS:
                if key in stored and not _stored_type_ok(key, stored[key]):
                    logging.getLogger("app").error(
                        "settings file invalid (%s): bad type for %s",
                        SETTINGS_PATH, key)
                    unreadable = True
                    break
            if not unreadable and not (
                    isinstance(stored.get("admin_password_hash"), str)
                    and stored.get("admin_password_hash")):
                if not (os.environ.get("ADMIN_PASSWORD_HASH") or "").strip():
                    logging.getLogger("app").error(
                        "settings file invalid (%s): missing administrator password hash",
                        SETTINGS_PATH)
                    unreadable = True
    SETTINGS_UNREADABLE = unreadable
    if isinstance(stored, dict) and not unreadable:
        for key in ENV_DEFAULTS:
            if key in stored:
                cfg[key] = _coerce(key, stored[key])
        if "password_reset_enabled" not in stored:
            # Existing installs created before this setting existed expect
            # built-in password reset to stay enabled on upgrade.
            cfg["password_reset_enabled"] = True
    return cfg


class DataDirError(RuntimeError):
    pass


def save_settings(cfg: dict):
    try:
        text = json.dumps(cfg, ensure_ascii=False, indent=2)
        atomic_write_text(SETTINGS_PATH, text)
    except OSError as e:
        raise DataDirError(_("%(hint)s [detail: %(error)s]", hint=_data_dir_hint(), error=e)) from e


def get_settings() -> dict:
    with _settings_lock:
        return dict(_settings)


def update_settings(new_values: dict) -> dict:
    with _settings_lock:
        old = dict(_settings)
        cfg = dict(old)
        cfg.update(new_values)
        old_audit = AUDIT_LOG_PATH
        applied = False
        try:
            _apply_settings(cfg)
            applied = True
            save_settings(cfg)
        except Exception:
            if applied:
                try:
                    _apply_settings(old)
                except Exception:
                    logging.getLogger("app").exception("cannot restore previous settings")
            raise
        _settings.clear()
        _settings.update(cfg)
    if AUDIT_LOG_PATH != old_audit:
        _auditlog._audit_set_file(AUDIT_LOG_PATH)
    return cfg


def _apply_settings(cfg: dict):
    global APP_NAME, APP_URL, _APP_NETLOC, _APP_SCHEME, INVITES_PATH, AUDIT_LOG_PATH
    global SMTP_HOST, SMTP_PORT, SMTP_SECURITY, SMTP_USER, SMTP_PASS
    global SMTP_FROM, SMTP_TIMEOUT, LOGO_URL, ACCENT_COLOR, BUTTON_BORDER_COLOR, MAIL_TEMPLATES
    global MAIL_COLORS
    global TRUSTED_PROXY_NETS, ADMIN_USERNAME, ADMIN_PASSWORD_HASH
    global LDAP_USE_SSL, LDAP_HOST, LDAP_PORT, LDAP_BASE_DN, LDAP_TIMEOUT
    global LLDAP_PUBLIC_URL
    global LLDAP_HTTP_URL, LLDAP_ADMIN_USERNAME, LDAP_BIND_DN, LDAP_BIND_PASSWORD
    global APP_GROUPS, APP_ROLES
    global RESET_BIND_USER, RESET_BIND_DN, RESET_BIND_PASSWORD
    global RESET_ALLOWED_GROUPS, RESET_COOLDOWN, LOGIN_URL, SERVICE_URL, SERVICE_LABEL
    global TURNSTILE_SITE_KEY, TURNSTILE_SECRET_KEY
    global AUDIT_LOG_FORMAT, PASSWORD_RESET_ENABLED, NOTIFY_PASSWORD_CHANGE, WELCOME_EMAIL, SESSION_EPOCH
    global NOTIFY_ACCESS_CHANGE, ACCESS_CHANGE_DELAY, LLDAP_POLL_INTERVAL
    global NOTIFY_GROUPS_ADDED, NOTIFY_GROUPS_REMOVED
    global NOTIFY_LINKS_ADDED, NOTIFY_LINKS_UPDATED, NOTIFY_LINKS_REMOVED
    global ADMIN_PUBLIC

    APP_NAME = cfg["app_name"] or "LLDAP Portal"
    LOGO_URL = (cfg["logo_url"] or "").strip()
    ACCENT_COLOR = cfg["accent_color"] if HEX_COLOR_RE.fullmatch(cfg["accent_color"] or "") else ACCENT_DEFAULT
    BUTTON_BORDER_COLOR = (cfg["button_border_color"]
                           if HEX_COLOR_RE.fullmatch(cfg["button_border_color"] or "")
                           else BUTTON_BORDER_DEFAULT)
    _mail_bg = (cfg["mail_background_color"]
                if HEX_COLOR_RE.fullmatch(cfg["mail_background_color"] or "") else "#141416")
    MAIL_COLORS = {
        "accent": (cfg["mail_accent_color"] if HEX_COLOR_RE.fullmatch(cfg["mail_accent_color"] or "")
                   else ACCENT_COLOR),
        "background": _mail_bg,
        "outer": (cfg["mail_outer_color"]
                  if HEX_COLOR_RE.fullmatch(cfg["mail_outer_color"] or "") else "#121212"),
        "text": (cfg["mail_text_color"]
                 if HEX_COLOR_RE.fullmatch(cfg["mail_text_color"] or "") else "#ffffff"),
    }
    MAIL_TEMPLATES = {
        "code_subject": cfg["mail_code_subject"] or "",
        "code_body": cfg["mail_code_body"] or "",
        "reset_subject": cfg["mail_reset_subject"] or "",
        "reset_body": cfg["mail_reset_body"] or "",
        "welcome_subject": cfg["mail_welcome_subject"] or "",
        "welcome_body": cfg["mail_welcome_body"] or "",
        "access_change_subject": cfg["mail_access_change_subject"] or "",
        "access_change_body": cfg["mail_access_change_body"] or "",
        "groups_added_subject": cfg["mail_groups_added_subject"] or "",
        "groups_added_body": cfg["mail_groups_added_body"] or "",
        "groups_removed_subject": cfg["mail_groups_removed_subject"] or "",
        "groups_removed_body": cfg["mail_groups_removed_body"] or "",
        "links_added_subject": cfg["mail_links_added_subject"] or "",
        "links_added_body": cfg["mail_links_added_body"] or "",
        "links_updated_subject": cfg["mail_links_updated_subject"] or "",
        "links_updated_body": cfg["mail_links_updated_body"] or "",
        "links_removed_subject": cfg["mail_links_removed_subject"] or "",
        "links_removed_body": cfg["mail_links_removed_body"] or "",
    }
    set_default_language(cfg["default_lang"])
    set_mail_language(cfg.get("mail_lang", ""))
    _APP_SCHEME, _APP_NETLOC, APP_URL = "", "", ""
    raw_app_url = (cfg["app_url"] or "").strip()
    if raw_app_url:
        try:
            parsed_app = urlparse(raw_app_url)
            if parsed_app.hostname:
                APP_URL = raw_app_url.rstrip("/")
                _APP_NETLOC = parsed_app.netloc
                _APP_SCHEME = parsed_app.scheme.lower()
        except ValueError:
            logging.getLogger("app").error("invalid public URL ignored in settings")
    app.config["SESSION_COOKIE_SECURE"] = _cookie_secure()
    INVITES_PATH = cfg["invites_path"] or os.path.join(DATA_DIR, "invites.json")
    AUDIT_LOG_PATH = cfg["audit_log_path"] or os.path.join(DATA_DIR, "audit.log")

    # Assign secrets BEFORE their destination so a concurrent request can never
    # see a new host with an old secret.
    SMTP_PASS = cfg["smtp_pass"]
    SMTP_USER = cfg["smtp_user"]
    SMTP_HOST = cfg["smtp_host"]
    SMTP_PORT = cfg["smtp_port"]
    SMTP_SECURITY = cfg["smtp_security"]
    SMTP_FROM = cfg["smtp_from"]
    SMTP_TIMEOUT = cfg["smtp_timeout"]

    TRUSTED_PROXY_NETS = _parse_networks(cfg["trusted_proxies"])
    ADMIN_USERNAME = (cfg["admin_username"] or "admin").lower()
    ADMIN_PASSWORD_HASH = cfg["admin_password_hash"]

    LDAP_BIND_PASSWORD = cfg["lldap_admin_password"]
    RESET_BIND_PASSWORD = cfg["reset_bind_password"]
    LDAP_USE_SSL, LDAP_HOST, LDAP_PORT = False, None, 389
    raw_ldap_url = (cfg["lldap_url"] or "").strip()
    if raw_ldap_url:
        try:
            ldap_parsed = urlparse(raw_ldap_url)
            ldap_port = ldap_parsed.port
            if ldap_parsed.scheme in ("ldap", "ldaps") and ldap_parsed.hostname:
                LDAP_USE_SSL = ldap_parsed.scheme == "ldaps"
                LDAP_HOST = ldap_parsed.hostname
                LDAP_PORT = ldap_port or (636 if LDAP_USE_SSL else 389)
        except ValueError:
            logging.getLogger("app").error("invalid LDAP URL ignored in settings")
    LDAP_BASE_DN = cfg["lldap_base_dn"]
    LDAP_TIMEOUT = cfg["ldap_timeout"]
    try:
        LLDAP_POLL_INTERVAL = max(1, min(86400, int(cfg.get("lldap_poll_interval", 60))))
    except (TypeError, ValueError):
        LLDAP_POLL_INTERVAL = 60

    LLDAP_HTTP_URL = (cfg["lldap_http_url"] or "").rstrip("/")
    LLDAP_PUBLIC_URL = (cfg["lldap_public_url"] or "").strip()
    LLDAP_ADMIN_USERNAME = cfg["lldap_admin_username"]
    LDAP_BIND_DN = (f"uid={LLDAP_ADMIN_USERNAME},{LDAP_BASE_DN}"
                    if LLDAP_ADMIN_USERNAME and LDAP_BASE_DN else "")

    RESET_BIND_USER = (cfg["reset_bind_user"] or "").strip()
    RESET_BIND_DN = (f"uid={RESET_BIND_USER},{LDAP_BASE_DN}"
                     if RESET_BIND_USER and LDAP_BASE_DN else "")
    RESET_ALLOWED_GROUPS = [g.strip().lower()
                            for g in (cfg["reset_allowed_groups"] or "").split(",")
                            if g.strip()]
    RESET_COOLDOWN = cfg["reset_cooldown"]
    LOGIN_URL = (cfg["login_url"] or "").strip()
    SERVICE_URL = (cfg["service_url"] or "").strip()
    SERVICE_LABEL = (cfg["service_label"] or "").strip()
    TURNSTILE_SITE_KEY = (cfg["turnstile_site_key"] or "").strip()
    TURNSTILE_SECRET_KEY = (cfg["turnstile_secret_key"] or "").strip()
    AUDIT_LOG_FORMAT = (cfg["audit_log_format"]
                        if cfg["audit_log_format"] in AUDIT_LOG_FORMATS else "text")
    PASSWORD_RESET_ENABLED = bool(cfg.get("password_reset_enabled", False))
    NOTIFY_PASSWORD_CHANGE = bool(cfg["notify_password_change"])
    WELCOME_EMAIL = bool(cfg["welcome_email"])
    NOTIFY_ACCESS_CHANGE = bool(cfg.get("notify_access_change", False))
    NOTIFY_GROUPS_ADDED = bool(cfg.get("notify_groups_added", True))
    NOTIFY_GROUPS_REMOVED = bool(cfg.get("notify_groups_removed", True))
    NOTIFY_LINKS_ADDED = bool(cfg.get("notify_links_added", True))
    NOTIFY_LINKS_UPDATED = bool(cfg.get("notify_links_updated", True))
    NOTIFY_LINKS_REMOVED = bool(cfg.get("notify_links_removed", True))
    try:
        ACCESS_CHANGE_DELAY = max(0, min(86400, int(cfg.get("access_change_delay", 3600))))
    except (TypeError, ValueError):
        ACCESS_CHANGE_DELAY = 3600
    ADMIN_PUBLIC = bool(cfg["admin_public"])
    try:
        SESSION_EPOCH = int(cfg["session_epoch"] or 0)
    except (TypeError, ValueError):
        SESSION_EPOCH = 0
    _auditlog._audit_apply_format()

    APP_ROLES = resolve_roles(cfg)
    APP_GROUPS = role_apps(APP_ROLES)
    with _GROUP_CACHE_LOCK:
        _GROUP_CACHE["at"] = 0.0
        _GROUP_CACHE["map"] = {}


def config_status(cfg: dict = None) -> list:
    cfg = cfg or get_settings()
    smtp_ok = bool(cfg["smtp_host"] and (cfg["smtp_from"] or cfg["smtp_user"]))
    ldap_ok = bool(cfg["lldap_url"] and cfg["lldap_base_dn"]
                   and cfg["lldap_admin_username"] and cfg["lldap_admin_password"])
    items = [
        (N_("Public URL"), bool(cfg["app_url"])),
        (N_("Email sending (SMTP)"), smtp_ok),
        (N_("LDAP directory"), ldap_ok),
        (N_("LLDAP API (GraphQL)"),
         bool(cfg["lldap_http_url"] and cfg["lldap_admin_username"]
              and cfg["lldap_admin_password"])),
        (N_("Administrator password"), bool(cfg["admin_password_hash"])),
    ]
    if cfg.get("password_reset_enabled"):
        items.append((
            "Password reset",
            bool(cfg["reset_bind_user"] and cfg["reset_bind_password"]
                 and cfg["app_url"] and cfg["lldap_url"] and cfg["lldap_base_dn"]
                 and smtp_ok),
        ))
    return items


def roles_status(cfg: dict = None) -> list:
    cfg = cfg or get_settings()
    return [(r["label"], r["group"]) for r in resolve_roles(cfg)]


def data_files_status() -> list:
    return [
        ("settings.json", SETTINGS_PATH, os.path.exists(SETTINGS_PATH)),
        ("invites.json", INVITES_PATH, os.path.exists(INVITES_PATH)),
        ("accounts.json", ACCOUNTS_PATH, os.path.exists(ACCOUNTS_PATH)),
        ("audit.log", AUDIT_LOG_PATH, os.path.exists(AUDIT_LOG_PATH)),
        (".secret_key", os.path.join(DATA_DIR, ".secret_key"),
         os.path.exists(os.path.join(DATA_DIR, ".secret_key"))),
    ]
