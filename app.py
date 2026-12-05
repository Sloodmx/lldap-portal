import hashlib
import hmac
import html
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import smtplib
import string
import socket
import ssl
import threading
import time
import unicodedata
import urllib.request
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from logging.handlers import RotatingFileHandler
from urllib.parse import urlencode, urlparse

os.umask(0o077)

from flask import (Flask, abort, g, make_response, redirect, render_template,
                   request, session, url_for)
from i18n import SUPPORTED_LANGS, get_lang, set_default_language, t

LOGO_URL = ""
ACCENT_DEFAULT = "#b10008"
ACCENT_COLOR = ACCENT_DEFAULT
BUTTON_BORDER_DEFAULT = "#2e2e2e"
BUTTON_BORDER_COLOR = BUTTON_BORDER_DEFAULT
HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{6}")
MAIL_TEMPLATES: dict = {}
MAIL_SUBJECT_MAX = 150
MAIL_BODY_MAX = 2000
from flask.sessions import SecureCookieSessionInterface
from flask_limiter import Limiter
from ldap3 import Server, Connection
from ldap3.utils.conv import escape_filter_chars
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)


@app.context_processor
def _inject_ui():
    return {"_": t, "lang": get_lang(), "logo_url": LOGO_URL}


_proxy_fix = ProxyFix(app.wsgi_app, x_for=0, x_proto=1, x_host=1)


class _TrustedProxyFix:
    def __init__(self, inner, fixed):
        self._inner = inner
        self._fixed = fixed

    def __call__(self, environ, start_response):
        remote = (environ.get("REMOTE_ADDR") or "").strip()
        try:
            addr = ipaddress.ip_address(remote)
        except ValueError:
            addr = None
        if addr is not None and any(addr in net for net in TRUSTED_PROXY_NETS):
            return self._fixed(environ, start_response)
        return self._inner(environ, start_response)


app.wsgi_app = _TrustedProxyFix(app.wsgi_app, _proxy_fix)

app.config.update(
    MAX_CONTENT_LENGTH=16 * 1024,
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
        return (_APP_SCHEME == "https" and bool(_APP_NETLOC)
                and (request.host or "").strip().lower() == _APP_NETLOC.lower())


app.session_interface = _RequestAwareSessionInterface()


DATA_DIR = (os.environ.get("DATA_DIR") or "/app/data").rstrip("/") or "/app/data"
SETTINGS_PATH = os.environ.get("SETTINGS_PATH") or os.path.join(DATA_DIR, "settings.json")


def _data_dir_hint() -> str:
    uid = os.environ.get("APP_UID", "1000")
    gid = os.environ.get("APP_GID", "1000")
    return (
        f"Impossible d'enregistrer dans le dossier de données ({DATA_DIR}). "
        "Le conteneur n'a pas les droits d'écriture. Sur l'hôte, exécute "
        f"« sudo chown -R {uid}:{gid} ./data » puis redémarre le conteneur "
        "(ou ajuste APP_UID/APP_GID et la ligne « user: » du compose)."
    )


def _data_dir_writable() -> bool:
    probe = os.path.join(DATA_DIR, ".write-test")
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(probe, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(probe)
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
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(key)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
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
    "ldap_timeout": _env_int("LDAP_TIMEOUT", 5),
    "group_jellyfin": _env_int("LLDAP_GROUP_ID_JELLYFIN", 0),
    "group_silo": _env_int("LLDAP_GROUP_ID_SILO", 0),
    "roles": "",
    "reset_bind_user": _env("RESET_BIND_USER"),
    "reset_bind_password": _env("RESET_BIND_PASSWORD"),
    "reset_allowed_groups": _env("RESET_ALLOWED_GROUPS"),
    "reset_cooldown": _env_int("RESET_COOLDOWN_SECONDS", 600),
    "login_url": _env("LOGIN_URL"),
    "service_url": _env("SERVICE_URL"),
    "service_label": _env("SERVICE_LABEL", "Jellyfin"),
    "turnstile_site_key": _env("TURNSTILE_SITE_KEY"),
    "turnstile_secret_key": _env("TURNSTILE_SECRET_KEY"),
    "audit_log_format": _env("AUDIT_LOG_FORMAT", "text").lower(),
    "notify_password_change": True,
    "session_epoch": 0,
}

SECRET_KEYS = frozenset({"smtp_pass", "lldap_admin_password", "reset_bind_password",
                         "turnstile_secret_key"})

SMTP_DEFAULT_PORTS = {"starttls": 587, "ssl": 465, "none": 25}

SMTP_SECURITY_CHOICES = (
    ("starttls", "STARTTLS (port 587)"),
    ("ssl", "SSL/TLS direct (port 465)"),
    ("none", "None (local network only)"),
)

LANG_CHOICES = (("en", "English"), ("fr", "Français"))

_settings_lock = threading.Lock()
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
SERVICE_LABEL = "Jellyfin"
TURNSTILE_SITE_KEY = ""
TURNSTILE_SECRET_KEY = ""
AUDIT_LOG_FORMATS = ("text", "json")
AUDIT_LOG_FORMAT = "text"
NOTIFY_PASSWORD_CHANGE = True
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
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            logging.getLogger("app").warning("proxy ignored (invalid format): %s", part)
    return nets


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
        group = str(item.get("group") or "").strip()[:ROLE_GROUP_MAX]
        if not label or not group or label.lower() in labels:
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


def legacy_roles(cfg: dict) -> list:
    out = []
    if cfg.get("group_jellyfin"):
        out.append({"key": "jellyfin", "label": "Jellyfin",
                    "group": str(cfg["group_jellyfin"])})
    if cfg.get("group_silo"):
        out.append({"key": "silo", "label": "Silo", "group": str(cfg["group_silo"])})
    return out


def resolve_roles(cfg: dict) -> list:
    raw = cfg.get("roles")
    if isinstance(raw, str):
        if not raw.strip():
            return legacy_roles(cfg)
        try:
            json.loads(raw)
        except ValueError:
            return legacy_roles(cfg)
    elif not isinstance(raw, list) or not raw:
        return legacy_roles(cfg)
    return parse_roles(raw)


def role_apps(roles: list) -> dict:
    return {r["key"]: {"label": r["label"], "group": r["group"]}
            for r in roles}


def load_settings() -> dict:
    cfg = dict(ENV_DEFAULTS)
    try:
        with open(SETTINGS_PATH, encoding="utf-8") as f:
            stored = json.load(f)
    except FileNotFoundError:
        stored = None
    except (OSError, ValueError) as e:
        logging.getLogger("app").error("settings file unreadable (%s): %s",
                                       SETTINGS_PATH, e)
        stored = None
    if isinstance(stored, dict):
        for key in ENV_DEFAULTS:
            if key in stored:
                cfg[key] = _coerce(key, stored[key])
    return cfg


class DataDirError(RuntimeError):
    pass


def save_settings(cfg: dict):
    tmp = SETTINGS_PATH + ".tmp"
    try:
        os.makedirs(os.path.dirname(SETTINGS_PATH) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, SETTINGS_PATH)
    except OSError as e:
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(), error=e)) from e


def get_settings() -> dict:
    with _settings_lock:
        return dict(_settings)


def update_settings(new_values: dict) -> dict:
    with _settings_lock:
        cfg = dict(_settings)
        cfg.update(new_values)
        old_audit = AUDIT_LOG_PATH
        save_settings(cfg)
        _apply_settings(cfg)
        _settings.clear()
        _settings.update(cfg)
    if AUDIT_LOG_PATH != old_audit:
        _audit_set_file(AUDIT_LOG_PATH)
    return cfg


def _apply_settings(cfg: dict):
    global APP_NAME, APP_URL, _APP_NETLOC, _APP_SCHEME, INVITES_PATH, AUDIT_LOG_PATH
    global SMTP_HOST, SMTP_PORT, SMTP_SECURITY, SMTP_USER, SMTP_PASS
    global SMTP_FROM, SMTP_TIMEOUT, LOGO_URL, ACCENT_COLOR, BUTTON_BORDER_COLOR, MAIL_TEMPLATES
    global MAIL_COLORS
    global TRUSTED_PROXY_NETS, ADMIN_USERNAME, ADMIN_PASSWORD_HASH
    global LDAP_USE_SSL, LDAP_HOST, LDAP_PORT, LDAP_BASE_DN, LDAP_TIMEOUT
    global LLDAP_HTTP_URL, LLDAP_ADMIN_USERNAME, LDAP_BIND_DN, LDAP_BIND_PASSWORD
    global APP_GROUPS, APP_ROLES
    global RESET_BIND_USER, RESET_BIND_DN, RESET_BIND_PASSWORD
    global RESET_ALLOWED_GROUPS, RESET_COOLDOWN, LOGIN_URL, SERVICE_URL, SERVICE_LABEL
    global TURNSTILE_SITE_KEY, TURNSTILE_SECRET_KEY
    global AUDIT_LOG_FORMAT, NOTIFY_PASSWORD_CHANGE, SESSION_EPOCH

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
    }
    set_default_language(cfg["default_lang"])
    APP_URL = (cfg["app_url"] or "").rstrip("/")
    _APP_NETLOC = urlparse(APP_URL).netloc
    _APP_SCHEME = urlparse(APP_URL).scheme
    app.config["SESSION_COOKIE_SECURE"] = _cookie_secure()
    INVITES_PATH = cfg["invites_path"] or os.path.join(DATA_DIR, "invites.json")
    AUDIT_LOG_PATH = cfg["audit_log_path"] or os.path.join(DATA_DIR, "audit.log")

    SMTP_HOST = cfg["smtp_host"]
    SMTP_PORT = cfg["smtp_port"]
    SMTP_SECURITY = cfg["smtp_security"]
    SMTP_USER = cfg["smtp_user"]
    SMTP_PASS = cfg["smtp_pass"]
    SMTP_FROM = cfg["smtp_from"]
    SMTP_TIMEOUT = cfg["smtp_timeout"]

    TRUSTED_PROXY_NETS = _parse_networks(cfg["trusted_proxies"])
    ADMIN_USERNAME = (cfg["admin_username"] or "admin").lower()
    ADMIN_PASSWORD_HASH = cfg["admin_password_hash"]

    url = urlparse(cfg["lldap_url"] or "")
    if cfg["lldap_url"] and url.scheme in ("ldap", "ldaps") and url.hostname:
        LDAP_USE_SSL = url.scheme == "ldaps"
        LDAP_HOST = url.hostname
        LDAP_PORT = url.port or (636 if LDAP_USE_SSL else 389)
    else:
        LDAP_USE_SSL, LDAP_HOST, LDAP_PORT = False, None, 389
    LDAP_BASE_DN = cfg["lldap_base_dn"]
    LDAP_TIMEOUT = cfg["ldap_timeout"]

    LLDAP_HTTP_URL = (cfg["lldap_http_url"] or "").rstrip("/")
    LLDAP_ADMIN_USERNAME = cfg["lldap_admin_username"]
    LDAP_BIND_DN = (f"uid={LLDAP_ADMIN_USERNAME},{LDAP_BASE_DN}"
                    if LLDAP_ADMIN_USERNAME and LDAP_BASE_DN else "")
    LDAP_BIND_PASSWORD = cfg["lldap_admin_password"]

    RESET_BIND_USER = (cfg["reset_bind_user"] or "").strip()
    RESET_BIND_DN = (f"uid={RESET_BIND_USER},{LDAP_BASE_DN}"
                     if RESET_BIND_USER and LDAP_BASE_DN else "")
    RESET_BIND_PASSWORD = cfg["reset_bind_password"]
    RESET_ALLOWED_GROUPS = [g.strip().lower()
                            for g in (cfg["reset_allowed_groups"] or "").split(",")
                            if g.strip()]
    RESET_COOLDOWN = cfg["reset_cooldown"]
    LOGIN_URL = (cfg["login_url"] or "").strip()
    SERVICE_URL = (cfg["service_url"] or "").strip()
    SERVICE_LABEL = (cfg["service_label"] or "").strip() or "Jellyfin"
    TURNSTILE_SITE_KEY = (cfg["turnstile_site_key"] or "").strip()
    TURNSTILE_SECRET_KEY = (cfg["turnstile_secret_key"] or "").strip()
    AUDIT_LOG_FORMAT = (cfg["audit_log_format"]
                        if cfg["audit_log_format"] in AUDIT_LOG_FORMATS else "text")
    NOTIFY_PASSWORD_CHANGE = bool(cfg["notify_password_change"])
    SESSION_EPOCH = int(cfg["session_epoch"] or 0)
    _audit_apply_format()

    APP_ROLES = resolve_roles(cfg)
    APP_GROUPS = role_apps(APP_ROLES)
    with _GROUP_CACHE_LOCK:
        _GROUP_CACHE["at"] = 0.0
        _GROUP_CACHE["map"] = {}


def config_status(cfg: dict = None) -> list:
    cfg = cfg or get_settings()
    return [
        ("Public URL", bool(cfg["app_url"])),
        ("Email sending (SMTP)",
         bool(cfg["smtp_host"] and cfg["smtp_from"])),
        ("LDAP directory",
         bool(cfg["lldap_url"] and cfg["lldap_base_dn"])),
        ("LLDAP API (GraphQL)",
         bool(cfg["lldap_http_url"] and cfg["lldap_admin_username"]
              and cfg["lldap_admin_password"])),
        ("Administrator password", bool(cfg["admin_password_hash"])),
        ("Invitation roles", bool(resolve_roles(cfg))),
        ("Password reset",
         bool(cfg["reset_bind_user"] and cfg["reset_bind_password"]
              and cfg["app_url"] and cfg["lldap_url"] and cfg["lldap_base_dn"])),
    ]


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


USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
DISPLAY_NAME_RE = re.compile(r"[^\x00-\x1f\x7f]{1,80}")
EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
INVITE_CODE_LEN = 10
INVITE_CODE_ALPHABET = string.ascii_letters + string.digits
INVITE_CODE_RE = re.compile(r"[A-Za-z0-9]{%d}" % INVITE_CODE_LEN)
SIGNUP_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{20,128}")
INVITE_ID_RE = re.compile(r"[0-9a-f]{12}")
CODE_RE = re.compile(r"[0-9]{6}")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

SIGNUP_COOKIE = "invite_signup"
SIGNUP_TTL = 30 * 60
CODE_TTL = 10 * 60
CODE_RESEND_SECONDS = 60
CODE_MAX_ATTEMPTS = 5
MAX_CODES_PER_INVITE = 20
MAX_CODES_PER_ADDRESS_HOUR = 3
CONFLICT_MSG = "This username or email cannot be used."
MIN_PASSWORD_LEN = 10
MAX_PASSWORD_LEN = 256


def _csp(turnstile: bool, admin: bool = False) -> str:
    img = "'self'"
    if LOGO_URL:
        parsed = urlparse(LOGO_URL)
        if parsed.scheme in ("http", "https") and parsed.netloc:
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


TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
TURNSTILE_SITE_KEY_RE = re.compile(r"[0-9A-Za-z_-]{8,100}")
TURNSTILE_TOKEN_MAX = 2048
TURNSTILE_ERROR = "Anti-bot check failed. Reload the page and try again."


audit_logger = logging.getLogger("audit")
audit_logger.setLevel(logging.INFO)
audit_logger.propagate = False

AUDIT_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S%z"


class _TextAuditFormatter(logging.Formatter):
    def __init__(self):
        super().__init__("%(asctime)s [AUDIT] [%(levelname)s] %(message)s",
                         datefmt=AUDIT_TIME_FORMAT)


class _JsonAuditFormatter(logging.Formatter):
    def format(self, record):
        data = {"time": self.formatTime(record, AUDIT_TIME_FORMAT),
                "level": record.levelname, "source": "lldap-portal"}
        data.update(getattr(record, "audit", None) or {"message": record.getMessage()})
        return json.dumps(data, ensure_ascii=False, default=str)


_audit_fmt = _TextAuditFormatter()
_audit_stream = logging.StreamHandler()
_audit_stream.setFormatter(_audit_fmt)
audit_logger.addHandler(_audit_stream)

_audit_file_handler = None


def _audit_apply_format():
    global _audit_fmt
    _audit_fmt = _JsonAuditFormatter() if AUDIT_LOG_FORMAT == "json" else _TextAuditFormatter()
    for handler in audit_logger.handlers:
        handler.setFormatter(_audit_fmt)


_initial_settings = load_settings()
_apply_settings(_initial_settings)
_settings.clear()
_settings.update(_initial_settings)



def _audit_set_file(path: str):
    global _audit_file_handler
    old = _audit_file_handler
    handler = None
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        handler = RotatingFileHandler(
            path, maxBytes=5 * 1024 * 1024, backupCount=10, encoding="utf-8"
        )
        handler.setFormatter(_audit_fmt)
    except OSError as e:
        logging.getLogger("app").error("audit log unavailable (%s): %s", path, e)
    _audit_file_handler = handler
    if handler is not None:
        audit_logger.addHandler(handler)
    if old is not None:
        audit_logger.removeHandler(old)
        old.close()


_audit_set_file(AUDIT_LOG_PATH)


def _log_data_dir_state():
    logger = logging.getLogger("app")
    if _data_dir_writable():
        logger.info("data folder writable: %s", DATA_DIR)
    else:
        logger.error("data folder NOT writable: %s — %s",
                     DATA_DIR, _data_dir_hint())
    logger.info("files present in %s: %s", DATA_DIR,
                ", ".join(label for label, _p, ok in data_files_status() if ok)
                or "none")
    logger.info("expected files still missing: %s",
                ", ".join(label for label, _p, ok in data_files_status() if not ok)
                or "none")


WARNING_RESULTS = {
    "origin_rejected", "invalid_invite", "wrong_code", "locked", "failed",
    "ip_denied", "address_limited",
    "taken", "cooldown", "rate_limited", "invite_exhausted",
    "not_configured", "not_in_group", "no_valid_email", "invalid_format",
    "invalid_token", "invalid_password", "empty_input", "invalid_input",
}
ERROR_RESULTS = {"ldap_failed", "mail_failed", "rollback_failed", "error"}


def _audit_pair(key: str, value) -> str:
    text = CONTROL_CHARS_RE.sub("?", str(value))[:120].replace('"', "'")
    return f'{key}="{text}"' if " " in text else f"{key}={text}"


def audit(event: str, result: str, ip: str, **fields):
    if result in ERROR_RESULTS:
        level = logging.ERROR
    elif result in WARNING_RESULTS:
        level = logging.WARNING
    else:
        level = logging.INFO
    extra = " ".join(_audit_pair(k, v) for k, v in fields.items() if v is not None)
    structured = {"event": event, "result": result, "ip": ip}
    structured.update({k: CONTROL_CHARS_RE.sub("?", str(v))[:300]
                       for k, v in fields.items() if v is not None})
    audit_logger.log(level, f"{event} result={result} ip={ip} {extra}".rstrip(),
                     extra={"audit": structured})


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _code_hash(code: str) -> str:
    return hmac.new(app.secret_key.encode(), code.encode(), hashlib.sha256).hexdigest()


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

for _p in (SETTINGS_PATH, INVITES_PATH, AUDIT_LOG_PATH):
    if os.path.exists(_p):
        try:
            os.chmod(_p, 0o600)
        except OSError:
            pass

_log_data_dir_state()


def _is_trusted_hop(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in net for net in TRUSTED_PROXY_NETS)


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
    if _APP_NETLOC:
        hosts.add(_APP_NETLOC.strip().lower())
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
        ip = ipaddress.ip_address(get_client_ip())
    except ValueError:
        return False
    return any(ip in net for net in ADMIN_ALLOWED_NETS)


def _pw_fingerprint() -> str:
    return _hash(ADMIN_PASSWORD_HASH or "")[:24]


def _is_admin() -> bool:
    return (bool(session.get("admin"))
            and session.get("pw") == _pw_fingerprint()
            and session.get("epoch") == SESSION_EPOCH)


def _open_admin_session(username: str):
    session.clear()
    session.permanent = True
    session["admin"] = True
    session["admin_user"] = username
    session["pw"] = _pw_fingerprint()
    session["epoch"] = SESSION_EPOCH
    session["since"] = int(time.time())
    session["ip"] = get_client_ip()


@app.before_request
def _restrict_admin():
    if request.path == "/admin" or request.path.startswith("/admin/"):
        if not _admin_ip_ok():
            audit("admin_access", "ip_denied", get_client_ip(), path=request.path)
            abort(404)


_invites_lock = threading.Lock()


def _read_invites() -> list:
    try:
        with open(INVITES_PATH, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return []


def _write_invites(items: list):
    tmp = INVITES_PATH + ".tmp"
    try:
        os.makedirs(os.path.dirname(INVITES_PATH) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, INVITES_PATH)
    except OSError as e:
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(), error=e)) from e


def _invite_usable(inv: dict) -> bool:
    return (not inv["revoked"]
            and inv["uses_left"] > 0
            and inv["expires_at"] > time.time())


def find_invite_by_code(code: str):
    h = _hash(code)
    with _invites_lock:
        for inv in _read_invites():
            if hmac.compare_digest(inv["code_hash"], h) and _invite_usable(inv):
                return dict(inv)
    return None


INVITE_NAME_MAX = 80


def clean_invite_name(raw) -> str:
    text = CONTROL_CHARS_RE.sub(" ", str(raw or "")).replace('"', "'")
    return " ".join(text.split())[:INVITE_NAME_MAX]


def create_invite(apps: list, uses: int, days: int, name: str = ""):
    code = "".join(secrets.choice(INVITE_CODE_ALPHABET) for _ in range(INVITE_CODE_LEN))
    inv = {
        "id": secrets.token_hex(6),
        "name": clean_invite_name(name),
        "code_hash": _hash(code),
        "apps": apps,
        "uses_total": uses,
        "uses_left": uses,
        "expires_at": time.time() + days * 86400,
        "created_at": time.time(),
        "revoked": False,
    }
    with _invites_lock:
        items = _read_invites()
        items.append(inv)
        _write_invites(items)
    return inv["id"], code


def list_invites() -> list:
    now = time.time()
    with _invites_lock:
        items = _read_invites()
    out = []
    for inv in sorted(items, key=lambda i: i["created_at"], reverse=True):
        if inv["revoked"]:
            status = "Revoked"
        elif inv["expires_at"] <= now:
            status = "Expired"
        elif inv["uses_left"] <= 0:
            status = "Used up"
        else:
            status = "Active"
        out.append({
            "id": inv["id"],
            "name": inv.get("name", ""),
            "apps": ", ".join(APP_GROUPS.get(a, {}).get("label", a) for a in inv["apps"]),
            "uses_left": inv["uses_left"],
            "uses_total": inv["uses_total"],
            "expires": time.strftime("%Y-%m-%d %H:%M", time.localtime(inv["expires_at"])),
            "status": status,
            "active": status == "Active",
            "uses_used": inv["uses_total"] - inv["uses_left"],
        })
    return out


def revoke_invite(invite_id: str) -> bool:
    with _invites_lock:
        items = _read_invites()
        for inv in items:
            if inv["id"] == invite_id:
                inv["revoked"] = True
                _write_invites(items)
                return True
    return False


def purge_inactive_invites() -> int:
    with _invites_lock:
        items = _read_invites()
        keep = [inv for inv in items if _invite_usable(inv)]
        removed = len(items) - len(keep)
        if removed:
            _write_invites(keep)
    return removed


def reserve_invite(invite_id: str) -> bool:
    with _invites_lock:
        items = _read_invites()
        for inv in items:
            if inv["id"] == invite_id:
                if not _invite_usable(inv):
                    return False
                inv["uses_left"] -= 1
                _write_invites(items)
                return True
    return False


def reserve_code_send(invite_id: str) -> bool:
    with _invites_lock:
        items = _read_invites()
        for inv in items:
            if inv["id"] == invite_id:
                if inv.get("codes_sent", 0) >= MAX_CODES_PER_INVITE:
                    return False
                inv["codes_sent"] = inv.get("codes_sent", 0) + 1
                _write_invites(items)
                return True
    return False


def release_invite(invite_id: str):
    with _invites_lock:
        items = _read_invites()
        for inv in items:
            if inv["id"] == invite_id:
                inv["uses_left"] += 1
                _write_invites(items)
                return


_accounts_lock = threading.Lock()
ACCOUNT_STATES = ("active", "access_removed", "deleted")


def _read_accounts() -> list:
    try:
        with open(ACCOUNTS_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        logging.getLogger("app").error("accounts file unreadable (%s): %s", ACCOUNTS_PATH, e)
        return []


def _write_accounts(items: list):
    tmp = ACCOUNTS_PATH + ".tmp"
    try:
        os.makedirs(os.path.dirname(ACCOUNTS_PATH) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, ACCOUNTS_PATH)
    except OSError as e:
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(), error=e)) from e


def record_account(s: dict, ip: str):
    item = {
        "username": s["username"],
        "email": s["email"],
        "invite_id": s["invite_id"],
        "invite_name": s.get("invite_name", ""),
        "apps": list(s["apps"]),
        "created_at": time.time(),
        "ip": ip,
        "state": "active",
        "changed_at": None,
    }
    with _accounts_lock:
        items = [a for a in _read_accounts() if a.get("username") != s["username"]]
        items.append(item)
        _write_accounts(items)


def get_account(username: str):
    with _accounts_lock:
        for a in _read_accounts():
            if a.get("username") == username:
                return dict(a)
    return None


def set_account_state(username: str, state: str):
    with _accounts_lock:
        items = _read_accounts()
        for a in items:
            if a.get("username") == username:
                a["state"] = state
                a["changed_at"] = time.time()
        _write_accounts(items)


def remove_accounts(usernames) -> int:
    drop = set(usernames)
    if not drop:
        return 0
    with _accounts_lock:
        items = _read_accounts()
        kept = [a for a in items if a.get("username") not in drop]
        if len(kept) != len(items):
            _write_accounts(kept)
        return len(items) - len(kept)


def list_accounts() -> list:
    with _accounts_lock:
        items = _read_accounts()
    out = []
    for a in sorted(items, key=lambda i: i.get("created_at", 0), reverse=True):
        state = a.get("state") if a.get("state") in ACCOUNT_STATES else "active"
        out.append({
            "username": a.get("username", ""),
            "email": a.get("email", ""),
            "invite_id": a.get("invite_id", ""),
            "invite_name": a.get("invite_name", ""),
            "apps": ", ".join(APP_GROUPS.get(k, {}).get("label", k) for k in a.get("apps", [])),
            "created": time.strftime("%Y-%m-%d %H:%M", time.localtime(a.get("created_at", 0))),
            "state": state,
        })
    return out


def accounts_by_invite() -> dict:
    out: dict = {}
    for a in list_accounts():
        out.setdefault(a["invite_id"], []).append(a["username"])
    return out


_signups: dict[str, dict] = {}
_signups_lock = threading.Lock()


def _prune_signups(now: float):
    for k in [k for k, s in _signups.items() if s["expires"] <= now]:
        del _signups[k]


_addr_lock = threading.Lock()
_addr_sends: dict[str, list] = {}
_addr_fails: dict[str, dict] = {}


def address_send_allowed(email: str) -> bool:
    key = _hash(email.lower())
    now = time.time()
    with _addr_lock:
        times = [t for t in _addr_sends.get(key, []) if now - t < 3600]
        allowed = len(times) < MAX_CODES_PER_ADDRESS_HOUR
        if allowed:
            times.append(now)
        _addr_sends[key] = times
        return allowed


def address_locked(email: str) -> bool:
    with _addr_lock:
        rec = _addr_fails.get(_hash(email.lower()))
        return bool(rec and rec["until"] > time.time())


def record_address_failure(email: str):
    key = _hash(email.lower())
    now = time.time()
    with _addr_lock:
        rec = _addr_fails.setdefault(key, {"fails": 0, "until": 0.0})
        if 0 < rec["until"] <= now:
            rec["fails"], rec["until"] = 0, 0.0
        rec["fails"] += 1
        if rec["fails"] >= CODE_MAX_ATTEMPTS:
            rec["fails"], rec["until"] = 0, now + CODE_TTL


def start_signup(invite: dict, username: str, display_name: str, email: str,
                 password: str, code: str, invite_code: str = "") -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _signups_lock:
        _prune_signups(now)
        _signups[_hash(token)] = {
            "invite_id": invite["id"],
            "invite_name": invite.get("name", ""),
            "invite_code": invite_code,
            "apps": list(invite["apps"]),
            "username": username,
            "display_name": display_name,
            "email": email,
            "password": password,
            "code_hash": _code_hash(code),
            "code_expires": now + CODE_TTL,
            "last_sent": now,
            "attempts": 0,
            "busy": False,
            "expires": now + SIGNUP_TTL,
        }
    return token


def get_signup(token: str):
    if not SIGNUP_TOKEN_RE.fullmatch(token or ""):
        return None
    with _signups_lock:
        s = _signups.get(_hash(token))
        if s is None or s["expires"] <= time.time():
            return None
        return dict(s)


def check_code(token: str, code: str) -> str:
    now = time.time()
    key = _hash(token)
    with _signups_lock:
        s = _signups.get(key)
        if s is None or s["expires"] <= now:
            return "missing"
        if s["busy"]:
            return "busy"
        if s["code_expires"] <= now:
            return "expired"
        s["attempts"] += 1
        if hmac.compare_digest(s["code_hash"], _code_hash(code)):
            s["busy"] = True
            return "ok"
        if s["attempts"] >= CODE_MAX_ATTEMPTS:
            del _signups[key]
            return "locked"
        return "wrong"


def set_new_code(token: str, code: str) -> int:
    now = time.time()
    with _signups_lock:
        s = _signups.get(_hash(token))
        if s is None or s["expires"] <= now:
            return -1
        wait = CODE_RESEND_SECONDS - (now - s["last_sent"])
        if wait > 0:
            return math.ceil(wait)
        s["code_hash"] = _code_hash(code)
        s["code_expires"] = now + CODE_TTL
        s["last_sent"] = now
        return 0


def create_account_from_signup(s: dict, ip: str = "-") -> str:
    username = s["username"]
    display_name = s.get("display_name") or username
    invite_id = s["invite_id"]

    if not reserve_invite(invite_id):
        return "exhausted"

    created = False
    try:
        _graphql(CREATE_USER, {"user": {"id": username, "email": s["email"],
                                        "displayName": display_name}})
        created = True
        set_ldap_password(f"uid={username},{LDAP_BASE_DN}", s["password"])
        for app_key in s["apps"]:
            role = APP_GROUPS.get(app_key)
            if role is None:
                audit("signup", "role_absent", ip=ip, username=username,
                      role=app_key)
                continue
            gid = group_id_for(role["group"])
            if gid in RESERVED_GROUP_IDS:
                raise LookupError("group reserved for LLDAP administration")
            _graphql(ADD_TO_GROUP, {"u": username, "g": gid})
    except Exception as e:
        if created:
            try:
                _graphql(DELETE_USER, {"u": username})
            except Exception:
                audit("signup", "rollback_failed", ip=ip, username=username)
        release_invite(invite_id)
        audit("signup", "ldap_failed", ip=ip, username=username,
              error=type(e).__name__, detail=str(e))
        return "failed"
    return "ok"


def finish_signup(token: str, success: bool):
    key = _hash(token or "")
    with _signups_lock:
        if success:
            _signups.pop(key, None)
        elif key in _signups:
            _signups[key]["busy"] = False


def _ldap_connect(bind_dn: str = None, bind_password: str = None) -> Connection:
    dn = LDAP_BIND_DN if bind_dn is None else bind_dn
    password = LDAP_BIND_PASSWORD if bind_password is None else bind_password
    if not LDAP_HOST or not LDAP_BASE_DN or not dn or not password:
        raise RuntimeError("LDAP directory not configured")
    server = Server(LDAP_HOST, port=LDAP_PORT, use_ssl=LDAP_USE_SSL,
                    connect_timeout=LDAP_TIMEOUT)
    conn = Connection(server, user=dn, password=password,
                      receive_timeout=LDAP_TIMEOUT)
    if not conn.bind():
        conn.unbind()
        raise RuntimeError("LDAP bind refused")
    return conn


def ldap_user_exists(value: str) -> bool:
    q = escape_filter_chars(value)
    conn = _ldap_connect()
    try:
        conn.search(LDAP_BASE_DN, f"(&(objectClass=person)(|(uid={q})(mail={q})))",
                    attributes=["uid"])
        if conn.result.get("result") != 0:
            raise RuntimeError("LDAP search refused")
        return len(conn.entries) > 0
    finally:
        conn.unbind()


def set_ldap_password(user_dn: str, new_password: str,
                      bind_dn: str = None, bind_password: str = None):
    conn = _ldap_connect(bind_dn, bind_password)
    try:
        conn.extend.standard.modify_password(user_dn, None, new_password)
        if conn.result.get("result") != 0:
            raise RuntimeError(
                f"LDAP {conn.result.get('result')}: {conn.result.get('description')}"
            )
    finally:
        conn.unbind()


CREATE_USER = "mutation($user: CreateUserInput!) { createUser(user: $user) { __typename } }"
ADD_TO_GROUP = ("mutation($u: String!, $g: Int!) "
                "{ addUserToGroup(userId: $u, groupId: $g) { __typename } }")
DELETE_USER = "mutation($u: String!) { deleteUser(userId: $u) { __typename } }"
GROUPS_QUERY = "query { groups { id displayName } }"
USER_GROUPS_QUERY = "query($u: String!) { user(userId: $u) { id groups { id displayName } } }"
USERS_QUERY = "query { users { id } }"
ACCOUNTS_SYNC_INTERVAL = 60
_accounts_synced_at = 0.0
_accounts_sync_lock = threading.Lock()


def sync_accounts(force: bool = False):
    """Forget accounts that no longer exist in LLDAP.

    Returns the number removed, or None when LLDAP could not be asked (in
    which case nothing is removed). Runs at most once a minute unless forced.
    """
    global _accounts_synced_at
    with _accounts_sync_lock:
        now = time.monotonic()
        if not force and now - _accounts_synced_at < ACCOUNTS_SYNC_INTERVAL:
            return 0
        with _accounts_lock:
            known = {a.get("username") for a in _read_accounts()}
        if not known:
            _accounts_synced_at = now
            return 0
        try:
            data = _graphql(USERS_QUERY, {}) or {}
            users = data.get("users")
            if not isinstance(users, list):
                raise ValueError("unexpected answer")
            existing = {str(u.get("id", "")).lower() for u in users if isinstance(u, dict)}
        except Exception as e:
            logging.getLogger("app").warning("accounts sync skipped: %s", type(e).__name__)
            return None
        _accounts_synced_at = now
        gone = sorted(u for u in known if u and u.lower() not in existing)
        removed = remove_accounts(gone)
        if removed:
            audit("account_sync", "removed", "-", count=removed, usernames=",".join(gone)[:250])
        return removed
REMOVE_FROM_GROUP = ("mutation($u: String!, $g: Int!) "
                     "{ removeUserFromGroup(userId: $u, groupId: $g) { __typename } }")


def lldap_user_groups(username: str) -> list:
    data = _graphql(USER_GROUPS_QUERY, {"u": username}) or {}
    user = data.get("user") or {}
    out = []
    for g in user.get("groups") or []:
        try:
            out.append((int(g["id"]), str(g.get("displayName") or "")))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _guard_managed_user(username: str) -> list:
    """Return the user's groups, refusing anything the portal must not touch."""
    if _is_service_account(username):
        raise PermissionError("service account")
    groups = lldap_user_groups(username)
    for gid, name in groups:
        if gid in RESERVED_GROUP_IDS or name.lower() in RESERVED_GROUP_NAMES:
            raise PermissionError("privileged account")
    return groups


def lldap_group_map() -> dict:
    now = time.time()
    with _GROUP_CACHE_LOCK:
        if _GROUP_CACHE["map"] and now - _GROUP_CACHE["at"] < _GROUP_CACHE_TTL:
            return dict(_GROUP_CACHE["map"])
    groups = (_graphql(GROUPS_QUERY, {}) or {}).get("groups") or []
    mapping = {}
    for g in groups:
        try:
            gid = int(g["id"])
        except (KeyError, TypeError, ValueError):
            continue
        name = str(g.get("displayName") or "").strip()
        if name:
            mapping[name.lower()] = gid
    with _GROUP_CACHE_LOCK:
        _GROUP_CACHE["at"] = time.time()
        _GROUP_CACHE["map"] = dict(mapping)
    return mapping


def group_id_for(reference: str):
    ref = (reference or "").strip()
    if not ref:
        raise LookupError("no LLDAP group is set for this role")
    if ref.isdigit():
        return int(ref)
    try:
        mapping = lldap_group_map()
    except Exception as e:
        raise LookupError(
            f"impossible de lire les groupes de l'annuaire ({type(e).__name__}) : "
            "the group must be given by its numeric ID") from e
    found = mapping.get(ref.lower())
    if found is None:
        raise LookupError(f"group \"{ref}\" does not exist in LLDAP")
    return found


HTTP_RESPONSE_MAX = 1024 * 1024


def _lldap_token() -> str:
    body = json.dumps({"username": LLDAP_ADMIN_USERNAME,
                       "password": LDAP_BIND_PASSWORD}).encode()
    req = urllib.request.Request(
        f"{LLDAP_HTTP_URL}/auth/simple/login", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=LDAP_TIMEOUT) as r:  # nosec B310 - http(s) only, checked on save
        token = json.loads(r.read(HTTP_RESPONSE_MAX).decode()).get("token")
    if not token:
        raise RuntimeError("LLDAP login refused")
    return token


def _graphql(query: str, variables: dict) -> dict:
    token = _lldap_token()
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        f"{LLDAP_HTTP_URL}/api/graphql", data=body,
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=LDAP_TIMEOUT) as r:  # nosec B310 - http(s) only, checked on save
        data = json.loads(r.read(HTTP_RESPONSE_MAX).decode())
    if data.get("errors"):
        raise RuntimeError("GraphQL: " + str(data["errors"][0].get("message", "erreur")))
    return data["data"]


_SMTP_CODE_HINTS = {
    454: "Temporary authentication failure on the server side: try again, and check that the account is not locked.",
    530: "The server requires authentication before sending: fill in the SMTP user and password.",
    534: "The server refuses the authentication method offered: it requires an app password (or a stronger mechanism).",
    535: "Credentials refused: the SMTP user or password is incorrect. Gmail, Outlook and Yahoo usually require an app password (16 characters, copied without spaces), not the account password.",
    538: "The server refused the encrypted credentials: enable STARTTLS (port 587) or SSL (port 465).",
    550: "The server refuses the sender address: it must belong to the domain of the SMTP account.",
}

_SMTP_TLS_HINT = (
    "Encrypted connection refused: check the chosen security (STARTTLS on port 587, SSL on 465). Choosing SSL on a plain port causes exactly this message."
)


def _smtp_error_hint(exc: BaseException, code, lang: str = None) -> str:
    if code in _SMTP_CODE_HINTS:
        return t(_SMTP_CODE_HINTS[code], lang=lang)
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return t(_SMTP_CODE_HINTS[535], lang=lang)
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        text = str(exc).lower()
        if "starttls" in text:
            return t("The server does not offer STARTTLS: switch security to SSL (port 465), or to none if it is a local relay.", lang=lang)
        if "auth" in text:
            return t("The server does not advertise authentication (AUTH): leave the SMTP user empty, or check that the security matches the port (STARTTLS 587, SSL 465).", lang=lang)
        return t("The server does not support the requested feature: check the chosen security (STARTTLS 587, SSL 465).", lang=lang)
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return t("The server closed the connection: the port or security (STARTTLS/SSL) probably does not match.", lang=lang)
    if isinstance(exc, smtplib.SMTPConnectError):
        return t("Connection refused: check the SMTP host and port, and the firewall.", lang=lang)
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return t("The server refuses the sender address: use an address from the domain of the SMTP account.", lang=lang)
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return t("The server refuses the recipient address.", lang=lang)
    if isinstance(exc, smtplib.SMTPHeloError):
        return t("The server rejected the EHLO greeting: check the SMTP host.", lang=lang)
    if isinstance(exc, smtplib.SMTPDataError):
        return t("The server rejected the message content.", lang=lang)
    if isinstance(exc, smtplib.SMTPException):
        return t("SMTP failure: check the host, port, security and credentials.", lang=lang)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return t("The server certificate could not be verified: the host name does not match the certificate presented.", lang=lang)
    if isinstance(exc, ssl.SSLError):
        return t(_SMTP_TLS_HINT, lang=lang)
    if isinstance(exc, socket.gaierror):
        return t("SMTP host name not found: check the SMTP host (DNS name as seen from the container).", lang=lang)
    if isinstance(exc, ConnectionRefusedError):
        return t("Connection refused: nothing is listening on this host and port.", lang=lang)
    if isinstance(exc, TimeoutError):
        return t("Timeout: the SMTP host may not resolve from the container, or the port is filtered by a firewall.", lang=lang)
    if isinstance(exc, OSError):
        return t("Network error: check the host, port and firewall.", lang=lang)
    return ""


def _smtp_error_detail(exc: BaseException, lang: str = None) -> str:
    raw = getattr(exc, "smtp_error", None)
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    server_msg = " ".join(str(raw).split()) if raw else ""
    code = getattr(exc, "smtp_code", None)

    parts = []
    if server_msg and code:
        parts.append(t('server response (code {code}): "{msg}"', lang=lang, code=code, msg=server_msg))
    elif server_msg:
        parts.append(t('server response: "{msg}"', lang=lang, msg=server_msg))
    elif code:
        parts.append(t("server code: {code}", lang=lang, code=code))
    hint = _smtp_error_hint(exc, code, lang=lang)
    if hint:
        parts.append(hint)
        if code in (534, 535) or isinstance(exc, smtplib.SMTPAuthenticationError):
            parts.append(t("Also check that the password has no extra space or line break (copy and paste).", lang=lang))
    if not parts:
        text = " ".join(str(exc).split())
        parts.append(text or type(exc).__name__)
    return " ".join(parts)


def _smtp_send(to_email: str, msg_str: str):
    ctx = ssl.create_default_context()
    if not SMTP_HOST:
        raise RuntimeError("SMTP not configured (see /admin/settings)")
    security = SMTP_SECURITY if SMTP_SECURITY in ("starttls", "ssl", "none") else "starttls"
    if SMTP_USER and security == "none":
        raise RuntimeError("authentication refused without encryption: choose STARTTLS or SSL")
    if security == "ssl":
        server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT, context=ctx)
    else:
        server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT)
    try:
        if security == "starttls":
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
        if SMTP_USER:
            server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(SMTP_FROM or SMTP_USER, to_email, msg_str)
    finally:
        try:
            server.quit()
        except Exception:
            server.close()


def _logo_block(safe_app: str) -> str:
    if not LOGO_URL:
        return ""
    return (f'<tr><td align="center" style="padding:30px 40px 20px 40px;">'
            f'<img src="{html.escape(LOGO_URL, quote=True)}" alt="{safe_app}" width="180" '
            f'style="display:block;max-width:180px;height:auto;"></td></tr>')


def _mail_fill(template: str, **values) -> str:
    out = template
    for key, value in values.items():
        out = out.replace("{" + key + "}", str(value))
    return out


def _mail_html_text(template: str, **values) -> str:
    escaped = {k: html.escape(str(v), quote=True) for k, v in values.items()}
    body = html.escape(template, quote=False)
    for key, value in escaped.items():
        body = body.replace("{" + key + "}", value)
    return body.replace("\n", "<br>")


def send_code_email(to_email: str, display_name: str, code: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(t("Invalid email address.", lang=lang))

    doc_lang = lang if lang in SUPPORTED_LANGS else get_lang()
    safe_name = html.escape(display_name)
    safe_app = html.escape(APP_NAME)
    safe_code = html.escape(code)
    custom_body = MAIL_TEMPLATES.get("code_body", "")
    custom_subject = MAIL_TEMPLATES.get("code_subject", "")
    title = t("Verification code", lang=doc_lang)
    if custom_body:
        greeting = _mail_html_text(custom_body, name=display_name, app=APP_NAME, code=code)
    else:
        greeting = t('Hello <strong style="color:{tcolor};">{name}</strong>, here is your verification code for <span style="color:{tcolor};">{app}</span>:',
                     lang=doc_lang, name=safe_name, app=safe_app, tcolor=MAIL_COLORS["text"])
    validity = t("This code is valid for <strong>10 minutes</strong>. If you did not request this account, you can ignore this email.", lang=doc_lang)
    c = MAIL_COLORS

    html_body = f"""<!DOCTYPE html>
<html lang="{doc_lang}">
<head><meta charset="UTF-8"><title>{title}</title></head>
<body style="margin:0;padding:0;background-color:{c['outer']};font-family:'Segoe UI',Arial,sans-serif;color:{c['text']};">
<table border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color:{c['outer']};padding:40px 0;">
<tr><td align="center">
<table border="0" cellpadding="0" cellspacing="0" width="500" style="background-color:{c['background']};border:1px solid {c['accent']};border-radius:12px;">
{_logo_block(safe_app)}
<tr><td style="padding:10px 40px 30px 40px;">
<h2 style="color:{c['text']};font-size:20px;font-weight:bold;margin:0 0 15px 0;text-transform:uppercase;letter-spacing:1px;">{title}</h2>
<p style="color:{c['text']};font-size:15px;line-height:1.5;margin:0 0 20px 0;">{greeting}</p>
<p style="text-align:center;margin:0 0 20px 0;"><span style="background-color:{c['accent']};border:1px solid {c['accent']};border-radius:6px;color:{c['text']};display:inline-block;font-family:monospace,Arial,sans-serif;font-size:24px;font-weight:bold;letter-spacing:4px;padding:12px 28px;">{safe_code}</span></p>
<p style="color:#888888;font-size:13px;line-height:1.5;margin:0 0 15px 0;">{validity}</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    if custom_body:
        text_body = _mail_fill(custom_body, name=display_name, app=APP_NAME, code=code)
    else:
        text_body = t("Hello {name},\n\nYour {app} verification code is: {code}\n\nIt is valid for 10 minutes.\n\nIf you did not request an account, you can ignore this email.",
                      lang=doc_lang, name=display_name, app=APP_NAME, code=code)

    msg = MIMEMultipart("alternative")
    if custom_subject:
        msg["Subject"] = _mail_fill(custom_subject, app=APP_NAME, name=display_name, code=code)
    else:
        msg["Subject"] = t("[{app}] Verification code", lang=doc_lang, app=APP_NAME)
    msg["From"] = formataddr((APP_NAME, SMTP_FROM))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


def send_test_email(to_email: str):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = t("[{app}] SMTP configuration test", app=APP_NAME)
    msg["From"] = formataddr((APP_NAME, SMTP_FROM or SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(
        t("This is a test email sent from the configuration page of {app}.\n\nIf you receive this message, the SMTP settings are correct.", app=APP_NAME),
        "plain", "utf-8"))
    _smtp_send(to_email, msg.as_string())


def _identity_problem(username: str, display_name: str, email: str):
    if not USERNAME_RE.fullmatch(username):
        return t("Invalid username: 3 to 32 characters, lowercase letters, digits, "
                 "dot, hyphen or underscore.")
    if not DISPLAY_NAME_RE.fullmatch(display_name):
        return t("Invalid display name: 1 to 80 characters.")
    if (len(email) > 254 or CONTROL_CHARS_RE.search(email)
            or not EMAIL_RE.fullmatch(email)):
        return t("Invalid email address.")
    return None


def password_policy_problem(password: str):
    if len(password) < MIN_PASSWORD_LEN:
        return t("Password must be at least {n} characters.", n=MIN_PASSWORD_LEN)
    if not any(c.isupper() for c in password):
        return t("Password must contain at least one uppercase letter.")
    if not any(c.isdigit() for c in password):
        return t("Password must contain at least one digit.")
    if not any(not c.isalnum() for c in password):
        return t("Password must contain at least one special character (e.g. ! ? # -).")
    return None


def _signup_problem(username: str, email: str, password: str, confirm: str):
    """First problem in the signup form as (field, message, audit reason)."""
    if not USERNAME_RE.fullmatch(username):
        return ("username", t("Invalid username: 3 to 32 characters, lowercase letters, "
                              "digits, dot, hyphen or underscore."), "username")
    if (len(email) > 254 or CONTROL_CHARS_RE.search(email)
            or not EMAIL_RE.fullmatch(email)):
        return "email", t("Invalid email address."), "email"
    if not password:
        return "password", t("Password is required."), "password_missing"
    policy = password_policy_problem(password)
    if policy:
        return "password", policy, "password_policy"
    if len(password) > MAX_PASSWORD_LEN or CONTROL_CHARS_RE.search(password):
        return "password", t("Invalid password."), "password_invalid"
    if password != confirm:
        return "confirm", t("The two passwords do not match."), "password_mismatch"
    return None


def _reset_password_problem(password: str, confirm: str):
    if not password:
        return "password", t("Password is required.")
    policy = password_policy_problem(password)
    if policy:
        return "password", policy
    if len(password) > MAX_PASSWORD_LEN or CONTROL_CHARS_RE.search(password):
        return "password", t("Invalid password.")
    if password != confirm:
        return "confirm", t("The two passwords do not match.")
    return None


def mask_email(email: str) -> str:
    local, _, domain = (email or "").partition("@")
    if not domain:
        return email
    shown = local[:1] if len(local) <= 3 else local[:2]
    return f"{shown}{'•' * 3}@{domain}"


def _new_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _labels(apps: list) -> list:
    return [APP_GROUPS[a]["label"] for a in apps if a in APP_GROUPS]


def _set_signup_cookie(resp, token: str):
    resp.set_cookie(SIGNUP_COOKIE, token, max_age=SIGNUP_TTL,
                    secure=_cookie_secure(),
                    httponly=True, samesite="Strict", path="/")


def _invite_page(state: str, status: int = 200, **ctx):
    return make_response(render_template("invite.html", app_name=APP_NAME,
                                         state=state, login_url=LOGIN_URL, **ctx),
                         status)


def _invalid_signup_page(status: int = 410):
    resp = _invite_page("invalid", status)
    resp.delete_cookie(SIGNUP_COOKIE, path="/")
    return resp


def _form_page(code: str, labels: list, error=None, username="", email="",
               status=200, error_field=None):
    return _invite_page("form", status, action=url_for("invite_flow", code=code),
                        apps=labels, error=error, error_field=error_field,
                        username=username, email=email, rules=password_rules(),
                        **turnstile_context())


def _verify_page(s: dict, error=None, info=None, status=200):
    wait = max(0, math.ceil(CODE_RESEND_SECONDS - (time.time() - s.get("last_sent", 0))))
    return _invite_page("verify", status, email=s["email"], masked_email=mask_email(s["email"]),
                        resend_wait=wait, can_restart=bool(s.get("invite_code")),
                        error=error, info=info)


def password_rules() -> list:
    """Rules shown live under the password field (kept in sync with password_policy_problem)."""
    return [
        ("length", t("At least {n} characters", n=MIN_PASSWORD_LEN)),
        ("upper", t("One uppercase letter")),
        ("digit", t("One digit")),
        ("special", t("One special character (! ? # - …)")),
    ]


def turnstile_enabled() -> bool:
    return bool(TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY)


def turnstile_context() -> dict:
    if not turnstile_enabled():
        return {}
    g.turnstile = True
    return {"turnstile_site_key": TURNSTILE_SITE_KEY}


# Tokens Cloudflare already accepted, so that the same form delivered twice
# (browser or proxy retry, back/forward cache) is not refused as a duplicate.
# Bound to the client IP and kept no longer than a token is valid.
TURNSTILE_TOKEN_TTL = 300
_turnstile_seen: dict[str, tuple[str, float]] = {}
_turnstile_seen_lock = threading.Lock()


def _turnstile_seen_ok(token: str, ip: str) -> bool:
    now = time.monotonic()
    with _turnstile_seen_lock:
        for k in [k for k, (_, exp) in _turnstile_seen.items() if exp <= now]:
            del _turnstile_seen[k]
        entry = _turnstile_seen.get(_hash(token))
    return entry is not None and entry[0] == ip


def _turnstile_remember(token: str, ip: str):
    with _turnstile_seen_lock:
        _turnstile_seen[_hash(token)] = (ip, time.monotonic() + TURNSTILE_TOKEN_TTL)


def turnstile_ok(ip: str) -> bool:
    if not turnstile_enabled():
        return True
    token = request.form.get("cf-turnstile-response", "")
    if not token or len(token) > TURNSTILE_TOKEN_MAX:
        audit("turnstile", "missing_token", ip)
        return False
    if _turnstile_seen_ok(token, ip):
        audit("turnstile", "reused", ip)
        return True
    fields = {"secret": TURNSTILE_SECRET_KEY, "response": token}
    try:
        ipaddress.ip_address(ip)
        fields["remoteip"] = ip
    except ValueError:
        pass
    req = urllib.request.Request(
        TURNSTILE_VERIFY_URL, data=urlencode(fields).encode(), method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:  # nosec B310 - fixed https URL
            result = json.loads(r.read(65536).decode("utf-8"))
    except Exception as e:
        audit("turnstile", "unreachable", ip, error=type(e).__name__)
        return False
    if result.get("success") is True:
        _turnstile_remember(token, ip)
        return True
    codes = ",".join(str(c) for c in (result.get("error-codes") or [])[:5])
    audit("turnstile", "rejected", ip, codes=codes)
    return False


MAX_IDENTIFIER_LEN = 254
RESET_TOKEN_RE = re.compile(r"[a-zA-Z0-9_-]{8,128}")
RESET_TTL_SECONDS = 24 * 3600
RESET_PUBLIC_ERROR = "The password reset service is temporarily unavailable."

_reset_cooldowns: dict[str, float] = {}
_reset_cooldowns_lock = threading.Lock()


def reserve_reset_slot(identifier: str) -> int:
    now = time.monotonic()
    key = _hash(identifier)
    with _reset_cooldowns_lock:
        for k in [k for k, t in _reset_cooldowns.items() if now - t >= RESET_COOLDOWN]:
            del _reset_cooldowns[k]
        last = _reset_cooldowns.get(key)
        if last is not None:
            return max(1, math.ceil(RESET_COOLDOWN - (now - last)))
        _reset_cooldowns[key] = now
        return 0


def _ref(value: str) -> str:
    return _hash(value)[:10]


def _token_ref(token: str) -> str:
    return _hash(token)[:10]


def reset_problem():
    if not RESET_BIND_DN or not RESET_BIND_PASSWORD:
        return "reset service account missing"
    if not LDAP_HOST or not LDAP_BASE_DN:
        return "LDAP directory incomplete"
    if not APP_URL:
        return "public URL missing (required for reset links)"
    return None


def _first(entry, name: str) -> str:
    try:
        value = entry[name].value
    except Exception:
        return ""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    return str(value or "").strip()


def _all(entry, name: str) -> list:
    try:
        return [str(v) for v in entry[name].values]
    except Exception:
        return []


def _cn(dn: str) -> str:
    return dn.split(",")[0].split("=", 1)[-1]


def find_user(query: str):
    q = escape_filter_chars(query)
    conn = _ldap_connect(RESET_BIND_DN, RESET_BIND_PASSWORD)
    try:
        conn.search(LDAP_BASE_DN, f"(&(objectClass=person)(|(uid={q})(mail={q})))",
                    attributes=["uid", "mail", "memberOf"])
        if conn.result.get("result") != 0:
            raise RuntimeError("LDAP search refused")
        if len(conn.entries) != 1:
            return None
        entry = conn.entries[0]
        uid = _first(entry, "uid")
        if not uid:
            return None
        return {
            "dn": entry.entry_dn,
            "uid": uid,
            "mail": _first(entry, "mail").lower(),
            "groups": [g.lower() for g in _all(entry, "memberOf")],
        }
    finally:
        conn.unbind()


# Accounts that can administer the directory never get a reset link by email:
# a compromised mailbox must not turn into a directory takeover.
PRIVILEGED_RESET_GROUPS = frozenset({"lldap_admin", "lldap_password_manager"})


def _reset_group_allowed(groups: list) -> bool:
    names = {_cn(g).lower() for g in groups}
    if names.intersection(PRIVILEGED_RESET_GROUPS):
        return False
    if not RESET_ALLOWED_GROUPS:
        return True
    return bool(names.intersection(RESET_ALLOWED_GROUPS))


def _is_service_account(uid: str) -> bool:
    uid = (uid or "").lower()
    return bool(uid) and uid in {(RESET_BIND_USER or "").lower(),
                                 (LLDAP_ADMIN_USERNAME or "").lower()}


_resets: dict[str, dict] = {}
_resets_lock = threading.Lock()


def create_reset_token(user_dn: str, uid: str, mail: str = "") -> str:
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _resets_lock:
        # Expired links, and any older link for the same account, stop working.
        for k in [k for k, v in _resets.items()
                  if v["expires"] <= now or (v["uid"] == uid and not v["busy"])]:
            del _resets[k]
        _resets[_hash(token)] = {"dn": user_dn, "uid": uid, "mail": mail,
                                 "expires": now + RESET_TTL_SECONDS, "busy": False}
    return token


def peek_reset(token: str):
    """Username behind a usable reset link, without consuming it."""
    with _resets_lock:
        entry = _resets.get(_hash(token))
        if entry and not entry["busy"] and entry["expires"] > time.monotonic():
            return entry["uid"]
    return None


def is_reset_token_valid(token: str) -> bool:
    with _resets_lock:
        entry = _resets.get(_hash(token))
        return bool(entry and not entry["busy"]
                    and entry["expires"] > time.monotonic())


def begin_reset(token: str):
    with _resets_lock:
        entry = _resets.get(_hash(token))
        if not entry or entry["busy"] or entry["expires"] <= time.monotonic():
            return None
        entry["busy"] = True
        return {"dn": entry["dn"], "uid": entry["uid"], "mail": entry.get("mail", "")}


def finish_reset(token: str, success: bool):
    key = _hash(token)
    with _resets_lock:
        if success:
            entry = _resets.pop(key, None)
            if entry is not None:
                for k in [k for k, v in _resets.items() if v["uid"] == entry["uid"]]:
                    del _resets[k]
        elif key in _resets:
            _resets[key]["busy"] = False


def send_reset_email(to_email: str, username: str, reset_url: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(t("Invalid email address.", lang=lang))

    doc_lang = lang if lang in SUPPORTED_LANGS else get_lang()
    safe_name = html.escape(username)
    safe_app = html.escape(APP_NAME)
    safe_url = html.escape(reset_url, quote=True)
    custom_body = MAIL_TEMPLATES.get("reset_body", "")
    custom_subject = MAIL_TEMPLATES.get("reset_subject", "")
    title = t("Password reset", lang=doc_lang)
    if custom_body:
        intro = _mail_html_text(custom_body, name=username, app=APP_NAME, url=reset_url)
    else:
        intro = t('Hello <strong style="color:{tcolor};">{name}</strong>, you asked to reset your {app} password. Click the button below:',
                  lang=doc_lang, name=safe_name, app=safe_app, tcolor=MAIL_COLORS["text"])
    button = t("Reset my password", lang=doc_lang)
    validity = t("This link is valid for <strong>24 hours</strong> and can only be used once. If you did not make this request, you can ignore this email.", lang=doc_lang)
    fallback = t("If the button does not work, copy this link:", lang=doc_lang)
    c = MAIL_COLORS

    html_body = f"""<!DOCTYPE html>
<html lang="{doc_lang}">
<head><meta charset="UTF-8"><title>{title}</title></head>
<body style="margin:0;padding:0;background-color:{c['outer']};font-family:'Segoe UI',Arial,sans-serif;color:{c['text']};">
<table border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color:{c['outer']};padding:40px 0;">
<tr><td align="center">
<table border="0" cellpadding="0" cellspacing="0" width="500" style="background-color:{c['background']};border:1px solid {c['accent']};border-radius:12px;">
{_logo_block(safe_app)}
<tr><td style="padding:10px 40px 30px 40px;">
<h2 style="color:{c['text']};font-size:20px;font-weight:bold;margin:0 0 15px 0;text-transform:uppercase;letter-spacing:1px;">{title}</h2>
<p style="color:{c['text']};font-size:15px;line-height:1.5;margin:0 0 20px 0;">{intro}</p>
<p style="text-align:center;margin:0 0 20px 0;"><a href="{safe_url}" target="_blank" style="background-color:{c['accent']};border:1px solid {c['accent']};border-radius:6px;color:{c['text']};display:inline-block;font-family:Arial,sans-serif;font-size:15px;font-weight:bold;padding:12px 28px;text-decoration:none;">{button}</a></p>
<p style="color:#888888;font-size:13px;line-height:1.5;margin:0 0 15px 0;">{validity}</p>
<p style="color:#555555;font-size:11px;margin:0;word-break:break-all;">{fallback} <a href="{safe_url}" style="color:{c['accent']};">{safe_url}</a></p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    if custom_body:
        text_body = _mail_fill(custom_body, name=username, app=APP_NAME, url=reset_url)
    else:
        text_body = t("Hello {name},\n\nReset your {app} password by clicking this link:\n{url}\n\nThis link is valid for 24 hours and can only be used once.\n\nIf you did not make this request, you can ignore this email.",
                      lang=doc_lang, name=username, app=APP_NAME, url=reset_url)
    msg = MIMEMultipart("alternative")
    if custom_subject:
        msg["Subject"] = _mail_fill(custom_subject, app=APP_NAME, name=username)
    else:
        msg["Subject"] = t("[{app}] Reset your password", lang=doc_lang, app=APP_NAME)
    msg["From"] = formataddr((APP_NAME, SMTP_FROM or SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


def send_password_changed_email(to_email: str, username: str, ip: str, lang: str = None):
    to_email = to_email.strip()
    if not EMAIL_RE.fullmatch(to_email) or CONTROL_CHARS_RE.search(to_email):
        raise ValueError(t("Invalid email address.", lang=lang))
    doc_lang = lang if lang in SUPPORTED_LANGS else get_lang()
    when = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime())
    reset_url = f"{APP_URL}/password-reset" if APP_URL else ""
    safe_app = html.escape(APP_NAME)
    c = MAIL_COLORS
    title = t("Password changed", lang=doc_lang)
    intro = t('Hello <strong style="color:{tcolor};">{name}</strong>, the password of your {app} account was just changed.',
              lang=doc_lang, name=html.escape(username), app=safe_app, tcolor=c["text"])
    details = t("Date: <strong>{when}</strong><br>IP address: <strong>{ip}</strong>",
                lang=doc_lang, when=html.escape(when), ip=html.escape(ip))
    warning = t("If you made this change, you have nothing to do. <strong>If it was not you</strong>, request a new reset link right away and contact the administrator.",
                lang=doc_lang)
    button = ""
    if reset_url:
        safe_url = html.escape(reset_url, quote=True)
        button = (f'<p style="text-align:center;margin:0 0 20px 0;"><a href="{safe_url}" target="_blank" '
                  f'style="background-color:{c["accent"]};border:1px solid {c["accent"]};border-radius:6px;'
                  f'color:{c["text"]};display:inline-block;font-family:Arial,sans-serif;font-size:15px;'
                  f'font-weight:bold;padding:12px 28px;text-decoration:none;">'
                  f'{t("It was not me", lang=doc_lang)}</a></p>')
    html_body = f"""<!DOCTYPE html>
<html lang="{doc_lang}">
<head><meta charset="UTF-8"><title>{title}</title></head>
<body style="margin:0;padding:0;background-color:{c['outer']};font-family:'Segoe UI',Arial,sans-serif;color:{c['text']};">
<table border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color:{c['outer']};padding:40px 0;">
<tr><td align="center">
<table border="0" cellpadding="0" cellspacing="0" width="500" style="background-color:{c['background']};border:1px solid {c['accent']};border-radius:12px;">
{_logo_block(safe_app)}
<tr><td style="padding:10px 40px 30px 40px;">
<h2 style="color:{c['text']};font-size:20px;font-weight:bold;margin:0 0 15px 0;text-transform:uppercase;letter-spacing:1px;">{title}</h2>
<p style="color:{c['text']};font-size:15px;line-height:1.5;margin:0 0 15px 0;">{intro}</p>
<p style="color:{c['text']};font-size:14px;line-height:1.6;margin:0 0 20px 0;">{details}</p>
{button}
<p style="color:#888888;font-size:13px;line-height:1.5;margin:0;">{warning}</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    text_body = t("Hello {name},\n\nThe password of your {app} account was just changed.\n\nDate: {when}\nIP address: {ip}\n\nIf it was not you, request a new reset link right away and contact the administrator.",
                  lang=doc_lang, name=username, app=APP_NAME, when=when, ip=ip)
    if reset_url:
        text_body += "\n" + reset_url
    msg = MIMEMultipart("alternative")
    msg["Subject"] = t("[{app}] Your password was changed", lang=doc_lang, app=APP_NAME)
    msg["From"] = formataddr((APP_NAME, SMTP_FROM or SMTP_USER))
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    _smtp_send(to_email, msg.as_string())


def _notify_password_changed(email: str, uid: str, ip: str):
    try:
        send_password_changed_email(email, uid, ip)
        audit("password_change", "notified", ip, username=uid, email=_ref(email))
    except Exception as e:
        audit("password_change", "mail_failed", ip, username=uid, error=type(e).__name__)


def _process_reset(query_input: str, ip: str):
    try:
        user = find_user(query_input)
        if not user:
            audit("reset_request", "user_not_found", ip, identifier=_ref(query_input))
            return
        uid, email = user["uid"], user["mail"]
        if _is_service_account(uid) or not _reset_group_allowed(user["groups"]):
            audit("reset_request", "not_in_group", ip, identifier=_ref(query_input),
                  username=uid,
                  groups=", ".join(_cn(g) for g in user["groups"]) or "aucun")
            return
        if not email or not EMAIL_RE.fullmatch(email):
            audit("reset_request", "no_valid_email", ip, identifier=_ref(query_input),
                  username=uid)
            return
        wait = reserve_reset_slot(uid)
        if wait:
            audit("reset_request", "cooldown", ip, identifier=_ref(query_input),
                  username=uid, retry_after=wait)
            return
        token = create_reset_token(user["dn"], uid, email)
        send_reset_email(email, uid, f"{APP_URL}/reset/{token}")
        audit("reset_request", "email_sent", ip, identifier=_ref(query_input),
              username=uid, email=_ref(email), token=_token_ref(token))
    except Exception as e:
        audit("reset_request", "error", ip, identifier=_ref(query_input),
              error=type(e).__name__)


def _forgot_page(error=None, status=200):
    return make_response(render_template(
        "forgot.html", app_name=APP_NAME, error=error, login_url=LOGIN_URL,
        **turnstile_context()), status)


def _reset_page(state: str, status: int = 200, **ctx):
    if state == "form":
        ctx.setdefault("rules", password_rules())
    return make_response(render_template(
        "reset.html", app_name=APP_NAME, state=state, login_url=LOGIN_URL, **ctx), status)


@app.route("/password-reset", methods=["GET"])
def forgot_password():
    return _forgot_page()


@app.route("/password-reset", methods=["POST"])
@limiter.limit("5 per minute; 10 per hour; 20 per day")
def forgot_password_submit():
    ip = get_client_ip()
    if not _origin_ok():
        audit("reset_request", "origin_rejected", ip)
        return t("Origin not allowed."), 403

    if not turnstile_ok(ip):
        return _forgot_page(error=t(TURNSTILE_ERROR), status=400)

    problem = reset_problem()
    if problem:
        audit("reset_request", "not_configured", ip, detail=problem)
        return _forgot_page(error=t(RESET_PUBLIC_ERROR), status=503)

    query_input = (request.form.get("email") or "").strip().lower()
    if not query_input:
        audit("reset_request", "empty_input", ip)
        return _forgot_page(error=t("Email or username is required."), status=400)
    if len(query_input) > MAX_IDENTIFIER_LEN or CONTROL_CHARS_RE.search(query_input):
        audit("reset_request", "invalid_input", ip)
        return _forgot_page(error=t("Email or username is invalid."), status=400)

    threading.Thread(target=_process_reset, args=(query_input, ip), daemon=True).start()
    return make_response(render_template(
        "forgot_sent.html", app_name=APP_NAME, email=query_input, login_url=LOGIN_URL,
        cooldown_minutes=max(1, math.ceil(RESET_COOLDOWN / 60)),
        cooldown_seconds=int(RESET_COOLDOWN)))


@app.route("/reset/<token>", methods=["GET", "POST"])
@limiter.limit("20 per minute; 60 per hour")
def reset_password(token):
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
        return t("Origin not allowed."), 403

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
        set_ldap_password(entry["dn"], password, RESET_BIND_DN, RESET_BIND_PASSWORD)
        success = True
        audit("password_change", "password_set", ip, token=ref, username=entry["uid"])
        if NOTIFY_PASSWORD_CHANGE and entry.get("mail"):
            threading.Thread(target=_notify_password_changed,
                             args=(entry["mail"], entry["uid"], ip), daemon=True).start()
        return _reset_page("done", notified=bool(NOTIFY_PASSWORD_CHANGE and entry.get("mail")))
    except Exception as e:
        audit("password_change", "ldap_failed", ip, token=ref,
              username=entry["uid"], error=type(e).__name__)
        return _reset_page(
            "form", 502, token=token, account=entry["uid"],
            error=t("Could not update the password. Try again in a few moments."))
    finally:
        finish_reset(token, success)


@app.route("/invite/<code>", methods=["GET", "POST"])
@limiter.limit("30 per minute; 200 per hour")
def invite_flow(code):
    ip = get_client_ip()

    if not INVITE_CODE_RE.fullmatch(code):
        audit("invite", "invalid_invite", ip, reason="format")
        return _invite_page("invalid", 400)

    if request.method == "POST" and not _origin_ok():
        audit("invite", "origin_rejected", ip)
        return t("Origin not allowed."), 403

    inv = find_invite_by_code(code)
    if inv is None:
        audit("invite", "invalid_invite", ip)
        return _invite_page("invalid", 410)

    labels = _labels(inv["apps"])

    if request.method == "GET":
        audit("invite", "opened", ip, invite=inv["id"], name=inv.get("name") or None)
        return _form_page(code, labels)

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
        return _form_page(code, labels, error=problem, error_field=field,
                          username=username, email=email, status=400)

    if not turnstile_ok(ip):
        return _form_page(code, labels, error=t(TURNSTILE_ERROR), username=username,
                          email=email, status=400)

    problem = None
    try:
        if ldap_user_exists(username) or ldap_user_exists(email):
            problem = t(CONFLICT_MSG)
            audit("signup", "conflict", ip, invite=inv["id"], username=username)
    except Exception as e:
        audit("signup", "ldap_failed", ip, error=type(e).__name__)
        problem = t("Service temporarily unavailable. Try again in a few moments.")
    if problem is not None:
        return _form_page(code, labels, error=problem, username=username,
                          email=email, status=400)

    if (address_locked(email) or not address_send_allowed(email)
            or not reserve_code_send(inv["id"])):
        audit("signup", "address_limited", ip, invite=inv["id"])
        return _form_page(code, labels,
                          error=t("Too many code requests. Try again later."),
                          username=username, email=email, status=429)

    code_digits = _new_code()
    try:
        send_code_email(email, display_name, code_digits)
    except Exception as e:
        audit("signup", "mail_failed", ip, error=type(e).__name__,
              detail=_smtp_error_detail(e, lang="en"))
        return _form_page(code, labels,
                          error=t("Could not send the email. Try again in a few moments."),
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
        return t("Origin not allowed."), 403

    token = request.cookies.get(SIGNUP_COOKIE, "")
    s = get_signup(token)
    if s is None:
        return _invalid_signup_page()

    digits = (request.form.get("code") or "").strip()
    if not CODE_RE.fullmatch(digits):
        return _verify_page(s, error=t("Enter the 6-digit code."), status=400)

    if address_locked(s["email"]):
        return _verify_page(s, error=t("Too many attempts. Try again later."), status=429)

    result = check_code(token, digits)
    if result == "ok":
        audit("signup", "code_ok", ip, username=s["username"])
        outcome = create_account_from_signup(s, ip)
        if outcome == "exhausted":
            finish_signup(token, True)
            audit("signup", "invite_exhausted", ip, username=s["username"],
                  invite=s["invite_id"])
            return _invalid_signup_page()
        if outcome == "failed":
            finish_signup(token, False)
            return _verify_page(
                s, status=502,
                error=t("Could not create the account. Try again in a few moments."),
            )
        finish_signup(token, True)
        try:
            record_account(s, ip)
        except DataDirError as e:
            logging.getLogger("app").error("account not recorded: %s", e)
        audit("signup", "account_created", ip, username=s["username"],
              apps=",".join(s["apps"]), invite=s["invite_id"],
              name=s.get("invite_name") or None)
        resp = _invite_page("done", username=s["username"],
                            service_url=SERVICE_URL, service_label=SERVICE_LABEL)
        resp.delete_cookie(SIGNUP_COOKIE, path="/")
        return resp
    if result == "busy":
        return _verify_page(s, error=t("This code is already being verified."),
                            status=409)
    if result == "wrong":
        record_address_failure(s["email"])
        audit("signup", "wrong_code", ip, username=s["username"])
        return _verify_page(s, error=t("Incorrect code."), status=400)
    if result == "expired":
        return _verify_page(s, error=t("This code has expired. Request a new one."), status=400)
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
        return t("Origin not allowed."), 403

    token = request.cookies.get(SIGNUP_COOKIE, "")
    s = get_signup(token)
    if s is None:
        return _invalid_signup_page()

    if address_locked(s["email"]) or not address_send_allowed(s["email"]):
        return _verify_page(s, status=429,
                            error=t("Too many code requests for this address. Try again later."))
    new_code = _new_code()
    wait = set_new_code(token, new_code)
    if wait < 0:
        return _invalid_signup_page()
    if wait > 0:
        return _verify_page(
            s, status=429,
            error=t("Wait {n} more seconds before requesting a new code.", n=wait))

    try:
        send_code_email(s["email"], s.get("display_name") or s["username"], new_code)
    except Exception as e:
        audit("signup", "mail_failed", ip, username=s["username"],
              error=type(e).__name__, detail=_smtp_error_detail(e, lang="en"))
        return _verify_page(s, status=502,
                            error=t("Could not send the email. Try again later."))
    audit("signup", "code_resent", ip, username=s["username"])
    return _verify_page(s, info=t("A new code has been sent."))


@app.route("/verify/restart", methods=["POST"])
@limiter.limit("10 per minute; 30 per hour")
def restart_signup():
    ip = get_client_ip()
    if not _origin_ok():
        audit("signup", "origin_rejected", ip)
        return t("Origin not allowed."), 403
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
        return (parsed.hostname or "", parsed.port)
    except ValueError:
        return (value,)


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
        "admin.html", app_name=APP_NAME, state="dashboard",
        invites=invites,
        stats={
            "active_invites": sum(1 for i in invites if i["active"]),
            "accounts": sum(1 for a in accounts if a["state"] == "active"),
            "accounts_total": len(accounts),
            "roles": len(APP_ROLES),
        },
        info=info,
        apps=[(k, v["label"]) for k, v in APP_GROUPS.items()],
        roles=list(APP_ROLES),
        error=error, new_link=new_link,
        status_items=config_status(), config_ok=all(ok for _, ok in config_status()),
        settings_saved=os.path.exists(SETTINGS_PATH),
        settings_path=SETTINGS_PATH,
    ), status)


def _admin_accounts_page(error=None, info=None, status=200):
    synced = sync_accounts(force=True)
    accounts = list_accounts()
    return make_response(render_template(
        "admin.html", app_name=APP_NAME, state="accounts",
        accounts=accounts, error=error, info=info, sync_failed=synced is None,
        stats={"accounts": sum(1 for a in accounts if a["state"] == "active"),
               "accounts_total": len(accounts)},
    ), status)


def _admin_login_page(error=None, username="", status=200):
    return make_response(render_template(
        "admin.html", app_name=APP_NAME, state="login",
        admin_username=ADMIN_USERNAME, username=username, error=error), status)


def _admin_setup_page(error=None, username="", status=200):
    return make_response(render_template(
        "admin.html", app_name=APP_NAME, state="setup",
        username=username, error=error), status)


def _smtp_summary() -> list:
    labels = {"starttls": "STARTTLS", "ssl": "SSL", "none": "aucune"}
    return [
        ("Host", SMTP_HOST or "(empty)"),
        ("Port", str(SMTP_PORT)),
        ("Security", labels.get(SMTP_SECURITY, SMTP_SECURITY)),
        ("User", SMTP_USER or "(empty — no authentication attempted)"),
        ("Password", "set" if SMTP_PASS else "(empty)"),
        ("Sender", SMTP_FROM or "(empty — the user is used as sender)"),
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
        "admin.html", app_name=APP_NAME, state="settings",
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
        if not ADMIN_PASSWORD_HASH:
            return _admin_setup_page()
        return _admin_login_page()
    return _admin_dashboard()


@app.route("/admin/setup", methods=["POST"])
@limiter.limit("5 per minute; 20 per hour")
def admin_setup():
    ip = get_client_ip()
    if ADMIN_PASSWORD_HASH:
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        audit("admin_setup", "origin_rejected", ip)
        return t("Origin not allowed."), 403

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


@app.route("/admin/login", methods=["POST"])
@limiter.limit("5 per minute; 20 per hour")
def admin_login():
    ip = get_client_ip()
    if not ADMIN_PASSWORD_HASH:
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
    user_ok = hmac.compare_digest(username.encode(), ADMIN_USERNAME.encode())
    try:
        pass_ok = check_password_hash(ADMIN_PASSWORD_HASH, password)
    except ValueError:
        pass_ok = False
    if not (user_ok and pass_ok):
        audit("admin_login", "failed", ip, username=username)
        return _admin_login_page(
            error="Invalid username or password.",
            username=username, status=401)
    _open_admin_session(ADMIN_USERNAME)
    audit("admin_login", "ok", ip, username=username)
    return redirect(url_for("admin_home"))


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    if not _origin_ok():
        return t("Origin not allowed."), 403
    session.clear()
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
        if _endpoint_id(endpoint, cfg.get(endpoint)) == _endpoint_id(
                endpoint, old_cfg.get(endpoint)):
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
    if (admin_user and admin_user != ADMIN_USERNAME) or new_pass:
        current = form.get("admin_current_password", "")
        try:
            current_ok = (len(current) <= MAX_PASSWORD_LEN
                          and check_password_hash(ADMIN_PASSWORD_HASH, current))
        except ValueError:
            current_ok = False
        if not current_ok:
            audit("settings", "failed", ip, admin=session.get("admin_user"),
                  reason="current_password")
            return _admin_settings_page(
                cfg, error=t("Enter the current administrator password to change "
                             "the administrator username or password."), status=400)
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
    r, g, b = (int(ACCENT_COLOR[i:i + 2], 16) for i in (1, 3, 5))
    hover = "#%02x%02x%02x" % tuple(int(c * 0.7) for c in (r, g, b))
    bright = "#%02x%02x%02x" % tuple(int(c + (255 - c) * 0.3) for c in (r, g, b))
    css = (":root{"
           f"--accent:{ACCENT_COLOR};--accent-hover:{hover};--accent-bright:{bright};"
           f"--accent-soft:rgba({r},{g},{b},.14);--accent-glow:rgba({r},{g},{b},.08);"
           f"--accent-glow-strong:rgba({r},{g},{b},.35);"
           f"--focus-ring:0 0 0 2px {ACCENT_COLOR};"
           f"--button-border:{BUTTON_BORDER_COLOR};"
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

    apps = sorted({a for a in request.form.getlist("apps") if a in APP_GROUPS})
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
    base = APP_URL or request.host_url.rstrip("/")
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
    for role in APP_ROLES:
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
    for path in [AUDIT_LOG_PATH] + [f"{AUDIT_LOG_PATH}.{i}" for i in range(1, 11)]:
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
        lines.extend(reversed(chunk.decode("utf-8", "replace").splitlines()))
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
        "admin.html", app_name=APP_NAME, state="audit",
        entries=entries, matched=matched, events=events, results=results,
        levels=AUDIT_LEVELS, filters=filters, limit=limit, page_sizes=AUDIT_PAGE_SIZES,
        audit_path=AUDIT_LOG_PATH, audit_exists=os.path.exists(AUDIT_LOG_PATH)))


@app.route("/admin/sessions/revoke", methods=["POST"])
@limiter.limit("10 per hour")
def admin_revoke_sessions():
    ip = get_client_ip()
    if not _is_admin():
        return redirect(url_for("admin_home"))
    if not _origin_ok():
        return t("Origin not allowed."), 403
    user = session.get("admin_user") or ADMIN_USERNAME
    update_settings({"session_epoch": SESSION_EPOCH + 1})
    _open_admin_session(user)
    audit("admin_sessions", "revoked", ip, admin=user, epoch=SESSION_EPOCH)
    return redirect(url_for("admin_settings", tab="admin", info="Other sessions signed out."))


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


@app.errorhandler(DataDirError)
def data_dir_handler(e):
    audit("data_dir", "error", get_client_ip(), path=request.path)
    logging.getLogger("app").error("data folder: %s", e)
    admin_ctx = request.path.startswith("/admin")
    body = render_template(
        "invite.html", app_name=APP_NAME, state="invalid",
        error=str(e) if admin_ctx else t("Service temporarily unavailable. Try again later."),
        title=t("Settings not saved") if admin_ctx else t("Service unavailable"),
        show_config_hint=admin_ctx,
        uid=os.environ.get("APP_UID", "1000"), gid=os.environ.get("APP_GID", "1000"))
    resp = make_response(body, 500)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(429)
def ratelimit_handler(e):
    audit("rate_limited", "rate_limited", get_client_ip(), path=request.path)
    return t("Too many attempts. Try again later."), 429


@app.route("/")
def index():
    return redirect(url_for("forgot_password"))


@app.route("/healthz")
def healthz():
    if not _data_dir_writable():
        return {"status": "error"}, 503
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
