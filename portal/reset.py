"""Password reset logic: user lookup, reset tokens and notifications."""

import math
import re
import secrets
import threading
import time

from flask import make_response, render_template
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import parse_dn

from i18n import N_

from portal.constants import EMAIL_RE
from portal.auditlog import audit
from portal.security import _hash
from portal.directory import _ldap_connect
from portal.mail import send_password_changed_email, send_reset_email
from portal.turnstile import turnstile_context
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")
_routes_public = LazyModule("portal.routes_public")

MAX_IDENTIFIER_LEN = 254
RESET_TOKEN_RE = re.compile(r"[a-zA-Z0-9_-]{8,128}")
RESET_TTL_SECONDS = 24 * 3600
RESET_PUBLIC_ERROR = N_("The password reset service is temporarily unavailable.")

_reset_cooldowns: dict[str, float] = {}
_reset_cooldowns_lock = threading.Lock()


def reserve_reset_slot(identifier: str) -> int:
    now = time.monotonic()
    key = _hash(identifier)
    with _reset_cooldowns_lock:
        for k in [k for k, t in _reset_cooldowns.items() if now - t >= _conf.RESET_COOLDOWN]:
            del _reset_cooldowns[k]
        last = _reset_cooldowns.get(key)
        if last is not None:
            return max(1, math.ceil(_conf.RESET_COOLDOWN - (now - last)))
        _reset_cooldowns[key] = now
        return 0


def _ref(value: str) -> str:
    return _hash(value)[:10]


def _token_ref(token: str) -> str:
    return _hash(token)[:10]


def reset_problem():
    if not _conf.RESET_BIND_DN or not _conf.RESET_BIND_PASSWORD:
        return "reset service account missing"
    if not _conf.LDAP_HOST or not _conf.LDAP_BASE_DN:
        return "LDAP directory incomplete"
    if not _conf.APP_URL:
        return "public URL missing (required for reset links)"
    if not _conf.SMTP_HOST or not (_conf.SMTP_FROM or _conf.SMTP_USER):
        return "SMTP not configured"
    return None


def _first(entry, name: str) -> str:
    try:
        value = entry[name].value
    except Exception:
        return ""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    return str(value or "").strip()


def _member_of(entry):
    """Group DNs, or None when the attribute cannot be read (fail closed)."""
    try:
        return [str(v).lower() for v in entry["memberOf"].values]
    except Exception:
        return None


def _cn(dn: str) -> str:
    try:
        rdns = parse_dn(dn)
        if rdns:
            value = rdns[0][1]
            # Unescape RFC 4514 escapes (\, \+ etc.) in the first RDN.
            return re.sub(r"\\(.)", r"\1", value)
    except Exception:
        pass
    return dn.split(",")[0].split("=", 1)[-1]


def find_user(query: str):
    q = escape_filter_chars(query)
    conn = _ldap_connect(_conf.RESET_BIND_DN, _conf.RESET_BIND_PASSWORD)
    try:
        conn.search(_conf.LDAP_BASE_DN, f"(&(objectClass=person)(|(uid={q})(mail={q})))",
                    attributes=["uid", "mail", "memberOf", "entryUUID"])
        if conn.result.get("result") != 0:
            raise RuntimeError("LDAP search refused")
        if len(conn.entries) != 1:
            return None
        entry = conn.entries[0]
        uid = _first(entry, "uid")
        if not uid:
            return None
        groups = _member_of(entry)
        return {
            "dn": entry.entry_dn,
            "uid": uid,
            "mail": _first(entry, "mail").lower(),
            "groups": groups,
            "uuid": _first(entry, "entryUUID"),
        }
    finally:
        conn.unbind()


# Accounts that can administer or read the whole directory never get a reset link by email:
# a compromised mailbox must not turn into a directory takeover.
PRIVILEGED_RESET_GROUPS = frozenset({"lldap_admin", "lldap_password_manager",
                                     "lldap_strict_readonly"})


def _reset_group_allowed(groups) -> bool:
    if groups is None:
        return False
    names = {_cn(g).lower() for g in groups}
    if names.intersection(PRIVILEGED_RESET_GROUPS):
        return False
    if not _conf.RESET_ALLOWED_GROUPS:
        return True
    return bool(names.intersection(_conf.RESET_ALLOWED_GROUPS))


def _is_service_account(uid: str) -> bool:
    uid = (uid or "").lower()
    return bool(uid) and uid in {(_conf.RESET_BIND_USER or "").lower(),
                                 (_conf.LLDAP_ADMIN_USERNAME or "").lower()}


_resets: dict[str, dict] = {}
_resets_lock = threading.Lock()


def create_reset_token(user_dn: str, uid: str, mail: str = "", uuid: str = "",
                       replace: bool = True) -> str:
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _resets_lock:
        # Purge expired links and, unless the caller will send the email first,
        # immediately invalidate older links of the same account.
        for k in [k for k, v in _resets.items()
                  if v["expires"] <= now
                  or (replace and v["uid"] == uid and not v["busy"])]:
            del _resets[k]
        _resets[_hash(token)] = {"dn": user_dn, "uid": uid, "mail": mail,
                                 "uuid": uuid, "expires": now + RESET_TTL_SECONDS,
                                 "busy": False}
    return token


def discard_reset_token(token: str):
    with _resets_lock:
        _resets.pop(_hash(token), None)


def invalidate_other_tokens(uid: str, keep_token: str):
    keep = _hash(keep_token)
    with _resets_lock:
        for k in [k for k, v in _resets.items() if v["uid"] == uid and k != keep]:
            del _resets[k]


def release_reset_slot(identifier: str):
    key = _hash(identifier)
    with _reset_cooldowns_lock:
        _reset_cooldowns.pop(key, None)


def validate_reset_account(entry: dict):
    """Re-check the account at token consumption time.

    Returns (ok, reason).  Raises on LDAP errors (caller reports 502 without
    consuming the token).
    """
    user = find_user(entry["uid"])
    if not user:
        return False, "missing"
    stored_uuid = entry.get("uuid") or ""
    if stored_uuid and user.get("uuid") and stored_uuid != user["uuid"]:
        return False, "recreated"
    if user["uid"].lower() != entry["uid"].lower():
        return False, "mismatch"
    if entry.get("mail") and user.get("mail") and entry["mail"].lower() != user["mail"]:
        return False, "email_changed"
    if _is_service_account(user["uid"]) or not _reset_group_allowed(user["groups"]):
        return False, "privileged"
    entry["dn"] = user["dn"]
    return True, ""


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


def forget_resets(uid: str):
    """Drop every link of an account: its username may be taken by someone else later."""
    with _resets_lock:
        for k in [k for k, v in _resets.items() if v["uid"].lower() == uid.lower()]:
            del _resets[k]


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
                  groups=", ".join(_cn(g) for g in (user["groups"] or [])) or "none")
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
        token = create_reset_token(user["dn"], uid, email,
                                   uuid=user.get("uuid", ""), replace=False)
        try:
            send_reset_email(email, uid, f"{_conf.APP_URL}/reset/{token}")
        except Exception as e:
            discard_reset_token(token)
            release_reset_slot(uid)
            audit("reset_request", "error", ip, identifier=_ref(query_input),
                  error=type(e).__name__)
            return
        invalidate_other_tokens(uid, token)
        audit("reset_request", "email_sent", ip, identifier=_ref(query_input),
              username=uid, email=_ref(email), token=_token_ref(token))
    except Exception as e:
        audit("reset_request", "error", ip, identifier=_ref(query_input),
              error=type(e).__name__)


def _forgot_page(error=None, status=200):
    return make_response(render_template(
        "forgot.html", app_name=_conf.APP_NAME, error=error, login_url=_conf.LOGIN_URL,
        **turnstile_context()), status)


def _reset_page(state: str, status: int = 200, **ctx):
    if state == "form":
        ctx.setdefault("rules", _routes_public.password_rules())
    return make_response(render_template(
        "reset.html", app_name=_conf.APP_NAME, state=state, login_url=_conf.LOGIN_URL, **ctx), status)
