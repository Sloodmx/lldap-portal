"""JSON file storage: invites, managed accounts and in-memory signups."""

import hmac
import json
import logging
import math
import os
import secrets
import threading
import time

from i18n import t

from portal.settings import ACCOUNTS_PATH, DataDirError, _data_dir_hint
from portal.fsutil import atomic_write_text
from portal.constants import (
    CODE_MAX_ATTEMPTS, CODE_RESEND_SECONDS, CODE_TTL, CONTROL_CHARS_RE,
    INVITE_CODE_ALPHABET, INVITE_CODE_LEN, MAX_CODES_PER_ADDRESS_HOUR,
    MAX_CODES_PER_INVITE, SIGNUP_TOKEN_RE, SIGNUP_TTL)
from portal.auditlog import audit
from portal.security import _code_hash, _hash
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")
_directory = LazyModule("portal.directory")
_routes_admin = LazyModule("portal.routes_admin")

_invites_lock = threading.Lock()


_INVITE_KEYS = ("id", "code_hash", "apps", "uses_total", "uses_left",
                "expires_at", "revoked")


def _read_invites() -> list:
    try:
        with open(_conf.INVITES_PATH, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        logging.getLogger("app").error("invites file unreadable (%s): %s",
                                       _conf.INVITES_PATH, e)
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(),
                             error=e)) from e
    if not isinstance(data, list) or any(
            not isinstance(inv, dict) or any(k not in inv for k in _INVITE_KEYS)
            for inv in data):
        logging.getLogger("app").error("invites file invalid (%s)", _conf.INVITES_PATH)
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(),
                             error="invites.json invalid"))
    return data


def _write_invites(items: list):
    try:
        atomic_write_text(_conf.INVITES_PATH,
                          json.dumps(items, ensure_ascii=False, indent=2))
    except OSError as e:
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(), error=e)) from e


# --- per-group metadata (friendly label + service links, keyed by group UUID) ---

_group_meta_lock = threading.Lock()


def _group_meta_path() -> str:
    return os.path.join(_conf.DATA_DIR, "groups.json")


def _read_group_meta() -> dict:
    path = _group_meta_path()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        logging.getLogger("app").error("groups file unreadable (%s): %s", path, e)
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(), error=e)) from e
    if not isinstance(data, dict):
        logging.getLogger("app").error("groups file invalid (%s)", path)
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(), error="groups.json invalid"))
    return data


def _write_group_meta(data: dict):
    try:
        atomic_write_text(_group_meta_path(), json.dumps(data, ensure_ascii=False, indent=2))
    except OSError as e:
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(), error=e)) from e


def all_group_meta() -> dict:
    with _group_meta_lock:
        raw = _read_group_meta()
    out = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, dict):
            continue
        links = []
        for item in v.get("links") or []:
            if isinstance(item, dict) and item.get("url"):
                links.append({
                    "label": str(item.get("label") or "").strip(),
                    "url": str(item.get("url") or "").strip(),
                })
        out[k.lower()] = {
            "label": str(v.get("label") or "").strip(),
            "links": links,
        }
    return out


def get_group_meta(group_uuid: str) -> dict:
    key = (group_uuid or "").strip().lower()
    return all_group_meta().get(key, {"label": "", "links": []})


def set_group_meta(group_uuid: str, label: str, links: list):
    key = (group_uuid or "").strip().lower()
    clean_label = CONTROL_CHARS_RE.sub(" ", str(label or "")).strip()[:40]
    clean_links = []
    for item in links or []:
        url = str(item.get("url") or "").strip()[:200]
        if not url:
            continue
        lbl = CONTROL_CHARS_RE.sub(" ", str(item.get("label") or "")).strip()[:40]
        clean_links.append({"label": lbl, "url": url})
    with _group_meta_lock:
        data = _read_group_meta()
        if not clean_label and not clean_links:
            data.pop(key, None)
        else:
            data[key] = {"label": clean_label, "links": clean_links}
        _write_group_meta(data)


def _valid_legacy_https_url(url: str) -> bool:
    from urllib.parse import urlsplit
    if not url or any(ord(ch) < 0x20 or ch == "\\" for ch in url):
        return False
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    return True


def migrate_legacy_service_url(lldap_groups=None) -> bool:
    """Lazily migrate legacy settings.json service_url/service_label + roles to groups.json.

    Non-destructive: leaves settings.json untouched. Runs only when groups.json
    does not exist yet. Renamed/deleted groups that no longer exist in LLDAP are
    skipped. Returns True if groups.json was written.
    """
    if os.path.exists(_group_meta_path()):
        return False
    try:
        with open(_conf.SETTINGS_PATH, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return False
    if not isinstance(raw, dict):
        return False
    service_url = str(raw.get("service_url") or "").strip()[:200]
    service_label = CONTROL_CHARS_RE.sub(" ", str(raw.get("service_label") or "")).strip()[:40]
    if not service_url or not _valid_legacy_https_url(service_url):
        return False
    roles = _conf.resolve_roles({"roles": raw.get("roles")})
    if not roles:
        return False
    if lldap_groups is None:
        try:
            lldap_groups = _directory.lldap_list_groups()
        except Exception:
            return False
    by_name = {}
    by_id = {}
    by_uuid = {}
    for g in lldap_groups or []:
        uuid = str(g.get("uuid") or "").strip().lower()
        if not uuid:
            continue
        by_uuid[uuid] = uuid
        name = str(g.get("name") or "").strip().lower()
        if name:
            by_name[name] = uuid
        gid = g.get("id")
        if gid is not None:
            by_id[str(gid)] = uuid
    migrated = {}
    for role in roles:
        ref = str(role.get("group") or "").strip()
        ref_lower = ref.lower()
        uuid = by_uuid.get(ref_lower) or by_id.get(ref) or by_name.get(ref_lower)
        if not uuid or uuid in migrated:
            continue
        lbl = CONTROL_CHARS_RE.sub(" ", str(role.get("label") or "")).strip()[:40]
        migrated[uuid] = {
            "label": lbl,
            "links": [{"label": service_label, "url": service_url}],
        }
    if not migrated:
        return False
    with _group_meta_lock:
        if os.path.exists(_group_meta_path()):
            return False
        try:
            _write_group_meta(migrated)
        except DataDirError as e:
            logging.getLogger("app").warning("legacy service_url migration failed: %s", e)
            return False
    logging.getLogger("app").info(
        "migrated legacy service_url to %d group(s) in groups.json", len(migrated))
    return True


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


def _code_send_limit(inv: dict) -> int:
    return max(MAX_CODES_PER_INVITE, 2 * int(inv.get("uses_total", 1)))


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
        elif inv["uses_left"] <= 0 or inv.get("codes_sent", 0) >= _code_send_limit(inv):
            status = "Used up"
        else:
            status = "Active"
        apps_list = [_conf.APP_GROUPS.get(a, {}).get("label", a) for a in inv["apps"]]
        out.append({
            "id": inv["id"],
            "name": inv.get("name", ""),
            "apps": ", ".join(apps_list),
            "apps_list": apps_list,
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


def revoke_all_invites() -> int:
    """Revoke every currently usable invite and return how many changed."""
    revoked = 0
    with _invites_lock:
        items = _read_invites()
        for inv in items:
            if _invite_usable(inv):
                inv["revoked"] = True
                revoked += 1
        if revoked:
            _write_invites(items)
    return revoked


def regenerate_invite(invite_id: str):
    """Issue a new invite code for an active invite, invalidating the old one.

    Returns the new plaintext code, or ``None`` if the invite does not exist
    or is not active (revoked, expired, or used up).
    """
    with _invites_lock:
        items = _read_invites()
        for inv in items:
            if inv["id"] == invite_id:
                if not _invite_usable(inv):
                    return None
                code = "".join(secrets.choice(INVITE_CODE_ALPHABET) for _ in range(INVITE_CODE_LEN))
                inv["code_hash"] = _hash(code)
                _write_invites(items)
                return code
    return None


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
                if not _invite_usable(inv) or inv.get("codes_sent", 0) >= _code_send_limit(inv):
                    return False
                inv["codes_sent"] = inv.get("codes_sent", 0) + 1
                _write_invites(items)
                return True
    return False


def release_code_send(invite_id: str):
    with _invites_lock:
        items = _read_invites()
        for inv in items:
            if inv["id"] == invite_id:
                if inv.get("codes_sent", 0) > 0:
                    inv["codes_sent"] -= 1
                    _write_invites(items)
                return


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
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        logging.getLogger("app").error("accounts file unreadable (%s): %s", ACCOUNTS_PATH, e)
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(),
                             error=e)) from e
    if not isinstance(data, list) or any(not isinstance(a, dict) for a in data):
        logging.getLogger("app").error("accounts file invalid (%s)", ACCOUNTS_PATH)
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(),
                             error="accounts.json invalid"))
    return data


def _write_accounts(items: list):
    try:
        atomic_write_text(ACCOUNTS_PATH,
                          json.dumps(items, ensure_ascii=False, indent=2))
    except OSError as e:
        raise DataDirError(t("{hint} [detail: {error}]", hint=_data_dir_hint(), error=e)) from e


def record_account(s: dict, ip: str):
    item = {
        "username": s["username"],
        "email": s["email"],
        "invite_id": s["invite_id"],
        "invite_name": s.get("invite_name", ""),
        "apps": list(s["apps"]),
        "group_ids": list(s.get("group_ids") or []),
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
            "apps": ", ".join(_conf.APP_GROUPS.get(k, {}).get("label", k) for k in a.get("apps", [])),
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


def address_send_available(email: str) -> bool:
    key = _hash(email.lower())
    now = time.time()
    with _addr_lock:
        times = [t for t in _addr_sends.get(key, []) if now - t < 3600]
        return len(times) < MAX_CODES_PER_ADDRESS_HOUR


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


def refund_address_send(email: str):
    key = _hash(email.lower())
    now = time.time()
    with _addr_lock:
        times = [t for t in _addr_sends.get(key, []) if now - t < 3600]
        if times:
            times.pop()
        _addr_sends[key] = times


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


def code_resend_wait(token: str) -> int:
    """Seconds to wait before resending, -1 when the signup is gone."""
    now = time.time()
    with _signups_lock:
        s = _signups.get(_hash(token))
        if s is None or s["expires"] <= now:
            return -1
        wait = CODE_RESEND_SECONDS - (now - s["last_sent"])
        return max(0, math.ceil(wait))


def commit_new_code(token: str, code: str) -> bool:
    now = time.time()
    with _signups_lock:
        s = _signups.get(_hash(token))
        if s is None or s["expires"] <= now:
            return False
        s["code_hash"] = _code_hash(code)
        s["code_expires"] = now + CODE_TTL
        s["last_sent"] = now
        s["attempts"] = 0
        return True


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
        s["attempts"] = 0
        return 0


def create_account_from_signup(s: dict, ip: str = "-") -> str:
    username = s["username"]
    display_name = s.get("display_name") or username
    invite_id = s["invite_id"]

    if not reserve_invite(invite_id):
        return "exhausted"

    created = False
    attempted = False
    group_ids = []
    try:
        attempted = True
        _directory._graphql(_directory.CREATE_USER, {"user": {"id": username, "email": s["email"],
                                        "displayName": display_name}})
        created = True
        _directory.set_ldap_password(f"uid={username},{_conf.LDAP_BASE_DN}", s["password"])
        for app_key in s["apps"]:
            role = _conf.APP_GROUPS.get(app_key)
            group_ref = role["group"] if role is not None else app_key
            try:
                gid = _directory.group_id_for(group_ref)
            except _directory.GroupNotFoundError:
                audit("signup", "role_absent", ip=ip, username=username,
                      role=app_key)
                continue
            if gid in _routes_admin.RESERVED_GROUP_IDS:
                raise LookupError("group reserved for LLDAP administration")
            _directory._graphql(_directory.ADD_TO_GROUP, {"u": username, "g": gid})
            group_ids.append(gid)
    except Exception as e:
        detail = str(e).lower()
        is_conflict = (not created) and (
            "unique constraint" in detail
            or "already exists" in detail
            or "duplicate" in detail
        )
        if is_conflict:
            release_invite(invite_id)
            audit("signup", "conflict", ip, username=username,
                  invite=invite_id, detail=str(e))
            return "conflict"
        rollback_ok = True
        if attempted and not created:
            # Without a confirmed createUser, an account with this name may belong
            # to someone else (name taken since the form was sent): never delete it.
            # Leave a trace so an administrator can check it.
            try:
                if _directory.ldap_user_exists(username):
                    audit("signup", "existing_account_kept", ip=ip, username=username,
                          invite=invite_id)
            except Exception:
                pass
        if created:
            try:
                _directory._graphql(_directory.DELETE_USER, {"u": username})
            except Exception:
                rollback_ok = False
                audit("signup", "rollback_failed", ip=ip, username=username)
        if rollback_ok:
            release_invite(invite_id)
        audit("signup", "ldap_failed", ip=ip, username=username,
              error=type(e).__name__, detail=str(e))
        return "failed"
    s["group_ids"] = group_ids
    return "ok"


def finish_signup(token: str, success: bool):
    key = _hash(token or "")
    with _signups_lock:
        if success:
            _signups.pop(key, None)
        elif key in _signups:
            _signups[key]["busy"] = False
