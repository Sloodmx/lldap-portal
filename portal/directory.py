"""LLDAP access: LDAP (ldap3) and the GraphQL admin API."""

import json
import logging
import os
import ssl
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from ldap3 import Connection, Server, Tls
from ldap3.utils.conv import escape_filter_chars

from portal.settings import _GROUP_CACHE, _GROUP_CACHE_LOCK, _GROUP_CACHE_TTL
from portal.auditlog import audit
from portal.storage import (
    _accounts_lock, _read_accounts, all_group_meta, read_groups_snapshot,
    remove_accounts, remove_group_meta, write_groups_snapshot)
from portal.settings import DataDirError
from portal._lazy import LazyModule

_conf = LazyModule("portal.settings")
_reset = LazyModule("portal.reset")
_routes_admin = LazyModule("portal.routes_admin")
_access_notify = LazyModule("portal.access_notify")
_stub_groups = LazyModule("portal.stub_groups")

def _ldap_connect(bind_dn: str = None, bind_password: str = None) -> Connection:
    dn = _conf.LDAP_BIND_DN if bind_dn is None else bind_dn
    password = _conf.LDAP_BIND_PASSWORD if bind_password is None else bind_password
    if not _conf.LDAP_HOST or not _conf.LDAP_BASE_DN or not dn or not password:
        raise RuntimeError("LDAP directory not configured")
    tls = None
    if _conf.LDAP_USE_SSL:
        # ldap3 does not check certificates unless told to.
        verify, ca_file = _conf.ldap_tls_options()
        tls = Tls(validate=ssl.CERT_REQUIRED if verify else ssl.CERT_NONE, ca_certs_file=ca_file)
    server = Server(_conf.LDAP_HOST, port=_conf.LDAP_PORT, use_ssl=_conf.LDAP_USE_SSL, tls=tls,
                    connect_timeout=_conf.LDAP_TIMEOUT)
    conn = Connection(server, user=dn, password=password,
                      receive_timeout=_conf.LDAP_TIMEOUT)
    if not conn.bind():
        conn.unbind()
        raise RuntimeError("LDAP bind refused")
    return conn


def ldap_user_exists(value: str) -> bool:
    q = escape_filter_chars(value)
    conn = _ldap_connect()
    try:
        conn.search(_conf.LDAP_BASE_DN, f"(&(objectClass=person)(|(uid={q})(mail={q})))",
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
GROUPS_QUERY = "query { groups { id displayName uuid } }"
USER_GROUPS_QUERY = "query($u: String!) { user(userId: $u) { id groups { id displayName } } }"
USERS_QUERY = "query { users { id } }"
USERS_DETAIL_QUERY = "query { users { id uuid displayName email creationDate groups { id displayName } } }"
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
        for username in gone:
            _reset.forget_resets(username)
        if removed:
            audit("account_sync", "removed", "-", count=removed, usernames=",".join(gone)[:250])
        return removed


GROUPS_SYNC_INTERVAL = 60
_groups_synced_at = 0.0
_groups_sync_lock = threading.Lock()


def sync_groups(force: bool = False, groups: list = None, users: list = None):
    """Detect groups deleted directly in LLDAP, prune stale state, and notify members.

    Compares the live LLDAP group list against a persisted snapshot
    (``groups_snapshot.json``) so deletions that happened while the portal was
    offline are still caught on the next sync. Returns the number of deleted
    groups processed, or None when LLDAP could not be queried (in which case
    nothing is modified). Runs at most once a minute unless forced.
    """
    global _groups_synced_at
    with _groups_sync_lock:
        now = time.monotonic()
        if not force and now - _groups_synced_at < GROUPS_SYNC_INTERVAL:
            return 0
        try:
            curr_groups = lldap_list_groups(include_reserved=False) if groups is None else [
                g for g in groups if not g.get("protected")
            ]
            curr_users = lldap_list_users() if users is None else users
        except Exception as e:
            logging.getLogger("app").warning("groups sync skipped: %s", type(e).__name__)
            return None

        try:
            meta = all_group_meta()
        except DataDirError:
            meta = {}

        uuid_by_gid = {}
        curr_snapshot = {}
        for g in curr_groups:
            guuid = str(g.get("uuid") or "").strip().lower()
            name = str(g.get("name") or "").strip()
            if not guuid:
                continue
            try:
                gid = int(g["id"])
                uuid_by_gid[gid] = guuid
            except (KeyError, TypeError, ValueError):
                pass
            label = str((meta.get(guuid) or {}).get("label") or "").strip()
            curr_snapshot[guuid] = {
                "name": name,
                "label": label,
                "members": [],
            }

        live_users = {}
        for u in curr_users:
            username = str(u.get("username") or "").strip()
            email = str(u.get("email") or "").strip()
            if not username:
                continue
            live_users[username.lower()] = {"username": username, "email": email}
            for gid, _gname in u.get("groups") or []:
                guuid = uuid_by_gid.get(gid)
                if guuid and guuid in curr_snapshot:
                    curr_snapshot[guuid]["members"].append({
                        "username": username,
                        "email": email,
                    })

        prev = read_groups_snapshot()
        if prev and not curr_snapshot:
            # An empty answer is far more likely a glitch than every group being deleted.
            logging.getLogger("app").warning("groups sync skipped: LLDAP returned no group")
            return None
        # Save first: if this fails, notifying now would notify again on every poll.
        if curr_snapshot != prev and not write_groups_snapshot(curr_snapshot):
            return None
        _groups_synced_at = now
        gone = []
        notified = 0
        gone_labels = []
        if prev is not None:
            gone = sorted(str(u).strip().lower() for u in prev if str(u).strip().lower() not in curr_snapshot)
            if gone:
                for guuid in gone:
                    info = prev.get(guuid) or prev.get(guuid.upper()) or {}
                    if not isinstance(info, dict):
                        info = {}
                    label = (
                        str(info.get("label") or "").strip()
                        or str((meta.get(guuid) or {}).get("label") or "").strip()
                        or str(info.get("name") or "").strip()
                        or guuid
                    )
                    gone_labels.append(label)
                    for m in info.get("members") or []:
                        if not isinstance(m, dict):
                            continue
                        uname_key = str(m.get("username") or "").strip().lower()
                        if not uname_key or uname_key not in live_users:
                            continue
                        live = live_users[uname_key]
                        email = live["email"] or str(m.get("email") or "").strip()
                        if not email:
                            continue
                        _access_notify.queue_user_groups_change(live["username"], email, [], [label])
                        notified += 1
                for prune in (remove_group_meta, _stub_groups.prune_deleted_groups):
                    try:
                        prune(gone)
                    except DataDirError as e:
                        logging.getLogger("app").warning("deleted groups not pruned: %s", e)
                audit("group_sync", "removed", "-", count=len(gone),
                      groups=",".join(gone_labels)[:250], notified=notified)

        return len(gone)


_poller_lock = threading.Lock()
_poller_wake = threading.Event()
_poller_thread = None


def notify_poll_interval_changed():
    """Wake the background directory poller so a new interval applies immediately."""
    _poller_wake.set()


def _poll_once():
    if not getattr(_conf, "LLDAP_HTTP_URL", ""):
        return
    try:
        sync_accounts(force=True)
    except Exception as e:
        logging.getLogger("app").warning("directory poll accounts failed: %s", type(e).__name__)
    try:
        sync_groups(force=True)
    except Exception as e:
        logging.getLogger("app").warning("directory poll groups failed: %s", type(e).__name__)


def _poll_loop():
    _poll_once()
    while True:
        try:
            interval = max(1, int(getattr(_conf, "LLDAP_POLL_INTERVAL", 60) or 60))
        except (TypeError, ValueError):
            interval = 60
        _poller_wake.wait(timeout=interval)
        _poller_wake.clear()
        _poll_once()


def start_directory_poller() -> bool:
    """Start the background LLDAP sync thread once per process.

    Returns True when a new thread was started, False if already running or
    disabled under pytest.
    """
    global _poller_thread
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    with _poller_lock:
        if _poller_thread is not None and _poller_thread.is_alive():
            return False
        t = threading.Thread(target=_poll_loop, name="lldap-poller", daemon=True)
        t.start()
        _poller_thread = t
        return True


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


def _is_reserved_group(gid: int, name: str) -> bool:
    return (gid in _routes_admin.RESERVED_GROUP_IDS
            or (name or "").lower() in _routes_admin.RESERVED_GROUP_NAMES)


def is_protected_user(username: str, groups: list) -> bool:
    if _reset._is_service_account(username):
        return True
    return any(_is_reserved_group(gid, name) for gid, name in groups)


def _guard_managed_user(username: str) -> list:
    """Return the user's groups, refusing anything the portal must not touch."""
    if _reset._is_service_account(username):
        raise PermissionError("service account")
    groups = lldap_user_groups(username)
    for gid, name in groups:
        if _is_reserved_group(gid, name):
            raise PermissionError("privileged account")
    return groups


def lldap_list_users() -> list:
    """Return all users from LLDAP with their groups and protection status."""
    data = _graphql(USERS_DETAIL_QUERY, {}) or {}
    users = data.get("users")
    if not isinstance(users, list):
        raise ValueError("unexpected answer")
    out = []
    for u in users:
        if not isinstance(u, dict):
            continue
        username = str(u.get("id") or "").strip().lower()
        if not username:
            continue
        groups = []
        for g in u.get("groups") or []:
            try:
                groups.append((int(g["id"]), str(g.get("displayName") or "").strip()))
            except (KeyError, TypeError, ValueError):
                continue
        groups.sort(key=lambda pair: (pair[1].lower(), pair[0]))
        out.append({
            "username": username,
            "uuid": str(u.get("uuid") or "").strip().lower(),
            "display_name": str(u.get("displayName") or "").strip(),
            "email": str(u.get("email") or "").strip(),
            "created": str(u.get("creationDate") or "").strip(),
            "groups": groups,
            "protected": is_protected_user(username, groups),
        })
    out.sort(key=lambda row: row["username"])
    return out


def lldap_list_groups(include_reserved: bool = False) -> list:
    """Return groups from LLDAP sorted by name (non-reserved only by default)."""
    data = _graphql(GROUPS_QUERY, {}) or {}
    groups = data.get("groups") or []
    out = []
    for g in groups:
        try:
            gid = int(g["id"])
        except (KeyError, TypeError, ValueError):
            continue
        name = str(g.get("displayName") or "").strip()
        if not name:
            continue
        reserved = _is_reserved_group(gid, name)
        if reserved and not include_reserved:
            continue
        row = {
            "id": gid,
            "name": name,
            "uuid": str(g.get("uuid") or "").strip().lower(),
        }
        if include_reserved:
            row["protected"] = reserved
        out.append(row)
    out.sort(key=lambda row: (row["name"].lower(), row["id"]))
    return out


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


class GroupNotFoundError(LookupError):
    """Raised when a group reference genuinely does not exist in LLDAP."""


def group_id_for(reference: str):
    ref = (reference or "").strip()
    if not ref:
        raise GroupNotFoundError("no LLDAP group is set for this role")
    if ref.isdigit():
        if not ref.isascii():
            raise GroupNotFoundError(f"group \"{ref}\" does not exist in LLDAP")
        gid = int(ref)
        if gid <= 0:
            raise GroupNotFoundError(f"group \"{ref}\" does not exist in LLDAP")
        return gid
    # Resolve immutable group UUID first (survives group renames in LLDAP).
    ref_lower = ref.lower()
    if len(ref_lower) == 36 and ref_lower.count("-") == 4:
        try:
            groups = (_graphql(GROUPS_QUERY, {}) or {}).get("groups") or []
        except Exception as e:
            raise LookupError(f"could not read directory groups ({type(e).__name__})") from e
        for g in groups:
            if str(g.get("uuid") or "").strip().lower() == ref_lower:
                return int(g["id"])
        raise GroupNotFoundError(f"group \"{ref}\" does not exist in LLDAP")
    try:
        mapping = lldap_group_map()
    except Exception as e:
        raise LookupError(
            f"impossible de lire les groupes de l'annuaire ({type(e).__name__}) : "
            "the group must be given by its numeric ID") from e
    found = mapping.get(ref_lower)
    if found is None:
        raise GroupNotFoundError(f"group \"{ref}\" does not exist in LLDAP")
    return found


HTTP_RESPONSE_MAX = 1024 * 1024


def _origin(url: str) -> tuple:
    parts = urlsplit(url)
    port = parts.port
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return (parts.scheme.lower(), (parts.hostname or "").lower(), port)


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects to another origin: urllib copies Authorization headers."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _origin(req.full_url) != _origin(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_HTTP_OPENER = urllib.request.build_opener(_SameOriginRedirectHandler())


def _http_open(req, timeout):
    parts = urlsplit(req.full_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RuntimeError("LLDAP HTTP URL invalid")
    try:
        return _HTTP_OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError:
        raise
    except ValueError as e:
        raise RuntimeError("LLDAP HTTP URL invalid") from e


def _lldap_token() -> str:
    body = json.dumps({"username": _conf.LLDAP_ADMIN_USERNAME,
                       "password": _conf.LDAP_BIND_PASSWORD}).encode()
    req = urllib.request.Request(
        f"{_conf.LLDAP_HTTP_URL}/auth/simple/login", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with _http_open(req, _conf.LDAP_TIMEOUT) as r:
        token = json.loads(r.read(HTTP_RESPONSE_MAX).decode()).get("token")
    if not token:
        raise RuntimeError("LLDAP login refused")
    return token


def _graphql(query: str, variables: dict) -> dict:
    token = _lldap_token()
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        f"{_conf.LLDAP_HTTP_URL}/api/graphql", data=body,
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json"},
        method="POST",
    )
    with _http_open(req, _conf.LDAP_TIMEOUT) as r:
        data = json.loads(r.read(HTTP_RESPONSE_MAX).decode())
    if not isinstance(data, dict):
        raise RuntimeError("GraphQL: invalid response")
    if data.get("errors"):
        raise RuntimeError("GraphQL: " + str(data["errors"][0].get("message", "erreur")))
    return data["data"]
