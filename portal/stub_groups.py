"""Portal-only stub groups (bundles) with reference-counted LLDAP sync."""

import json
import logging
import os
import threading
import time
import uuid

from flask_babel import gettext as _

from portal import access_notify
from portal._lazy import LazyModule
from portal.auditlog import audit
from portal.directory import (
    ADD_TO_GROUP, REMOVE_FROM_GROUP, _graphql, _guard_managed_user,
    _is_reserved_group, lldap_list_groups, lldap_list_users,
)
from portal.fsutil import atomic_write_text
from portal.settings import DATA_DIR, DataDirError, _data_dir_hint
from portal.storage import all_group_meta

_conf = LazyModule("portal.settings")
_log = logging.getLogger("app")

STUB_PREFIX = "stub:"
STUB_NAME_MAX = 60
STUB_DESC_MAX = 200
_stub_lock = threading.RLock()


def _stub_path() -> str:
    return os.path.join(_conf.DATA_DIR or DATA_DIR, "stub_groups.json")


def is_stub_ref(ref: str) -> bool:
    return isinstance(ref, str) and ref.startswith(STUB_PREFIX)


def stub_id_from_ref(ref: str) -> str:
    return ref[len(STUB_PREFIX):].strip().lower() if is_stub_ref(ref) else ""


def stub_ref(stub_id: str) -> str:
    return f"{STUB_PREFIX}{(stub_id or '').strip().lower()}"


def _empty_store() -> dict:
    return {"stubs": {}, "pending_sync": []}


def _read_store() -> dict:
    path = _stub_path()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return _empty_store()
    except (OSError, json.JSONDecodeError) as e:
        _log.error("stub groups file unreadable (%s): %s", path, e)
        raise DataDirError(_("%(hint)s [detail: %(error)s]", hint=_data_dir_hint(), error=e)) from e
    if not isinstance(data, dict):
        _log.error("stub groups file invalid (%s): expected object", path)
        raise DataDirError(_("%(hint)s [detail: %(error)s]", hint=_data_dir_hint(), error="stub_groups.json invalid"))
    stubs = data.get("stubs")
    pending = data.get("pending_sync")
    if not isinstance(stubs, dict):
        stubs = {}
    if not isinstance(pending, list):
        pending = []
    return {"stubs": stubs, "pending_sync": pending}


def _write_store(data: dict):
    path = _stub_path()
    try:
        atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False))
    except OSError as e:
        _log.error("stub groups write failed (%s): %s", path, e)
        raise DataDirError(_("%(hint)s [detail: %(error)s]", hint=_data_dir_hint(), error=e)) from e


def load_stub_store() -> dict:
    with _stub_lock:
        return _read_store()


def list_stub_groups() -> list:
    with _stub_lock:
        store = _read_store()
        out = []
        for sid, raw in store["stubs"].items():
            if not isinstance(raw, dict):
                continue
            out.append({
                "id": sid,
                "name": str(raw.get("name") or "").strip(),
                "description": str(raw.get("description") or "").strip(),
                "groups": [str(g).strip().lower() for g in (raw.get("groups") or []) if str(g).strip()],
                "members": [str(m).strip().lower() for m in (raw.get("members") or []) if str(m).strip()],
            })
        out.sort(key=lambda s: s["name"].lower())
        return out


def get_stub_group(stub_id: str):
    key = (stub_id or "").strip().lower()
    if not key:
        return None
    with _stub_lock:
        store = _read_store()
        raw = store["stubs"].get(key)
        if not isinstance(raw, dict):
            return None
        return {
            "id": key,
            "name": str(raw.get("name") or "").strip(),
            "description": str(raw.get("description") or "").strip(),
            "groups": [str(g).strip().lower() for g in (raw.get("groups") or []) if str(g).strip()],
            "members": [str(m).strip().lower() for m in (raw.get("members") or []) if str(m).strip()],
        }


def save_stub_group(stub_id, name: str, description: str,
                    group_uuids: list, member_uuids: list) -> str:
    clean_name = " ".join(str(name or "").split())[:STUB_NAME_MAX]
    if not clean_name:
        raise ValueError(_("Stub group name is required."))
    clean_desc = " ".join(str(description or "").split())[:STUB_DESC_MAX]
    clean_groups = sorted({str(g).strip().lower() for g in (group_uuids or []) if str(g).strip()})
    clean_members = sorted({str(m).strip().lower() for m in (member_uuids or []) if str(m).strip()})

    with _stub_lock:
        store = _read_store()
        key = (stub_id or "").strip().lower() or str(uuid.uuid4())
        for other_id, other in store["stubs"].items():
            if other_id != key and isinstance(other, dict):
                if str(other.get("name") or "").strip().lower() == clean_name.lower():
                    raise ValueError(_("A stub group with this name already exists."))
        store["stubs"][key] = {
            "name": clean_name,
            "description": clean_desc,
            "groups": clean_groups,
            "members": clean_members,
        }
        _write_store(store)
        return key


def delete_stub_group_record(stub_id: str) -> bool:
    key = (stub_id or "").strip().lower()
    if not key:
        return False
    with _stub_lock:
        store = _read_store()
        if key not in store["stubs"]:
            return False
        store["stubs"].pop(key, None)
        _write_store(store)
        return True


def add_member_to_stubs(stub_ids: list, user_uuid: str):
    uid = (user_uuid or "").strip().lower()
    if not uid or not stub_ids:
        return
    with _stub_lock:
        try:
            store = _read_store()
        except DataDirError as e:
            _log.warning("stub groups unavailable when adding member: %s", e)
            return
        changed = False
        for raw_sid in stub_ids:
            sid = (raw_sid or "").strip().lower()
            entry = store["stubs"].get(sid)
            if not isinstance(entry, dict):
                continue
            members = [str(m).strip().lower() for m in (entry.get("members") or []) if str(m).strip()]
            if uid not in members:
                members.append(uid)
                members.sort()
                entry["members"] = members
                changed = True
        if changed:
            _write_store(store)


def set_member_stubs(user_uuid: str, stub_ids: list) -> tuple:
    """Set the exact stub group memberships for a user UUID.

    Returns ``(added_names, removed_names)``.
    """
    uid = (user_uuid or "").strip().lower()
    if not uid:
        return [], []
    wanted = {(sid or "").strip().lower() for sid in (stub_ids or []) if (sid or "").strip()}
    added = []
    removed = []
    with _stub_lock:
        try:
            store = _read_store()
        except DataDirError as e:
            _log.warning("stub groups unavailable when updating member: %s", e)
            return [], []
        changed = False
        for sid, entry in (store.get("stubs") or {}).items():
            if not isinstance(entry, dict):
                continue
            members = [str(m).strip().lower() for m in (entry.get("members") or []) if str(m).strip()]
            in_stub = uid in members
            want_in = sid in wanted
            name = str(entry.get("name") or sid).strip()
            if want_in and not in_stub:
                members.append(uid)
                entry["members"] = sorted(set(members))
                added.append(name)
                changed = True
            elif in_stub and not want_in:
                entry["members"] = [m for m in members if m != uid]
                removed.append(name)
                changed = True
        if changed:
            _write_store(store)
    return added, removed


def expand_group_refs(refs: list) -> tuple:
    """Expand mixed real-group and stub:<uuid> refs into (real_refs, stub_ids)."""
    real_refs = []
    stub_ids = []
    seen_real = set()
    seen_stub = set()
    store = None

    for raw in refs or []:
        ref = str(raw or "").strip()
        if not ref:
            continue
        if is_stub_ref(ref):
            sid = stub_id_from_ref(ref)
            if not sid or sid in seen_stub:
                continue
            seen_stub.add(sid)
            stub_ids.append(sid)
            if store is None:
                try:
                    store = load_stub_store()["stubs"]
                except DataDirError as e:
                    _log.warning("stub groups unavailable during expansion: %s", e)
                    store = {}
            stub = store.get(sid)
            if isinstance(stub, dict):
                for guuid in stub.get("groups") or []:
                    gl = str(guuid).strip().lower()
                    if gl and gl not in seen_real:
                        seen_real.add(gl)
                        real_refs.append(gl)
        else:
            key = ref.lower()
            if key not in seen_real:
                seen_real.add(key)
                real_refs.append(ref)
    return real_refs, stub_ids


def derived_links_for_stub(stub: dict, group_meta: dict = None, valid_uuids=None) -> list:
    if group_meta is None:
        try:
            group_meta = all_group_meta()
        except DataDirError:
            group_meta = {}
    valid = {str(u).strip().lower() for u in valid_uuids} if valid_uuids is not None else None
    out = []
    seen = set()
    for guuid in stub.get("groups") or []:
        gl = str(guuid).strip().lower()
        if valid is not None and gl not in valid:
            continue
        meta = group_meta.get(gl) or {}
        for link in meta.get("links") or []:
            url = (link.get("url") or "").strip()
            if not url or url in seen:
                continue
            seen.add(url)
            out.append({"label": (link.get("label") or "").strip(), "url": url})
    return out


def prune_deleted_groups(group_uuids) -> list:
    """Remove deleted LLDAP group UUIDs from all stub groups.

    Returns list of (stub_id, stub_name, removed_uuids) for modified stubs.
    """
    targets = {(u or "").strip().lower() for u in (group_uuids or []) if (u or "").strip()}
    if not targets:
        return []
    changed = []
    with _stub_lock:
        try:
            store = _read_store()
        except DataDirError:
            return []
        stubs = store.get("stubs") or {}
        for sid, stub in stubs.items():
            if not isinstance(stub, dict):
                continue
            orig = stub.get("groups") or []
            kept = [g for g in orig if str(g).strip().lower() not in targets]
            if len(kept) != len(orig):
                removed = [str(g).strip().lower() for g in orig if str(g).strip().lower() in targets]
                stub["groups"] = kept
                changed.append((sid, stub.get("name") or sid, removed))
        if changed:
            _write_store(store)
    return changed


def list_pending_sync() -> list:
    with _stub_lock:
        try:
            return list(_read_store().get("pending_sync") or [])
        except DataDirError:
            return []


def record_pending_sync(items: list):
    if not items:
        return
    with _stub_lock:
        store = _read_store()
        existing = store["pending_sync"]
        seen = {
            (i.get("user_uuid"), i.get("action"), i.get("group_id"))
            for i in existing
            if isinstance(i, dict)
        }
        for item in items:
            key = (item.get("user_uuid"), item.get("action"), item.get("group_id"))
            if key in seen:
                for ex in existing:
                    if (ex.get("user_uuid"), ex.get("action"), ex.get("group_id")) == key:
                        ex["attempts"] = int(ex.get("attempts") or 1) + int(item.get("attempts") or 1)
                        ex["last_error"] = item.get("last_error") or ex.get("last_error") or ""
                        break
            else:
                existing.append(dict(item))
                seen.add(key)
        _write_store(store)


def dismiss_pending_sync(index=None):
    with _stub_lock:
        store = _read_store()
        if index is None:
            store["pending_sync"] = []
        else:
            try:
                idx = int(index)
            except (TypeError, ValueError):
                return
            if 0 <= idx < len(store["pending_sync"]):
                store["pending_sync"].pop(idx)
        _write_store(store)


def compute_stub_diff(stub_id, new_group_uuids: list, new_member_uuids: list,
                      all_stubs: dict, users: list, groups: list,
                      deleting: bool = False) -> dict:
    """Compute reference-counted LLDAP add/remove plan for editing or deleting a stub."""
    key = (stub_id or "").strip().lower()
    old_stub = all_stubs.get(key) if isinstance(all_stubs.get(key), dict) else {}
    old_groups = {str(g).strip().lower() for g in (old_stub.get("groups") or []) if str(g).strip()}
    old_members = {str(m).strip().lower() for m in (old_stub.get("members") or []) if str(m).strip()}

    target_groups = set() if deleting else {str(g).strip().lower() for g in (new_group_uuids or []) if str(g).strip()}
    target_members = set() if deleting else {str(m).strip().lower() for m in (new_member_uuids or []) if str(m).strip()}

    groups_by_uuid = {}
    for g in groups:
        guuid = (g.get("uuid") or "").strip().lower()
        gid = g.get("id")
        if guuid and gid is not None and not _is_reserved_group(gid, g.get("name") or ""):
            groups_by_uuid[guuid] = g

    users_by_uuid = {
        (u.get("uuid") or "").strip().lower(): u
        for u in users
        if (u.get("uuid") or "").strip()
    }

    def _other_stub_names_granting(user_uuid: str, group_uuid: str) -> list:
        names = []
        for other_id, other in all_stubs.items():
            if other_id == key or not isinstance(other, dict):
                continue
            o_members = {str(m).strip().lower() for m in (other.get("members") or [])}
            o_groups = {str(g).strip().lower() for g in (other.get("groups") or [])}
            if user_uuid in o_members and group_uuid in o_groups:
                names.append(str(other.get("name") or other_id))
        return names

    to_add = []
    to_remove = []
    skipped = []

    affected_users = sorted(old_members | target_members)
    for u_uuid in affected_users:
        u = users_by_uuid.get(u_uuid)
        if u is None:
            skipped.append({"user_uuid": u_uuid, "username": u_uuid, "group_name": "", "reason": "user_deleted"})
            continue
        username = u.get("username") or ""
        email = u.get("email") or ""
        if u.get("protected"):
            skipped.append({"user_uuid": u_uuid, "username": username, "group_name": "", "reason": "protected"})
            continue

        current_gids = {gid for gid, _name in (u.get("groups") or [])}
        user_old_from_stub = old_groups if u_uuid in old_members else set()
        user_new_from_stub = target_groups if u_uuid in target_members else set()

        # Groups to add
        for guuid in sorted(user_new_from_stub - user_old_from_stub):
            g = groups_by_uuid.get(guuid)
            if g is None:
                skipped.append({"user_uuid": u_uuid, "username": username, "group_name": guuid, "reason": "group_deleted"})
                continue
            if g["id"] not in current_gids:
                to_add.append({
                    "user_uuid": u_uuid,
                    "username": username,
                    "email": email,
                    "group_id": g["id"],
                    "group_uuid": guuid,
                    "group_name": g.get("name") or str(g["id"]),
                })

        # Groups to remove (with reference counting across other stub groups)
        for guuid in sorted(user_old_from_stub - user_new_from_stub):
            g = groups_by_uuid.get(guuid)
            if g is None:
                continue
            if g["id"] not in current_gids:
                continue
            others = _other_stub_names_granting(u_uuid, guuid)
            if others:
                skipped.append({
                    "user_uuid": u_uuid,
                    "username": username,
                    "group_name": g.get("name") or str(g["id"]),
                    "reason": "kept_by_other",
                    "other_stubs": others,
                })
            else:
                to_remove.append({
                    "user_uuid": u_uuid,
                    "username": username,
                    "email": email,
                    "group_id": g["id"],
                    "group_uuid": guuid,
                    "group_name": g.get("name") or str(g["id"]),
                })

    return {"to_add": to_add, "to_remove": to_remove, "skipped": skipped}


def _run_mutation_with_retry(action: str, username: str, group_id: int) -> tuple:
    """Execute one add/remove GraphQL call with 1 quick retry. Returns (ok, error_str, attempts)."""
    query = ADD_TO_GROUP if action == "add" else REMOVE_FROM_GROUP
    last_err = ""
    for attempt in (1, 2):
        try:
            _guard_managed_user(username)
            _graphql(query, {"u": username, "g": group_id})
            return True, "", attempt
        except PermissionError as e:
            return False, f"protected: {e}", attempt
        except Exception as e:
            last_err = type(e).__name__
            if attempt == 1:
                time.sleep(0.5)
    return False, last_err, 2


def apply_stub_diff(plan: dict, reason: str, ip: str = "-", admin_user: str = "admin") -> dict:
    """Apply computed stub diff to LLDAP, queue notifications, and persist failures."""
    applied = 0
    failed = []
    per_user_changes = {}  # username -> {"email": ..., "added": [], "removed": []}
    try:
        meta = all_group_meta()
    except DataDirError:
        meta = {}

    for action, ops in (("add", plan.get("to_add") or []), ("remove", plan.get("to_remove") or [])):
        for op in ops:
            ok, err, attempts = _run_mutation_with_retry(action, op["username"], op["group_id"])
            if ok:
                applied += 1
                u_rec = per_user_changes.setdefault(
                    op["username"],
                    {"email": op.get("email") or "", "added": [], "removed": []},
                )
                gmeta = meta.get((op.get("group_uuid") or "").lower()) or {}
                display = gmeta.get("label") or op["group_name"]
                if action == "add":
                    u_rec["added"].append({"name": display, "links": gmeta.get("links") or []})
                else:
                    u_rec["removed"].append(display)
                audit("stub_sync", f"{action}_ok", ip, username=op["username"],
                      group=op["group_name"], reason=reason, admin=admin_user)
            else:
                if err.startswith("protected:"):
                    audit("stub_sync", "refused", ip, username=op["username"],
                          group=op["group_name"], reason=reason, admin=admin_user)
                    continue
                fail_item = {
                    "user_uuid": op["user_uuid"],
                    "username": op["username"],
                    "action": action,
                    "group_id": op["group_id"],
                    "group_uuid": op.get("group_uuid") or "",
                    "group_name": op["group_name"],
                    "reason": reason,
                    "attempts": attempts,
                    "last_error": err,
                }
                failed.append(fail_item)
                audit("stub_sync", f"{action}_failed", ip, username=op["username"],
                      group=op["group_name"], error=err, reason=reason, admin=admin_user)

    for username, rec in per_user_changes.items():
        if rec["email"] and (rec["added"] or rec["removed"]):
            access_notify.queue_user_groups_change(
                username, rec["email"], rec["added"], rec["removed"]
            )

    if failed:
        record_pending_sync(failed)

    return {"applied": applied, "failed": failed, "skipped": plan.get("skipped") or []}


def retry_pending_sync(ip: str = "-", admin_user: str = "admin") -> dict:
    """Idempotently replay all pending_sync items against live LLDAP."""
    with _stub_lock:
        store = _read_store()
        pending = [i for i in store.get("pending_sync") or [] if isinstance(i, dict)]
        stubs = [s for s in store["stubs"].values() if isinstance(s, dict)]
    if not pending:
        return {"applied": 0, "dropped": 0, "failed": 0}

    users = lldap_list_users()
    groups = lldap_list_groups()
    users_by_uuid = {(u.get("uuid") or "").lower(): u for u in users if u.get("uuid")}
    valid_gids = {g["id"] for g in groups if g.get("id") is not None and not _is_reserved_group(g["id"], g.get("name") or "")}

    applied = 0
    dropped = 0
    remaining = []
    for item in pending:
        u_uuid = (item.get("user_uuid") or "").lower()
        gid = item.get("group_id")
        action = item.get("action")
        u = users_by_uuid.get(u_uuid)
        if u is None or gid not in valid_gids or u.get("protected"):
            dropped += 1
            continue
        current_gids = {g for g, _n in (u.get("groups") or [])}
        if (action == "add" and gid in current_gids) or (action == "remove" and gid not in current_gids):
            dropped += 1
            continue
        # The stub groups may have changed since the failure: never undo a newer choice.
        granted = any(u_uuid in (s.get("members") or [])
                      and (item.get("group_uuid") or "").lower() in (s.get("groups") or [])
                      for s in stubs)
        if granted != (action == "add"):
            dropped += 1
            continue
        ok, err, attempts = _run_mutation_with_retry(action, u["username"], gid)
        if ok:
            applied += 1
            audit("stub_sync", f"retry_{action}_ok", ip, username=u["username"],
                  group=item.get("group_name") or str(gid), admin=admin_user)
        else:
            item["attempts"] = int(item.get("attempts") or 0) + attempts
            item["last_error"] = err
            remaining.append(item)
            audit("stub_sync", f"retry_{action}_failed", ip, username=u["username"],
                  group=item.get("group_name") or str(gid), error=err, admin=admin_user)

    with _stub_lock:
        store = _read_store()
        # Keep the failures queued by another request while this one was running.
        def key(i):
            return i.get("user_uuid"), i.get("action"), i.get("group_id")
        handled = {key(i) for i in pending}
        store["pending_sync"] = remaining + [
            i for i in store["pending_sync"] if isinstance(i, dict) and key(i) not in handled]
        _write_store(store)

    return {"applied": applied, "dropped": dropped, "failed": len(remaining)}
