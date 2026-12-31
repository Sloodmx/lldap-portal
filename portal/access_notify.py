"""Debounced per-user access and service-link change notifications."""

import json
import logging
import os
import threading
import time

from portal._lazy import LazyModule
from portal.directory import lldap_list_groups, lldap_list_users
from portal.fsutil import atomic_write_text
from portal.mail import send_access_change_email
from portal.storage import all_group_meta

_conf = LazyModule("portal.settings")
_log = logging.getLogger("app")

_lock = threading.Lock()
_pending = {}  # email_lower -> {"email", "username", "links_added", "links_updated", "links_removed", "groups_added", "groups_removed", "due", "timer"}
_outbox = []   # entries whose delay is over, sent one by one by a single worker
_worker = None
RESTORE_MIN_DELAY = 10


def diff_service_links(old_links: list, new_links: list) -> dict:
    """Compare two link lists into added, updated, and removed entries."""
    old_norm = [
        {"label": (i.get("label") or "").strip(), "url": (i.get("url") or "").strip()}
        for i in (old_links or [])
        if (i.get("url") or "").strip()
    ]
    new_norm = [
        {"label": (i.get("label") or "").strip(), "url": (i.get("url") or "").strip()}
        for i in (new_links or [])
        if (i.get("url") or "").strip()
    ]

    old_by_url = {i["url"]: i for i in old_norm}
    new_by_url = {i["url"]: i for i in new_norm}

    matched_old_urls = set()
    matched_new_urls = set()
    updated = []

    # Same URL, different label -> renamed
    for url, old_item in old_by_url.items():
        if url in new_by_url:
            matched_old_urls.add(url)
            matched_new_urls.add(url)
            new_item = new_by_url[url]
            if old_item["label"] != new_item["label"]:
                updated.append({
                    "old_label": old_item["label"],
                    "new_label": new_item["label"],
                    "old_url": url,
                    "new_url": url,
                })

    rem_old = [i for i in old_norm if i["url"] not in matched_old_urls]
    rem_new = [i for i in new_norm if i["url"] not in matched_new_urls]

    # Same non-empty label, different URL -> domain/URL changed
    new_by_label = {}
    for item in rem_new:
        if item["label"]:
            new_by_label.setdefault(item["label"].lower(), []).append(item)

    removed = []
    used_new_urls = set()
    for old_item in rem_old:
        key = old_item["label"].lower()
        if key and new_by_label.get(key):
            new_item = new_by_label[key].pop(0)
            used_new_urls.add(new_item["url"])
            updated.append({
                "old_label": old_item["label"],
                "new_label": new_item["label"],
                "old_url": old_item["url"],
                "new_url": new_item["url"],
            })
        else:
            removed.append(old_item)

    added = [i for i in rem_new if i["url"] not in used_new_urls]
    return {"added": added, "updated": updated, "removed": removed}


def _new_entry(email: str, username: str) -> dict:
    return {
        "email": email,
        "username": username,
        "links_added": {},      # url -> {"label", "url"}
        "links_updated": {},    # (old_url, new_url) -> update dict
        "links_removed": {},    # url -> {"label", "url"}
        "groups_added": {},     # group_name -> {"name", "links"}
        "groups_removed": set(),
        "due": 0.0,
        "timer": None,
    }


def _store_path() -> str:
    return os.path.join(_conf.DATA_DIR, "pending_notifications.json")


def _save_locked():
    """Persist unsent notifications so a container restart does not lose them."""
    items = [{
        "email": e["email"],
        "username": e["username"],
        "links_added": list(e["links_added"].values()),
        "links_updated": list(e["links_updated"].values()),
        "links_removed": list(e["links_removed"].values()),
        "groups_added": list(e["groups_added"].values()),
        "groups_removed": sorted(e["groups_removed"]),
        "due": e["due"],
    } for e in [*_outbox, *_pending.values()]]
    try:
        if items:
            atomic_write_text(_store_path(), json.dumps(items, ensure_ascii=False, indent=2))
        elif os.path.exists(_store_path()):
            os.remove(_store_path())
    except OSError as e:
        _log.warning("pending notifications not saved: %s", e)


def restore():
    """Reschedule the notifications left unsent by the previous run."""
    try:
        with open(_store_path(), encoding="utf-8") as f:
            items = json.load(f)
    except FileNotFoundError:
        return
    except (OSError, ValueError) as e:
        _log.warning("pending notifications unreadable: %s", e)
        return
    with _lock:
        for item in items if isinstance(items, list) else []:
            try:
                entry = _new_entry(item["email"], item["username"])
                entry["links_added"] = {i["url"]: i for i in item["links_added"]}
                entry["links_updated"] = {(i["old_url"], i["new_url"]): i for i in item["links_updated"]}
                entry["links_removed"] = {i["url"]: i for i in item["links_removed"]}
                entry["groups_added"] = {g["name"]: g for g in item["groups_added"]}
                entry["groups_removed"] = set(item["groups_removed"])
                delay = min(86400.0, max(RESTORE_MIN_DELAY, float(item["due"]) - time.time()))
                key = entry["email"].lower()
            except (KeyError, TypeError, ValueError, AttributeError) as e:
                _log.warning("pending notification ignored: %s", type(e).__name__)
                continue
            if key in _pending:
                # Same person, already waiting to be sent: keep both emails.
                entry["due"] = time.time()
                _outbox.append(entry)
                _start_worker_locked()
                continue
            _pending[key] = entry
            _start_timer_locked(key, entry, delay)


def _is_empty(entry: dict) -> bool:
    return not (
        entry["links_added"]
        or entry["links_updated"]
        or entry["links_removed"]
        or entry["groups_added"]
        or entry["groups_removed"]
    )


def _schedule_locked(key: str, entry: dict):
    old_timer = entry.get("timer")
    if old_timer is not None:
        old_timer.cancel()
        entry["timer"] = None
    delay = max(0, int(getattr(_conf, "ACCESS_CHANGE_DELAY", 3600) or 0))
    if delay == 0:
        _pending.pop(key, None)
        _outbox.append(entry)
        _start_worker_locked()
        return
    _start_timer_locked(key, entry, delay)


def _start_timer_locked(key: str, entry: dict, delay: float):
    entry["due"] = time.time() + delay
    timer = threading.Timer(delay, _flush_key, args=(key,))
    timer.daemon = True
    entry["timer"] = timer
    timer.start()


def _start_worker_locked():
    """One worker sends the whole outbox: no burst of SMTP connections, no lost email."""
    global _worker
    if _worker is None:
        _worker = threading.Thread(target=_drain_outbox, name="access-notify", daemon=True)
        _worker.start()


def _drain_outbox():
    global _worker
    while True:
        with _lock:
            if not _outbox:
                _worker = None
                return
            entry = _outbox[0]
        try:
            _send_entry(entry)
        except Exception as e:
            _log.warning("access change email failed for %s: %s", entry["username"], e)
        with _lock:
            if _outbox and _outbox[0] is entry:
                _outbox.pop(0)
            _save_locked()


def _dedupe_links(links: list) -> list:
    out = []
    seen = set()
    for item in links or []:
        url = (item.get("url") or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        out.append({"label": (item.get("label") or "").strip(), "url": url})
    return out


def _current_links_for_user(username: str) -> list:
    try:
        users = lldap_list_users()
        groups = lldap_list_groups()
        meta = all_group_meta()
        uuid_by_id = {g["id"]: (g.get("uuid") or "").lower() for g in groups if g.get("id") is not None}
        for u in users:
            if (u.get("username") or "").lower() == username.lower():
                links = []
                for gid, _gname in u.get("groups") or []:
                    guuid = uuid_by_id.get(gid)
                    if guuid and guuid in meta:
                        links.extend(meta[guuid].get("links") or [])
                return _dedupe_links(links)
    except Exception as e:
        _log.warning("access change email: could not load current links for %s: %s", username, e)
    return []


def _send_entry(entry: dict):
    if _is_empty(entry) or not getattr(_conf, "NOTIFY_ACCESS_CHANGE", False):
        return
    changes = {
        "added": list(entry["links_added"].values()) if getattr(_conf, "NOTIFY_LINKS_ADDED", True) else [],
        "updated": list(entry["links_updated"].values()) if getattr(_conf, "NOTIFY_LINKS_UPDATED", True) else [],
        "removed": list(entry["links_removed"].values()) if getattr(_conf, "NOTIFY_LINKS_REMOVED", True) else [],
        "groups_added": list(entry["groups_added"].values()) if getattr(_conf, "NOTIFY_GROUPS_ADDED", True) else [],
        "groups_removed": sorted(entry["groups_removed"]) if getattr(_conf, "NOTIFY_GROUPS_REMOVED", True) else [],
    }
    if not (changes["added"] or changes["updated"] or changes["removed"]
            or changes["groups_added"] or changes["groups_removed"]):
        return
    current_links = _current_links_for_user(entry["username"])
    try:
        send_access_change_email(
            entry["email"],
            entry["username"],
            changes,
            current_links=current_links,
        )
    except Exception as e:
        _log.warning("access change email failed for %s: %s", entry["username"], e)


def _flush_key(key: str):
    with _lock:
        entry = _pending.pop(key, None)
        if entry is None:
            return
        entry["timer"] = None
        _outbox.append(entry)
        _start_worker_locked()


def flush_all():
    """Immediately send all pending notifications (used by tests)."""
    with _lock:
        entries = list(_pending.values())
        _pending.clear()
        _save_locked()
    for entry in entries:
        timer = entry.get("timer")
        if timer is not None:
            timer.cancel()
            entry["timer"] = None
        _send_entry(entry)


def clear_all():
    """Cancel all pending notifications without sending (used by tests)."""
    with _lock:
        entries = list(_pending.values())
        _pending.clear()
        _outbox.clear()
        _save_locked()
    for entry in entries:
        timer = entry.get("timer")
        if timer is not None:
            timer.cancel()


def queue_group_links_change(group_uuid: str, group_label: str, old_links: list, new_links: list):
    if not getattr(_conf, "NOTIFY_ACCESS_CHANGE", False):
        return
    diff = diff_service_links(old_links, new_links)
    if not (diff["added"] or diff["updated"] or diff["removed"]):
        return
    try:
        users = lldap_list_users()
        groups = lldap_list_groups()
    except Exception as e:
        _log.warning("access change email skipped for group %s: %s", group_label, e)
        return
    target_gid = None
    raw_uuid = (group_uuid or "").lower()
    for g in groups:
        if (g.get("uuid") or "").lower() == raw_uuid:
            target_gid = g.get("id")
            break
    if target_gid is None:
        return

    with _lock:
        for u in users:
            email = (u.get("email") or "").strip()
            username = (u.get("username") or "").strip()
            if not email or not username:
                continue
            member_gids = {gid for gid, _gname in (u.get("groups") or [])}
            if target_gid not in member_gids:
                continue
            key = email.lower()
            entry = _pending.get(key) or _new_entry(email, username)
            _pending[key] = entry
            for item in diff["added"]:
                url = item["url"]
                if url in entry["links_removed"]:
                    entry["links_removed"].pop(url)
                else:
                    entry["links_added"][url] = item
            for item in diff["updated"]:
                old_url = item["old_url"]
                new_url = item["new_url"]
                if old_url in entry["links_added"]:
                    entry["links_added"].pop(old_url)
                    entry["links_added"][new_url] = {
                        "label": item["new_label"],
                        "url": new_url,
                    }
                    continue
                chained_key = next(
                    (k for k, v in entry["links_updated"].items() if v["new_url"] == old_url),
                    None,
                )
                if chained_key is not None:
                    prev = entry["links_updated"].pop(chained_key)
                    if prev["old_url"] != new_url or prev["old_label"] != item["new_label"]:
                        entry["links_updated"][(prev["old_url"], new_url)] = {
                            "old_label": prev["old_label"],
                            "new_label": item["new_label"],
                            "old_url": prev["old_url"],
                            "new_url": new_url,
                        }
                else:
                    entry["links_updated"][(old_url, new_url)] = item
            for item in diff["removed"]:
                url = item["url"]
                if url in entry["links_added"]:
                    entry["links_added"].pop(url)
                    continue
                chained_key = next(
                    (k for k, v in entry["links_updated"].items() if v["new_url"] == url),
                    None,
                )
                if chained_key is not None:
                    prev = entry["links_updated"].pop(chained_key)
                    entry["links_removed"][prev["old_url"]] = {
                        "label": prev["old_label"],
                        "url": prev["old_url"],
                    }
                else:
                    entry["links_removed"][url] = item
            if _is_empty(entry):
                old_timer = entry.get("timer")
                if old_timer is not None:
                    old_timer.cancel()
                _pending.pop(key, None)
            else:
                _schedule_locked(key, entry)
        _save_locked()


def queue_user_groups_change(username: str, email: str,
                             added_groups: list, removed_groups: list):
    """added_groups: list of {'name': str, 'links': list}; removed_groups: list of str."""
    if not getattr(_conf, "NOTIFY_ACCESS_CHANGE", False):
        return
    email = (email or "").strip()
    username = (username or "").strip()
    if not email or not username or not (added_groups or removed_groups):
        return
    key = email.lower()
    with _lock:
        entry = _pending.get(key) or _new_entry(email, username)
        _pending[key] = entry
        for g in added_groups:
            name = (g.get("name") or "").strip()
            if not name:
                continue
            if name in entry["groups_removed"]:
                entry["groups_removed"].discard(name)
            else:
                entry["groups_added"][name] = {"name": name, "links": _dedupe_links(g.get("links") or [])}
        for name in removed_groups:
            name = (name or "").strip()
            if not name:
                continue
            if name in entry["groups_added"]:
                entry["groups_added"].pop(name)
            else:
                entry["groups_removed"].add(name)
        if _is_empty(entry):
            old_timer = entry.get("timer")
            if old_timer is not None:
                old_timer.cancel()
            _pending.pop(key, None)
        else:
            _schedule_locked(key, entry)
        _save_locked()
