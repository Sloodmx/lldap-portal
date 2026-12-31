"""Safety tests for the LLDAP group sync and the stub group retry queue."""

from unittest.mock import patch

import pytest

import app as portal_app
from portal import directory, storage, stub_groups

G1 = "11111111-1111-1111-1111-111111111111"
G2 = "22222222-2222-2222-2222-222222222222"
U1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
GROUPS = [{"id": 10, "name": "family", "uuid": G1}, {"id": 11, "name": "media", "uuid": G2}]


def _user(*groups):
    return {"username": "alice", "uuid": U1, "email": "alice@example.org",
            "groups": list(groups), "protected": False}


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(portal_app, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(directory, "_groups_synced_at", 0.0)
    return tmp_path


def _sync(groups, users):
    with patch("portal.access_notify.queue_user_groups_change") as notify:
        directory.sync_groups(force=True, groups=groups, users=users)
    return notify.call_count


def test_empty_group_list_does_not_wipe_state(data_dir):
    users = [_user((10, "family"), (11, "media"))]
    storage.set_group_meta(G1, "Family", [{"label": "Docs", "url": "https://docs.example.org"}])
    sid = stub_groups.save_stub_group(None, "Bundle", "", [G1, G2], [U1])
    _sync(GROUPS, users)
    assert _sync([], users) == 0
    assert storage.all_group_meta()[G1]["label"] == "Family"
    assert stub_groups.get_stub_group(sid)["groups"] == [G1, G2]
    assert set(storage.read_groups_snapshot()) == {G1, G2}


def test_unreadable_group_meta_does_not_notify_again_on_every_poll(data_dir):
    users = [_user((10, "family"), (11, "media"))]
    _sync(GROUPS, users)
    (data_dir / "groups.json").write_text("{broken", encoding="utf-8")
    calls = 0
    for _ in range(3):
        try:
            calls += _sync(GROUPS[1:], users)
        except Exception:
            calls += 1
    assert calls == 1


def test_unwritable_snapshot_does_not_notify_on_every_poll(data_dir, monkeypatch):
    users = [_user((10, "family"), (11, "media"))]
    _sync(GROUPS, users)

    def full(*_args, **_kwargs):
        raise OSError("disk full")
    monkeypatch.setattr(storage, "atomic_write_text", full)
    assert sum(_sync(GROUPS[1:], users) for _ in range(3)) == 0


def test_unchanged_snapshot_is_not_rewritten(data_dir):
    users = [_user((10, "family"))]
    _sync(GROUPS, users)
    with patch.object(storage, "atomic_write_text") as write:
        _sync(GROUPS, users)
    write.assert_not_called()


def _pending(action):
    return {"user_uuid": U1, "username": "alice", "action": action, "group_id": 10,
            "group_uuid": G1, "group_name": "family", "reason": "t", "attempts": 2,
            "last_error": "x"}


@pytest.mark.parametrize("action,members,groups", [
    ("remove", [U1], [(10, "family")]),   # access was given back since the failure
    ("add", [], []),                      # user left the stub group since the failure
])
def test_retry_drops_outdated_changes(data_dir, monkeypatch, action, members, groups):
    stub_groups.save_stub_group(None, "Bundle", "", [G1], members)
    stub_groups.record_pending_sync([_pending(action)])
    calls = []
    monkeypatch.setattr(stub_groups, "lldap_list_users", lambda: [_user(*groups)])
    monkeypatch.setattr(stub_groups, "lldap_list_groups", lambda: GROUPS)
    monkeypatch.setattr(stub_groups, "_graphql", lambda *a: calls.append(a))
    monkeypatch.setattr(stub_groups, "_guard_managed_user", lambda u: None)
    assert stub_groups.retry_pending_sync()["dropped"] == 1
    assert calls == [] and stub_groups.list_pending_sync() == []


def test_remove_access_also_leaves_stub_groups(app_module, admin, monkeypatch):
    import portal.routes_admin as ra
    sid = stub_groups.save_stub_group(None, "Leave me", "", [G2], [U1])
    calls = []
    monkeypatch.setattr(ra, "_managed_account_or_404", lambda u: ("alice", {
        "username": "alice", "email": "", "group_ids": [10]}))
    monkeypatch.setattr(ra, "_granted_group_ids", lambda acc, groups: {10})
    monkeypatch.setattr(ra, "lldap_list_groups", lambda **k: GROUPS)
    monkeypatch.setattr(ra, "_graphql", lambda q, v: calls.append(v["g"]))
    monkeypatch.setattr(ra, "_guard_managed_user", lambda u: [(10, "family"), (11, "media"), (12, "other")])
    try:
        r = admin.post(f"/admin/accounts/{U1}/remove-access", headers={"Origin": "http://localhost"},
                       environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r.status_code == 302
        assert calls == [10, 11]
        assert stub_groups.get_stub_group(sid)["members"] == []
    finally:
        stub_groups.delete_stub_group_record(sid)
