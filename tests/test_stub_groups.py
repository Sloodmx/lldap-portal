import json
import pytest

from conftest import LOCAL, ORIGIN
from portal import stub_groups
from portal.settings import DataDirError


G_JELLY = {"id": 10, "uuid": "g-jelly", "name": "jellyfin"}
G_IMMICH = {"id": 11, "uuid": "g-immich", "name": "immich"}
G_BOOKS = {"id": 12, "uuid": "g-books", "name": "books"}
G_ADMIN = {"id": 1, "uuid": "g-admin", "name": "lldap_admin"}

U_ALICE = {
    "uuid": "u-alice",
    "username": "alice",
    "email": "alice@example.org",
    "groups": [(10, "jellyfin"), (11, "immich")],
    "protected": False,
}
U_BOB = {
    "uuid": "u-bob",
    "username": "bob",
    "email": "bob@example.org",
    "groups": [(10, "jellyfin")],
    "protected": False,
}
U_BOSS = {
    "uuid": "u-boss",
    "username": "boss",
    "email": "boss@example.org",
    "groups": [(1, "lldap_admin"), (10, "jellyfin")],
    "protected": True,
}


def test_crud_and_duplicate_name_rejected(app_module):
    sid = stub_groups.save_stub_group(None, "Home Users", "Family access", ["G-JELLY"], ["U-ALICE"])
    loaded = stub_groups.get_stub_group(sid)
    assert loaded["name"] == "Home Users"
    assert loaded["groups"] == ["g-jelly"]
    assert loaded["members"] == ["u-alice"]

    with pytest.raises(ValueError):
        stub_groups.save_stub_group(None, "home users", "Duplicate", [], [])

    # Updating the same stub keeps its name allowed
    same = stub_groups.save_stub_group(sid, "Home Users", "Updated desc", ["g-jelly", "g-immich"], ["u-alice"])
    assert same == sid
    assert stub_groups.get_stub_group(sid)["description"] == "Updated desc"
    assert len(stub_groups.list_stub_groups()) == 1

    assert stub_groups.delete_stub_group_record(sid) is True
    assert stub_groups.delete_stub_group_record(sid) is False
    assert stub_groups.get_stub_group(sid) is None


def test_expand_group_refs_and_derived_links(app_module):
    sid = stub_groups.save_stub_group(None, "Media Bundle", "", ["g-jelly", "g-immich"], [])
    real, stubs = stub_groups.expand_group_refs([f"stub:{sid}", "g-books", "g-jelly"])
    assert real == ["g-immich", "g-jelly", "g-books"]
    assert stubs == [sid]

    meta = {
        "g-jelly": {"links": [{"label": "Jellyfin", "url": "https://jelly.example.org"}]},
        "g-immich": {"links": [
            {"label": "Immich", "url": "https://immich.example.org"},
            {"label": "Jellyfin Dup", "url": "https://jelly.example.org"},
        ]},
    }
    links = stub_groups.derived_links_for_stub(stub_groups.get_stub_group(sid), group_meta=meta)
    assert [l["url"] for l in links] == ["https://immich.example.org", "https://jelly.example.org"]


def test_compute_stub_diff_overlap_and_delete_ref_counting(app_module):
    all_stubs = {
        "s1": {"name": "Family", "groups": ["g-jelly", "g-immich"], "members": ["u-alice", "u-bob", "u-boss", "u-gone"]},
        "s2": {"name": "Photo", "groups": ["g-immich"], "members": ["u-alice"]},
    }
    users = [U_ALICE, U_BOB, U_BOSS]
    groups = [G_JELLY, G_IMMICH, G_BOOKS, G_ADMIN]

    # Removing g-immich and adding g-books on s1:
    # - alice keeps g-immich because s2 grants it
    # - alice gets g-books
    # - bob gets g-books (doesn't have g-immich anyway)
    # - boss is skipped (protected)
    # - u-gone is skipped (user_deleted)
    plan = stub_groups.compute_stub_diff(
        "s1", ["g-jelly", "g-books"], ["u-alice", "u-bob", "u-boss", "u-gone"],
        all_stubs, users, groups,
    )
    assert {(x["username"], x["group_name"]) for x in plan["to_add"]} == {
        ("alice", "books"),
        ("bob", "books"),
    }
    assert plan["to_remove"] == []
    reasons = {(x["user_uuid"], x["reason"]) for x in plan["skipped"]}
    assert ("u-boss", "protected") in reasons
    assert ("u-gone", "user_deleted") in reasons
    assert ("u-alice", "kept_by_other") in reasons

    # Deleting s1 strips g-jelly from alice & bob, but keeps g-immich on alice (granted by s2)
    del_plan = stub_groups.compute_stub_diff("s1", [], [], all_stubs, users, groups, deleting=True)
    assert {(x["username"], x["group_name"]) for x in del_plan["to_remove"]} == {
        ("alice", "jellyfin"),
        ("bob", "jellyfin"),
    }
    assert del_plan["to_add"] == []
    assert any(x["user_uuid"] == "u-alice" and x["reason"] == "kept_by_other" for x in del_plan["skipped"])


def test_compute_stub_diff_skips_reserved_and_deleted_groups(app_module):
    all_stubs = {
        "s1": {"name": "Mixed", "groups": ["g-admin", "g-deleted", "g-jelly"], "members": ["u-bob"]},
    }
    plan = stub_groups.compute_stub_diff(
        "s1", [], [], all_stubs, [U_BOB], [G_JELLY, G_ADMIN], deleting=True,
    )
    assert [(x["username"], x["group_name"]) for x in plan["to_remove"]] == [("bob", "jellyfin")]


def test_apply_stub_diff_records_pending_and_retry_is_idempotent(app_module, monkeypatch):
    calls = []
    fail_once = {"done": False}
    live_groups = {"u-bob": [(10, "jellyfin")]}

    def fake_graphql(query, variables):
        calls.append((query, variables))
        if "removeUserFromGroup" in query and not fail_once["done"]:
            fail_once["done"] = True
            raise RuntimeError("transient lldap down")
        if "removeUserFromGroup" in query:
            live_groups["u-bob"] = [(g, n) for g, n in live_groups["u-bob"] if g != variables["g"]]
        return {}

    monkeypatch.setattr(stub_groups, "_graphql", fake_graphql)
    monkeypatch.setattr(stub_groups, "_guard_managed_user", lambda u: live_groups.get(f"u-{u}", []))
    monkeypatch.setattr(stub_groups, "lldap_list_users", lambda: [
        {"uuid": "u-bob", "username": "bob", "email": "bob@example.org", "groups": live_groups["u-bob"], "protected": False},
    ])
    monkeypatch.setattr(stub_groups, "lldap_list_groups", lambda: [G_JELLY])
    monkeypatch.setattr(stub_groups.time, "sleep", lambda _s: None)
    monkeypatch.setattr(stub_groups.access_notify, "queue_user_groups_change", lambda *a, **k: None)

    plan = {
        "to_add": [],
        "to_remove": [{"user_uuid": "u-bob", "username": "bob", "email": "bob@example.org",
                       "group_id": 10, "group_uuid": "g-jelly", "group_name": "jellyfin"}],
        "skipped": [],
    }
    # Force both initial attempt and the 1 quick retry to fail
    def always_fail(query, variables):
        raise RuntimeError("lldap offline")
    monkeypatch.setattr(stub_groups, "_graphql", always_fail)
    res = stub_groups.apply_stub_diff(plan, reason="test", ip="127.0.0.1", admin_user="boss")
    assert res["applied"] == 0
    assert len(res["failed"]) == 1
    assert len(stub_groups.list_pending_sync()) == 1

    # Now LLDAP recovers; retry succeeds and clears queue
    monkeypatch.setattr(stub_groups, "_graphql", fake_graphql)
    fail_once["done"] = True
    r1 = stub_groups.retry_pending_sync(ip="127.0.0.1", admin_user="boss")
    assert r1 == {"applied": 1, "dropped": 0, "failed": 0}
    assert stub_groups.list_pending_sync() == []

    # Re-queuing the same already-applied removal is idempotently dropped
    stub_groups.record_pending_sync(res["failed"])
    r2 = stub_groups.retry_pending_sync(ip="127.0.0.1", admin_user="boss")
    assert r2 == {"applied": 0, "dropped": 1, "failed": 0}
    assert stub_groups.list_pending_sync() == []


def test_corrupt_stub_groups_json_raises_and_is_not_overwritten(app_module):
    path = stub_groups._stub_path()
    with open(path, "w", encoding="utf-8") as f:
        f.write("{broken json")
    with pytest.raises(DataDirError):
        stub_groups.list_stub_groups()
    with pytest.raises(DataDirError):
        stub_groups.save_stub_group(None, "New", "", [], [])
    assert open(path, encoding="utf-8").read() == "{broken json"


def test_signup_expands_stub_and_adds_member(app_module, monkeypatch):
    sid = stub_groups.save_stub_group(None, "Family", "", ["g-jelly"], [])
    added_to_groups = []

    import portal.directory as directory
    monkeypatch.setattr(directory, "set_ldap_password", lambda *a, **k: None)
    monkeypatch.setattr(directory, "group_id_for", lambda ref: 10 if ref in ("g-jelly", "jellyfin") else None)
    monkeypatch.setattr(directory, "lldap_list_users", lambda: [{"username": "charlie", "uuid": "u-charlie"}])
    monkeypatch.setattr(directory, "_graphql", lambda q, v: (added_to_groups.append(v) or {"createUser": {"id": "charlie", "uuid": "u-charlie"}}))

    inv_id, _ = app_module.create_invite([f"stub:{sid}"], 1, 7, "Family Invite")
    signup = {
        "username": "charlie",
        "email": "charlie@example.org",
        "password": "Strong-Password-1!",
        "display_name": "Charlie",
        "invite_id": inv_id,
        "invite_name": "Family Invite",
        "apps": [f"stub:{sid}"],
    }
    res = app_module.create_account_from_signup(signup, "203.0.113.10")
    assert res == "ok"
    assert signup["group_ids"] == [10]
    assert "u-charlie" in stub_groups.get_stub_group(sid)["members"]


def test_admin_stub_group_routes_preview_save_delete(app_module, admin, monkeypatch):
    live_groups = {"u-alice": [(10, "jellyfin"), (11, "immich")]}

    def fake_users():
        return [
            {"uuid": "u-alice", "username": "alice", "email": "alice@example.org",
             "groups": live_groups["u-alice"], "protected": False},
        ]

    def fake_graphql(query, variables):
        if "removeUserFromGroup" in query:
            live_groups["u-alice"] = [(g, n) for g, n in live_groups["u-alice"] if g != variables["g"]]
        if "addUserToGroup" in query:
            live_groups["u-alice"].append((variables["g"], "books"))
        return {}

    import portal.routes_admin as ra
    monkeypatch.setattr(ra, "lldap_list_users", fake_users)
    monkeypatch.setattr(ra, "lldap_list_groups", lambda: [G_JELLY, G_IMMICH, G_BOOKS])
    monkeypatch.setattr(stub_groups, "lldap_list_users", fake_users)
    monkeypatch.setattr(stub_groups, "lldap_list_groups", lambda: [G_JELLY, G_IMMICH, G_BOOKS])
    monkeypatch.setattr(stub_groups, "_guard_managed_user", lambda u: live_groups.get(f"u-{u}", []))
    monkeypatch.setattr(stub_groups, "_graphql", fake_graphql)
    monkeypatch.setattr(stub_groups.access_notify, "queue_user_groups_change", lambda *a, **k: None)

    # List page
    r = admin.get("/admin/stub-groups", environ_base=LOCAL)
    assert r.status_code == 200

    # Create stub group
    r = admin.post("/admin/stub-groups", data={
        "name": "Home",
        "description": "Home bundle",
        "groups": ["g-jelly", "g-immich"],
    }, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    sid = stub_groups.list_stub_groups()[0]["id"]

    # Add member via preview -> save
    p = admin.post(f"/admin/stub-groups/{sid}/preview", data={
        "intent": "save",
        "name": "Home",
        "description": "Home bundle",
        "groups": ["g-jelly", "g-books"],
        "members": ["u-alice"],
    }, environ_base=LOCAL, headers=ORIGIN)
    assert p.status_code == 200
    body = p.data.decode()
    assert "books" in body

    s = admin.post(f"/admin/stub-groups/{sid}", data={
        "name": "Home",
        "description": "Home bundle",
        "groups": ["g-jelly", "g-books"],
        "members": ["u-alice"],
    }, environ_base=LOCAL, headers=ORIGIN)
    assert s.status_code == 302
    assert any(g == 12 for g, _ in live_groups["u-alice"])

    # Preview delete -> delete strips groups
    pd = admin.post(f"/admin/stub-groups/{sid}/preview", data={"intent": "delete"},
                    environ_base=LOCAL, headers=ORIGIN)
    assert pd.status_code == 200
    assert "Confirm delete" in pd.data.decode()

    d = admin.post(f"/admin/stub-groups/{sid}/delete", environ_base=LOCAL, headers=ORIGIN)
    assert d.status_code == 302
    assert stub_groups.get_stub_group(sid) is None
    assert live_groups["u-alice"] == [(11, "immich")]


def test_account_detail_updates_stub_groups_option_a(app_module, admin, monkeypatch):
    alice_uuid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    g_home = "11111111-1111-1111-1111-111111111111"
    g_media = "22222222-2222-2222-2222-222222222222"
    g_dev = "33333333-3333-3333-3333-333333333333"
    sid_home = stub_groups.save_stub_group(None, "Home", "", [g_home, g_media], [])
    sid_dev = stub_groups.save_stub_group(None, "Dev", "", [g_media, g_dev], [])

    live_groups = {alice_uuid: []}
    groups_meta = [
        {"id": 10, "name": "home", "uuid": g_home},
        {"id": 11, "name": "media", "uuid": g_media},
        {"id": 12, "name": "dev", "uuid": g_dev},
    ]
    by_id = {g["id"]: g["name"] for g in groups_meta}

    def fake_users():
        return [{
            "uuid": alice_uuid, "username": "alice", "email": "alice@example.org",
            "display_name": "Alice", "created": "",
            "groups": list(live_groups[alice_uuid]), "protected": False,
        }]

    def fake_graphql(query, variables):
        if "addUserToGroup" in query:
            gid = variables["g"]
            if all(g != gid for g, _ in live_groups[alice_uuid]):
                live_groups[alice_uuid].append((gid, by_id[gid]))
        if "removeUserFromGroup" in query:
            live_groups[alice_uuid] = [(g, n) for g, n in live_groups[alice_uuid] if g != variables["g"]]
        return {}

    import portal.routes_admin as ra
    monkeypatch.setattr(ra, "lldap_list_users", fake_users)
    monkeypatch.setattr(ra, "lldap_list_groups", lambda include_reserved=False: groups_meta)
    monkeypatch.setattr(ra, "_guard_managed_user", lambda u: list(live_groups[alice_uuid]))
    monkeypatch.setattr(ra, "_graphql", fake_graphql)

    # Check both stubs on account detail -> adds all 3 real groups & records member
    r = admin.post(f"/admin/accounts/{alice_uuid}/groups", data={
        "stub_ids_present": "1",
        "stub_ids": [sid_home, sid_dev],
    }, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert {g for g, _ in live_groups[alice_uuid]} == {10, 11, 12}
    assert alice_uuid in stub_groups.get_stub_group(sid_home)["members"]
    assert alice_uuid in stub_groups.get_stub_group(sid_dev)["members"]

    # Detail page renders separate sections and marks shared/granted groups
    page = admin.get(f"/admin/accounts/{alice_uuid}", environ_base=LOCAL)
    assert page.status_code == 200
    html = page.data.decode()
    assert "Stub groups" in html
    assert "Real LLDAP groups" in html
    assert "via Dev, Home" in html

    # Untick Home (Option A): removes g_home (10), keeps g_media (11) & g_dev (12) via Dev
    r2 = admin.post(f"/admin/accounts/{alice_uuid}/groups", data={
        "stub_ids_present": "1",
        "stub_ids": [sid_dev],
    }, environ_base=LOCAL, headers=ORIGIN)
    assert r2.status_code == 302
    assert {g for g, _ in live_groups[alice_uuid]} == {11, 12}
    assert alice_uuid not in stub_groups.get_stub_group(sid_home)["members"]
    assert alice_uuid in stub_groups.get_stub_group(sid_dev)["members"]
