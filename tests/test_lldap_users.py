from conftest import LOCAL, ORIGIN


def _setup_fake_lldap(app_module, monkeypatch, users, groups, calls=None):
    def fake_graphql(query, variables):
        if calls is not None:
            calls.append((query, variables))
        if "displayName email groups" in query:
            return {"users": users}
        if "query { users { id } }" in query:
            return {"users": [{"id": u["id"]} for u in users]}
        if "user(userId" in query:
            target = (variables.get("u") or "").lower()
            for u in users:
                if u["id"].lower() == target:
                    return {"user": {"id": u["id"], "groups": u.get("groups", [])}}
            return {"user": None}
        if "groups {" in query:
            return {"groups": groups}
        return {}

    monkeypatch.setattr(app_module, "_graphql", fake_graphql)


def test_accounts_page_lists_all_lldap_users_and_groups(app_module, admin, monkeypatch):
    inv_id, _ = app_module.create_invite(["media"], 1, 7, "Family")
    app_module.record_account(
        {"username": "marco", "email": "marco@example.org", "invite_id": inv_id,
         "invite_name": "Family", "apps": ["media"], "group_ids": [7]},
        "203.0.113.4",
    )
    groups = [
        {"id": 1, "displayName": "lldap_admin"},
        {"id": 3, "displayName": "lldap_strict_readonly"},
        {"id": 7, "displayName": "jellyfin"},
        {"id": 8, "displayName": "comics"},
        {"id": 9, "displayName": "immich"},
    ]
    users = [
        {"id": "admin", "displayName": "Admin", "email": "admin@example.org",
         "groups": [{"id": 1, "displayName": "lldap_admin"}]},
        {"id": "authelia", "displayName": "Authelia", "email": "auth@example.org",
         "groups": [{"id": 3, "displayName": "lldap_strict_readonly"}]},
        {"id": "marco", "displayName": "Marco R", "email": "marco@example.org",
         "groups": [{"id": 7, "displayName": "jellyfin"}]},
        {"id": "luca", "displayName": "Luca", "email": "luca@example.org",
         "groups": [{"id": 7, "displayName": "jellyfin"}, {"id": 8, "displayName": "comics"}]},
    ]
    _setup_fake_lldap(app_module, monkeypatch, users, groups)

    r = admin.get("/admin/accounts", environ_base=LOCAL)
    assert r.status_code == 200
    body = r.data.decode()
    assert "marco" in body
    assert "luca" in body
    assert "admin" in body
    assert "authelia" in body
    assert "Invited: Family" in body
    assert "Groups in LLDAP" in body
    assert "jellyfin" in body and "(2)" in body
    assert "comics" in body and "(1)" in body
    assert "immich" in body and "(0)" in body
    assert "Protected" in body
    # No manage forms rendered for protected users
    assert "/admin/accounts/admin/delete" not in body
    assert "/admin/accounts/authelia/delete" not in body
    assert "/admin/accounts/luca/groups" in body


def test_update_groups_on_non_invited_user(app_module, admin, monkeypatch):
    groups = [
        {"id": 1, "displayName": "lldap_admin"},
        {"id": 7, "displayName": "jellyfin"},
        {"id": 8, "displayName": "comics"},
    ]
    users = [
        {"id": "luca", "displayName": "Luca", "email": "luca@example.org",
         "groups": [{"id": 7, "displayName": "jellyfin"}]},
    ]
    calls = []
    _setup_fake_lldap(app_module, monkeypatch, users, groups, calls)

    # Swap jellyfin (7) -> comics (8)
    r = admin.post("/admin/accounts/luca/groups", data={"group_ids": ["8"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    added = {v["g"] for q, v in calls if "addUserToGroup" in q}
    removed = {v["g"] for q, v in calls if "removeUserFromGroup" in q}
    assert added == {8}
    assert removed == {7}


def test_update_groups_refuses_reserved_and_unknown_groups(app_module, admin, monkeypatch):
    groups = [
        {"id": 1, "displayName": "lldap_admin"},
        {"id": 7, "displayName": "jellyfin"},
    ]
    users = [
        {"id": "luca", "displayName": "Luca", "email": "luca@example.org", "groups": []},
    ]
    _setup_fake_lldap(app_module, monkeypatch, users, groups)

    r = admin.post("/admin/accounts/luca/groups", data={"group_ids": ["1"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 403

    r = admin.post("/admin/accounts/luca/groups", data={"group_ids": ["999"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400


def test_update_groups_refuses_protected_user(app_module, admin, monkeypatch):
    groups = [
        {"id": 1, "displayName": "lldap_admin"},
        {"id": 7, "displayName": "jellyfin"},
    ]
    users = [
        {"id": "bossman", "displayName": "Boss", "email": "boss@example.org",
         "groups": [{"id": 1, "displayName": "lldap_admin"}]},
    ]
    _setup_fake_lldap(app_module, monkeypatch, users, groups)

    r = admin.post("/admin/accounts/bossman/groups", data={"group_ids": ["7"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 403


def test_remove_access_and_delete_non_invited_user(app_module, admin, monkeypatch):
    groups = [{"id": 7, "displayName": "jellyfin"}, {"id": 8, "displayName": "comics"}]
    users = [
        {"id": "luca", "displayName": "Luca", "email": "luca@example.org",
         "groups": [{"id": 7, "displayName": "jellyfin"}, {"id": 8, "displayName": "comics"}]},
    ]
    calls = []
    _setup_fake_lldap(app_module, monkeypatch, users, groups, calls)

    r = admin.post("/admin/accounts/luca/remove-access", environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    removed = {v["g"] for q, v in calls if "removeUserFromGroup" in q}
    assert removed == {7, 8}

    r = admin.post("/admin/accounts/luca/delete", data={"confirm_username": "luca"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert any("deleteUser" in q and v == {"u": "luca"} for q, v in calls)


def test_accounts_page_fallback_when_lldap_down(app_module, admin):
    inv_id, _ = app_module.create_invite(["media"], 1, 7, "Family")
    app_module.record_account(
        {"username": "marco", "email": "marco@example.org", "invite_id": inv_id,
         "invite_name": "Family", "apps": ["media"], "group_ids": [7]},
        "203.0.113.4",
    )
    r = admin.get("/admin/accounts", environ_base=LOCAL)
    assert r.status_code == 200
    body = r.data.decode()
    assert "marco" in body
    assert "LLDAP could not be reached" in body
