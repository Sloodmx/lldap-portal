from conftest import LOCAL, ORIGIN

ADMIN_UID = "00000000-0000-0000-0000-000000000001"
AUTHELIA_UID = "00000000-0000-0000-0000-000000000002"
MARCO_UID = "00000000-0000-0000-0000-000000000003"
LUCA_UID = "00000000-0000-0000-0000-000000000004"
BOSS_UID = "00000000-0000-0000-0000-000000000005"
EMAIL_UID = "12345678-1234-5678-1234-567812345678"


def _setup_fake_lldap(app_module, monkeypatch, users, groups, calls=None):
    def fake_graphql(query, variables):
        if calls is not None:
            calls.append((query, variables))
        if "uuid displayName email" in query:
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
        {"id": "admin", "uuid": ADMIN_UID, "displayName": "Admin", "email": "admin@example.org",
         "groups": [{"id": 1, "displayName": "lldap_admin"}]},
        {"id": "authelia", "uuid": AUTHELIA_UID, "displayName": "Authelia", "email": "auth@example.org",
         "groups": [{"id": 3, "displayName": "lldap_strict_readonly"}]},
        {"id": "marco", "uuid": MARCO_UID, "displayName": "Marco R", "email": "marco@example.org",
         "groups": [{"id": 7, "displayName": "jellyfin"}]},
        {"id": "luca", "uuid": LUCA_UID, "displayName": "Luca", "email": "luca@example.org",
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
    # Manage links use UUID only; no manage link for protected users
    assert f"/admin/accounts/{ADMIN_UID}\"" not in body
    assert f"/admin/accounts/{AUTHELIA_UID}\"" not in body
    assert f"/admin/accounts/{LUCA_UID}\"" in body

    # Detail page for non-protected user shows group editor and danger zone
    d = admin.get(f"/admin/accounts/{LUCA_UID}", environ_base=LOCAL)
    assert d.status_code == 200
    detail = d.data.decode()
    assert f"/admin/accounts/{LUCA_UID}/groups" in detail
    assert f"/admin/accounts/{LUCA_UID}/remove-access" not in detail
    assert f"/admin/accounts/{LUCA_UID}/delete" in detail

    # Detail page for protected user is read-only
    p = admin.get(f"/admin/accounts/{ADMIN_UID}", environ_base=LOCAL)
    assert p.status_code == 200
    pbody = p.data.decode()
    assert "Protected account" in pbody
    assert f"/admin/accounts/{ADMIN_UID}/groups" not in pbody
    assert f"/admin/accounts/{ADMIN_UID}/delete" not in pbody


def test_username_routes_return_404(app_module, admin, monkeypatch):
    groups = [{"id": 7, "displayName": "jellyfin"}]
    users = [{"id": "luca", "uuid": LUCA_UID, "displayName": "Luca",
              "email": "luca@example.org", "groups": []}]
    _setup_fake_lldap(app_module, monkeypatch, users, groups)

    assert admin.get("/admin/accounts/luca", environ_base=LOCAL).status_code == 404
    assert admin.post("/admin/accounts/luca/groups", data={"group_ids": ["7"]},
                      environ_base=LOCAL, headers=ORIGIN).status_code == 404
    assert admin.post("/admin/accounts/luca/remove-access",
                      environ_base=LOCAL, headers=ORIGIN).status_code == 404
    assert admin.post("/admin/accounts/luca/delete", data={"confirm_username": "luca"},
                      environ_base=LOCAL, headers=ORIGIN).status_code == 404


def test_update_groups_on_non_invited_user(app_module, admin, monkeypatch):
    groups = [
        {"id": 1, "displayName": "lldap_admin"},
        {"id": 7, "displayName": "jellyfin"},
        {"id": 8, "displayName": "comics"},
    ]
    users = [
        {"id": "luca", "uuid": LUCA_UID, "displayName": "Luca", "email": "luca@example.org",
         "groups": [{"id": 7, "displayName": "jellyfin"}]},
    ]
    calls = []
    _setup_fake_lldap(app_module, monkeypatch, users, groups, calls)

    # Swap jellyfin (7) -> comics (8)
    r = admin.post(f"/admin/accounts/{LUCA_UID}/groups", data={"group_ids": ["8"]},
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
        {"id": "luca", "uuid": LUCA_UID, "displayName": "Luca", "email": "luca@example.org", "groups": []},
    ]
    _setup_fake_lldap(app_module, monkeypatch, users, groups)

    r = admin.post(f"/admin/accounts/{LUCA_UID}/groups", data={"group_ids": ["1"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 403

    r = admin.post(f"/admin/accounts/{LUCA_UID}/groups", data={"group_ids": ["999"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400


def test_update_groups_refuses_protected_user(app_module, admin, monkeypatch):
    groups = [
        {"id": 1, "displayName": "lldap_admin"},
        {"id": 7, "displayName": "jellyfin"},
    ]
    users = [
        {"id": "bossman", "uuid": BOSS_UID, "displayName": "Boss", "email": "boss@example.org",
         "groups": [{"id": 1, "displayName": "lldap_admin"}]},
    ]
    _setup_fake_lldap(app_module, monkeypatch, users, groups)

    r = admin.post(f"/admin/accounts/{BOSS_UID}/groups", data={"group_ids": ["7"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 403


def test_remove_access_and_delete_non_invited_user(app_module, admin, monkeypatch):
    groups = [{"id": 7, "displayName": "jellyfin"}, {"id": 8, "displayName": "comics"}]
    users = [
        {"id": "luca", "uuid": LUCA_UID, "displayName": "Luca", "email": "luca@example.org",
         "groups": [{"id": 7, "displayName": "jellyfin"}, {"id": 8, "displayName": "comics"}]},
    ]
    calls = []
    _setup_fake_lldap(app_module, monkeypatch, users, groups, calls)

    r = admin.post(f"/admin/accounts/{LUCA_UID}/remove-access", environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400
    assert not any("removeUserFromGroup" in q for q, _ in calls)

    r = admin.post(f"/admin/accounts/{LUCA_UID}/delete", data={"confirm_username": "luca"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert any("deleteUser" in q and v == {"u": "luca"} for q, v in calls)


def test_accounts_uuid_route_supports_email_username(app_module, admin, monkeypatch):
    groups = [
        {"id": 7, "displayName": "git"},
        {"id": 8, "displayName": "family"},
    ]
    users = [
        {"id": "alice@example.org", "uuid": EMAIL_UID, "displayName": "alice",
         "email": "alice@example.org", "creationDate": "2025-01-01T00:00:00Z",
         "groups": [{"id": 7, "displayName": "git"}]},
    ]
    calls = []
    _setup_fake_lldap(app_module, monkeypatch, users, groups, calls)

    r = admin.get("/admin/accounts", environ_base=LOCAL)
    assert r.status_code == 200
    body = r.data.decode()
    assert f"/admin/accounts/{EMAIL_UID}" in body
    assert "2025-01-01 00:00" in body

    d = admin.get(f"/admin/accounts/{EMAIL_UID}", environ_base=LOCAL)
    assert d.status_code == 200
    detail = d.data.decode()
    assert EMAIL_UID in detail
    assert f"/admin/accounts/{EMAIL_UID}/groups" in detail

    u = admin.post(f"/admin/accounts/{EMAIL_UID}/groups", data={"group_ids": ["8"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert u.status_code == 302
    assert any("addUserToGroup" in q and v == {"u": "alice@example.org", "g": 8} for q, v in calls)
    assert any("removeUserFromGroup" in q and v == {"u": "alice@example.org", "g": 7} for q, v in calls)


def test_groups_page_label_and_service_links(app_module, admin, monkeypatch):
    jf_uuid = "11111111-1111-1111-1111-111111111111"
    cm_uuid = "22222222-2222-2222-2222-222222222222"
    groups = [
        {"id": 1, "displayName": "lldap_admin", "uuid": "00000000-0000-0000-0000-000000000001"},
        {"id": 7, "displayName": "jellyfin", "uuid": jf_uuid},
        {"id": 8, "displayName": "comics", "uuid": cm_uuid},
    ]
    users = [
        {"id": "luca", "uuid": LUCA_UID, "displayName": "Luca", "email": "luca@example.org",
         "groups": [{"id": 7, "displayName": "jellyfin"}]},
    ]
    _setup_fake_lldap(app_module, monkeypatch, users, groups)

    # Groups list shows all groups; protected groups have no Manage link
    admin_grp_uuid = "00000000-0000-0000-0000-000000000001"
    r = admin.get("/admin/groups", environ_base=LOCAL)
    assert r.status_code == 200
    body = r.data.decode()
    assert f"/admin/groups/{jf_uuid}" in body
    assert f"/admin/groups/{cm_uuid}" in body
    assert "lldap_admin" in body
    assert "Protected" in body
    assert f"/admin/groups/{admin_grp_uuid}" not in body

    # Reject non-http(s) service link URL
    bad = admin.post(f"/admin/groups/{jf_uuid}",
                     data={"label": "Media", "link_label": ["Bad"], "link_url": ["javascript:alert(1)"]},
                     environ_base=LOCAL, headers=ORIGIN)
    assert bad.status_code == 400

    # Save friendly label + service links
    s = admin.post(f"/admin/groups/{jf_uuid}",
                   data={"label": "Media",
                         "link_label": ["Jellyfin"],
                         "link_url": ["https://jellyfin.example.com"]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert s.status_code == 302
    s2 = admin.post(f"/admin/groups/{cm_uuid}",
                    data={"label": "Comics",
                          "link_label": ["BookOrbit", "Jellyfin"],
                          "link_url": ["https://comics.example.com", "https://jellyfin.example.com"]},
                    environ_base=LOCAL, headers=ORIGIN)
    assert s2.status_code == 302

    # Detail page shows label, link, and member link to /admin/accounts/<uuid>
    d = admin.get(f"/admin/groups/{jf_uuid}", environ_base=LOCAL)
    assert d.status_code == 200
    dbody = d.data.decode()
    assert "Media" in dbody
    assert "https://jellyfin.example.com" in dbody
    assert f"/admin/accounts/{LUCA_UID}" in dbody

    # Service links helper deduplicates URLs across multiple invited groups
    links = app_module._service_links([jf_uuid, cm_uuid])
    assert [l["url"] for l in links] == [
        "https://jellyfin.example.com",
        "https://comics.example.com",
    ]
    assert app_module._labels([jf_uuid, cm_uuid]) == ["Media", "Comics"]

    # Invitations dashboard uses the friendly label + group name
    dash = admin.get("/admin", environ_base=LOCAL)
    assert dash.status_code == 200
    assert "Media (jellyfin)" in dash.data.decode()
    assert "Comics (comics)" in dash.data.decode()

    # The internal address is never a link; the public one is, once set
    assert "http://lldap:17170" not in body
    assert "alert--error" not in body
    app_module.update_settings({"lldap_public_url": "https://lldap.example.org"})
    for path in ("/admin/groups", "/admin/accounts"):
        page = admin.get(path, environ_base=LOCAL).data.decode()
        assert 'href="https://lldap.example.org"' in page
        assert "alert--error" not in page
    # Red banner when the GraphQL URL is empty
    monkeypatch.setattr(app_module, "LLDAP_HTTP_URL", "")
    r_missing = admin.get("/admin/groups", environ_base=LOCAL)
    assert r_missing.status_code == 200
    mbody = r_missing.data.decode()
    assert "alert--error" in mbody
    assert "LLDAP URL is not configured" in mbody


def test_invites_use_group_uuids_and_optional_labels(app_module, admin, monkeypatch):
    jf_uuid = "11111111-1111-1111-1111-111111111111"
    cm_uuid = "22222222-2222-2222-2222-222222222222"
    groups = [
        {"id": 1, "displayName": "lldap_admin", "uuid": "00000000-0000-0000-0000-000000000001"},
        {"id": 7, "displayName": "jellyfin", "uuid": jf_uuid},
        {"id": 8, "displayName": "comics", "uuid": cm_uuid},
    ]
    _setup_fake_lldap(app_module, monkeypatch, [], groups)
    import json
    app_module.update_settings({"roles": json.dumps([
        {"key": "lbl-jf", "label": "Media", "group": jf_uuid}
    ])})

    # Dashboard shows mapped label + group name, and unmapped group name directly
    dash = admin.get("/admin", environ_base=LOCAL)
    assert dash.status_code == 200
    body = dash.data.decode()
    assert f'value="{jf_uuid}"' in body
    assert "Media (jellyfin)" in body
    assert f'value="{cm_uuid}"' in body
    assert "comics" in body

    # Create invite with both UUIDs (reserved UUID rejected)
    r = admin.post("/admin/invites",
                   data={"apps": [jf_uuid, cm_uuid], "name": "Guest", "uses": "1", "days": "7"},
                   environ_base=LOCAL, headers=ORIGIN, follow_redirects=True)
    assert r.status_code == 200
    invs = app_module.list_invites()
    assert len(invs) == 1
    assert jf_uuid in invs[0]["apps"]
    assert cm_uuid in invs[0]["apps"]
    assert app_module.group_id_for(jf_uuid) == 7
    assert app_module.group_id_for(cm_uuid) == 8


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


def test_service_links_and_labels_survive_corrupt_groups_json(app_module):
    import os
    from portal import settings as conf
    from portal.routes_public import _labels, _service_links

    groups_path = os.path.join(conf.DATA_DIR, "groups.json")
    with open(groups_path, "w", encoding="utf-8") as f:
        f.write("{not valid json")

    assert _service_links(["11111111-1111-1111-1111-111111111111"]) == []
    assert _labels(["11111111-1111-1111-1111-111111111111"]) == []


def test_strip_granted_confirm_lists_only_portal_granted_groups(app_module, admin, monkeypatch):
    groups = [
        {"id": 7, "displayName": "jellyfin"},
        {"id": 9, "displayName": "manual-only"},
    ]
    users = [{
        "id": "marco", "uuid": LUCA_UID, "displayName": "Marco", "email": "marco@example.org",
        "groups": [{"id": 7, "displayName": "jellyfin"}, {"id": 9, "displayName": "manual-only"}],
    }]
    _setup_fake_lldap(app_module, monkeypatch, users, groups)
    app_module.record_account({
        "username": "marco", "email": "marco@example.org",
        "invite_id": "inv1", "apps": ["jellyfin"], "group_ids": [7],
    }, "203.0.113.4")

    r = admin.get(f"/admin/accounts/{LUCA_UID}", environ_base=LOCAL)
    assert r.status_code == 200
    body = r.data.decode()
    assert "Strip granted" in body
    assert "Remove marco from these portal-granted groups: jellyfin?" in body
    assert "portal-granted groups: jellyfin, manual-only" not in body


def _fail_on(app_module, monkeypatch, needle):
    working = app_module._graphql

    def flaky(query, variables):
        if needle in query:
            raise OSError("LLDAP down")
        return working(query, variables)

    monkeypatch.setattr(app_module, "_graphql", flaky)


def test_strip_granted_is_not_reported_done_when_groups_cannot_be_read(app_module, admin, monkeypatch):
    # Account recorded before group_ids existed: the group list is needed.
    app_module.record_account({"username": "luca", "email": "luca@example.org",
                               "invite_id": "x", "apps": ["media"]}, "203.0.113.4")
    media = {"id": 7, "displayName": "media"}
    _setup_fake_lldap(app_module, monkeypatch,
                      [{"id": "luca", "uuid": LUCA_UID, "groups": [media]}], [media])
    _fail_on(app_module, monkeypatch, "query { groups")
    r = admin.post(f"/admin/accounts/{LUCA_UID}/remove-access", environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 502
    assert app_module.get_account("luca")["state"] == "active"


def test_lldap_down_is_not_shown_as_not_found(app_module, admin):
    url = f"/admin/accounts/{LUCA_UID}"
    assert admin.get(url, environ_base=LOCAL).status_code == 502
    r = admin.post(f"{url}/delete", data={"confirm_username": "luca"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 502


def test_delete_confirmation_accepts_any_username(app_module, admin, monkeypatch):
    name = "alice+tv@example.org"
    calls = []
    _setup_fake_lldap(app_module, monkeypatch,
                      [{"id": name, "uuid": EMAIL_UID, "groups": []}], [], calls)
    page = admin.get(f"/admin/accounts/{EMAIL_UID}", environ_base=LOCAL).data.decode()
    field = page.split('name="confirm_username"')[1].split(">")[0]
    assert "pattern" not in field   # a username is not a valid regular expression
    r = admin.post(f"/admin/accounts/{EMAIL_UID}/delete", data={"confirm_username": name},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert any("deleteUser" in q for q, _ in calls)


JF_UUID = "11111111-1111-1111-1111-111111111111"


def _media_group(app_module, monkeypatch):
    _setup_fake_lldap(app_module, monkeypatch, [],
                      [{"id": 7, "displayName": "media", "uuid": JF_UUID}])


def test_existing_service_url_is_kept_as_default_link(app_module, admin, monkeypatch):
    _media_group(app_module, monkeypatch)
    app_module.update_settings({"service_url": "https://portal.example.org",
                                "service_label": "Portal"})
    default = [{"label": "Portal", "url": "https://portal.example.org"}]
    # Saving unrelated settings must not lose it.
    r = admin.post("/admin/settings", data={"app_name": "New"}, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert app_module.load_settings()["service_url"] == "https://portal.example.org"
    assert app_module._service_links([JF_UUID]) == default
    assert app_module._service_links(["media"]) == default   # invitation made before the update
    # A link set on the group wins, for old invitations too.
    app_module.set_group_meta(JF_UUID, "", [{"label": "Jellyfin", "url": "https://jf.example.org"}])
    own = [{"label": "Jellyfin", "url": "https://jf.example.org"}]
    assert app_module._service_links([JF_UUID]) == own
    assert app_module._service_links(["media"]) == own


def test_admin_stays_usable_with_corrupt_groups_json(app_module, admin, monkeypatch):
    import os
    _media_group(app_module, monkeypatch)
    path = os.path.join(app_module.DATA_DIR, "groups.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write("{not valid json")
    assert admin.get("/admin", environ_base=LOCAL).status_code == 200
    r = admin.get("/admin/groups", environ_base=LOCAL)
    assert r.status_code == 200 and "groups.json cannot be read" in r.data.decode()
    # Saving must not overwrite the damaged file.
    admin.post(f"/admin/groups/{JF_UUID}", data={"label": "Media"}, environ_base=LOCAL, headers=ORIGIN)
    with open(path, encoding="utf-8") as f:
        assert f.read() == "{not valid json"


def test_too_long_service_link_is_refused_not_cut(app_module, admin, monkeypatch):
    _media_group(app_module, monkeypatch)
    r = admin.post(f"/admin/groups/{JF_UUID}",
                   data={"link_label": ["Long"], "link_url": ["https://x.example.org/" + "a" * 200]},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400
    assert app_module.get_group_meta(JF_UUID)["links"] == []
