import json

import pytest

from conftest import LOCAL, ORIGIN


# --- 1. password changed notification -------------------------------------

def test_password_change_sends_notification(client, app_module, monkeypatch):
    monkeypatch.setattr(app_module, "set_ldap_password", lambda *a, **k: None)
    monkeypatch.setattr(app_module, "validate_reset_account", lambda entry: (True, ""))
    monkeypatch.setattr(app_module.threading, "Thread",
                        lambda target, args, daemon: type("T", (), {"start": lambda self: target(*args)})())
    token = app_module.create_reset_token("uid=alice,ou=people", "alice", "alice@example.org")
    r = client.post(f"/reset/{token}", data={"password": "Brand-new-1!", "confirm": "Brand-new-1!"},
                    headers=ORIGIN)
    assert r.status_code == 200
    assert [to for to, _ in app_module.test_sent_mail] == ["alice@example.org"]
    assert "password" in app_module.test_sent_mail[0][1].lower()


def test_notification_can_be_disabled(client, app_module, monkeypatch):
    app_module.update_settings({"notify_password_change": False})
    monkeypatch.setattr(app_module, "set_ldap_password", lambda *a, **k: None)
    monkeypatch.setattr(app_module, "validate_reset_account", lambda entry: (True, ""))
    token = app_module.create_reset_token("uid=bob,ou=people", "bob", "bob@example.org")
    r = client.post(f"/reset/{token}", data={"password": "Brand-new-1!", "confirm": "Brand-new-1!"},
                    headers=ORIGIN)
    assert r.status_code == 200
    assert app_module.test_sent_mail == []


# --- 3. session revocation ------------------------------------------------

def test_revoke_other_sessions(app_module, admin):
    other = app_module.app.test_client()
    other.post("/admin/login", data={"username": "boss", "password": "Old-pass-123"},
               environ_base=LOCAL, headers=ORIGIN)
    assert b'action="/admin/logout"' in other.get("/admin", environ_base=LOCAL).data
    r = admin.post("/admin/sessions/revoke", environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    # this session survives, the other one is signed out
    assert b'action="/admin/logout"' in admin.get("/admin", environ_base=LOCAL).data
    assert b'action="/admin/login"' in other.get("/admin", environ_base=LOCAL).data


# --- 4. audit log formats -------------------------------------------------

@pytest.mark.parametrize("fmt", ["text", "json"])
def test_audit_line_roundtrip(app_module, fmt):
    app_module.update_settings({"audit_log_format": fmt})
    app_module.audit("admin_login", "failed", "203.0.113.50", username="root", note="two words")
    for handler in app_module.audit_logger.handlers:
        handler.flush()
    entries, matched, events, _ = app_module.read_audit({"event": "admin_login", "result": "failed"}, 10)
    assert matched >= 1
    e = entries[0]
    assert e["ip"] == "203.0.113.50" and e["fields"]["username"] == "root"
    assert e["fields"]["note"] == "two words"
    with open(app_module.AUDIT_LOG_PATH, encoding="utf-8") as f:
        last = f.read().strip().splitlines()[-1]
    if fmt == "json":
        assert json.loads(last)["source"] == "lldap-portal"
    else:
        assert " [AUDIT] [WARNING] admin_login result=failed ip=203.0.113.50" in last


# --- 8. invitations linked to accounts ------------------------------------

def _make_account(app_module, username="marco"):
    inv_id, _ = app_module.create_invite(["media"], 1, 7, "Marc")
    app_module.record_account({"username": username, "email": f"{username}@example.org",
                               "invite_id": inv_id, "invite_name": "Marc", "apps": ["media"]}, "203.0.113.4")
    return inv_id


def test_dashboard_shows_account_under_invite(app_module, admin):
    _make_account(app_module)
    page = admin.get("/admin", environ_base=LOCAL).data.decode()
    assert "marco" in page
    assert "marco@example.org" in admin.get("/admin/accounts", environ_base=LOCAL).data.decode()


def test_remove_access_and_delete(app_module, admin, monkeypatch):
    uid = "00000000-0000-0000-0000-000000000001"
    _make_account(app_module)
    calls = []

    def fake_graphql(query, variables):
        calls.append((query.split("(")[0].split()[-1] if "mutation" in query else "query", variables))
        if "uuid displayName email" in query:
            return {"users": [{"id": "marco", "uuid": uid, "groups": [
                {"id": 7, "displayName": "media"}, {"id": 9, "displayName": "other"}]}]}
        if "user(userId" in query:
            return {"user": {"id": "marco", "groups": [{"id": 7, "displayName": "media"},
                                                        {"id": 9, "displayName": "other"}]}}
        if "groups {" in query:
            return {"groups": [{"id": 7, "displayName": "media"}]}
        return {}
    monkeypatch.setattr(app_module, "_graphql", fake_graphql)

    r = admin.post(f"/admin/accounts/{uid}/remove-access", environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    removed = [v for q, v in calls if "removeUserFromGroup" in str(q) or v.get("g")]
    assert removed == [{"u": "marco", "g": 7}]
    assert app_module.get_account("marco")["state"] == "access_removed"

    r = admin.post(f"/admin/accounts/{uid}/delete", data={"confirm_username": "nope"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400
    r = admin.post(f"/admin/accounts/{uid}/delete", data={"confirm_username": "marco"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert app_module.get_account("marco") is None   # gone from the list once deleted


def test_privileged_account_is_refused(app_module, admin, monkeypatch):
    uid = "00000000-0000-0000-0000-000000000002"
    _make_account(app_module, "sneaky")
    def fake_graphql(q, v):
        if "uuid displayName email" in q:
            return {"users": [{"id": "sneaky", "uuid": uid,
                               "groups": [{"id": 1, "displayName": "lldap_admin"}]}]}
        return {"user": {"id": "sneaky", "groups": [{"id": 1, "displayName": "lldap_admin"}]}}
    monkeypatch.setattr(app_module, "_graphql", fake_graphql)
    r = admin.post(f"/admin/accounts/{uid}/delete", data={"confirm_username": "sneaky"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 403
    assert app_module.get_account("sneaky")["state"] == "active"


def test_unknown_account_is_404(app_module, admin, monkeypatch):
    monkeypatch.setattr(app_module, "_graphql", lambda q, v: {"users": [], "groups": []})
    r = admin.post("/admin/accounts/00000000-0000-0000-0000-000000000099/delete",
                   data={"confirm_username": "ghost"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 404


# --- 10. audit viewer -----------------------------------------------------

def test_audit_viewer_filters(app_module, admin):
    app_module.audit("admin_login", "failed", "203.0.113.77", username="mallory")
    app_module.audit("invite", "opened", "198.51.100.3")
    page = admin.get("/admin/audit?ip=203.0.113.77", environ_base=LOCAL).data.decode()
    assert "mallory" in page and "198.51.100.3" not in page.split("<tbody>")[1]
    page = admin.get("/admin/audit?q=<script>", environ_base=LOCAL).data.decode()
    import re
    assert "<script>" not in re.sub(r'<script src="/static/js/admin\.js(?:\?v=\d+)?" defer></script>', "", page)


def test_admin_pages_render(admin):
    for url in ("/admin", "/admin/accounts", "/admin/audit", "/admin/settings?tab=diag"):
        assert admin.get(url, environ_base=LOCAL).status_code == 200


# --- accounts list follows LLDAP -------------------------------------------

def test_accounts_missing_in_lldap_are_forgotten(app_module, admin, monkeypatch):
    _make_account(app_module, "kept")
    _make_account(app_module, "gone")
    monkeypatch.setattr(app_module, "_graphql",
                        lambda q, v: {"users": [{"id": "kept"}, {"id": "admin"}]})
    page = admin.get("/admin/accounts", environ_base=LOCAL).data.decode()
    assert "kept@example.org" in page and "gone@example.org" not in page
    assert app_module.get_account("gone") is None


def test_accounts_kept_when_lldap_unreachable(app_module, admin):
    _make_account(app_module, "kept")
    page = admin.get("/admin/accounts", environ_base=LOCAL).data.decode()
    assert "kept@example.org" in page
    assert "alert--warn" in page
