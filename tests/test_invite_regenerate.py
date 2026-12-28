import re

from conftest import LOCAL, ORIGIN


def test_regenerate_invite_replaces_code_and_preserves_metadata(app_module, admin):
    inv_id, old_code = app_module.create_invite(["media"], uses=3, days=7, name="Alice")

    r = admin.get("/admin", environ_base=LOCAL)
    body = r.get_data(as_text=True)
    assert "Purpose" in body
    assert "Groups" in body
    assert f"/admin/invites/{inv_id}/regenerate" in body

    r = admin.post(f"/admin/invites/{inv_id}/regenerate",
                   headers=ORIGIN, environ_base=LOCAL, follow_redirects=True)
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    m = re.search(r"/invite/([A-Za-z0-9]{10})", body)
    assert m is not None
    new_code = m.group(1)
    assert new_code != old_code

    # Refreshing /admin must not show the one-shot link again.
    r2 = admin.get("/admin", environ_base=LOCAL)
    assert new_code not in r2.get_data(as_text=True)

    assert app_module.find_invite_by_code(old_code) is None
    inv = app_module.find_invite_by_code(new_code)
    assert inv is not None
    assert inv["id"] == inv_id
    assert inv["name"] == "Alice"
    assert inv["uses_left"] == 3
    assert inv["apps"] == ["media"]


def test_regenerate_revoked_invite_rejected(app_module, admin):
    inv_id, _ = app_module.create_invite(["media"], uses=1, days=7, name="Old")
    assert app_module.revoke_invite(inv_id) is True

    r = admin.post(f"/admin/invites/{inv_id}/regenerate",
                   headers=ORIGIN, environ_base=LOCAL)
    assert r.status_code == 409


def test_links_groups_column_truncates_with_tooltip(app_module, admin):
    app_module.create_invite(["alpha", "beta", "gamma", "delta"], uses=1, days=7, name="Many")
    r = admin.get("/admin", environ_base=LOCAL)
    body = r.get_data(as_text=True)
    assert 'title="alpha, beta, gamma, delta">+2</span>' in body


def test_revoke_all_invites(app_module, admin):
    _, code_a = app_module.create_invite(["media"], uses=1, days=7, name="A")
    _, code_b = app_module.create_invite(["media"], uses=2, days=7, name="B")

    r = admin.post("/admin/invites/revoke-all", headers=ORIGIN, environ_base=LOCAL)
    assert r.status_code == 302
    assert app_module.find_invite_by_code(code_a) is None
    assert app_module.find_invite_by_code(code_b) is None
    assert all(inv["status"] == "Revoked" for inv in app_module.list_invites())
