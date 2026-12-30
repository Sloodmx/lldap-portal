from conftest import ADMIN_PASSWORD, LOCAL, ORIGIN

PUBLIC = {"REMOTE_ADDR": "203.0.113.9"}
# What the portal sees when the request comes through a reverse proxy it does not know.
UNKNOWN_PROXY = {"X-Forwarded-For": "203.0.113.9"}


def _save(admin, **data):
    return admin.post("/admin/settings", data={"admin_public_present": "1", **data},
                      environ_base=LOCAL, headers=ORIGIN)


def test_admin_is_local_only_by_default(app_module, client):
    assert app_module.ENV_DEFAULTS["admin_public"] is False
    assert client.get("/admin", environ_base=PUBLIC).status_code == 404
    assert client.get("/admin", environ_base=LOCAL).status_code == 200


def test_opening_admin_requires_the_password(app_module, admin):
    assert _save(admin, admin_public="1").status_code == 400
    assert app_module.load_settings()["admin_public"] is False
    r = _save(admin, admin_public="1", admin_current_password=ADMIN_PASSWORD)
    assert r.status_code == 302
    assert app_module.load_settings()["admin_public"] is True


def test_open_admin_answers_everyone_but_still_needs_a_login(app_module, client):
    app_module.update_settings({"admin_public": True})
    r = client.get("/admin", environ_base=PUBLIC)
    assert r.status_code == 200 and b'name="password"' in r.data
    assert client.get("/admin", environ_base=LOCAL, headers=UNKNOWN_PROXY).status_code == 200
    r = client.get("/admin/accounts", environ_base=PUBLIC)
    assert r.status_code == 302 and r.headers["Location"].endswith("/admin")


def test_closing_admin_again_applies_at_once(app_module, client):
    app_module.update_settings({"admin_public": True})
    app_module.update_settings({"admin_public": False})
    assert client.get("/admin", environ_base=PUBLIC).status_code == 404


def test_first_setup_never_opens_to_everyone(app_module, client):
    app_module.update_settings({"admin_public": True, "admin_password_hash": ""})
    assert client.get("/admin", environ_base=PUBLIC).status_code == 404
    r = client.post("/admin/setup", data={"username": "evil", "password": "Valid-pass-1",
                                          "confirm": "Valid-pass-1"},
                    environ_base=PUBLIC, headers=ORIGIN)
    assert r.status_code == 404
    assert client.get("/admin", environ_base=LOCAL).status_code == 200


def test_home_page_does_not_send_visitors_to_admin(app_module, client):
    app_module.update_settings({"admin_public": True})
    assert "/admin" not in client.get("/", environ_base=PUBLIC).headers.get("Location", "")


def test_saving_other_settings_keeps_the_choice(app_module, admin):
    app_module.update_settings({"admin_public": True})
    r = admin.post("/admin/settings", data={"app_name": "New"}, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert app_module.load_settings()["admin_public"] is True
