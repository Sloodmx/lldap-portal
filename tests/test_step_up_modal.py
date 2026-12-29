import re

from conftest import ADMIN_PASSWORD

LOCAL = {"REMOTE_ADDR": "127.0.0.1"}
ORIGIN = {"Origin": "http://localhost"}


def _login_admin(client):
    r = client.post(
        "/admin/login",
        data={"username": "boss", "password": ADMIN_PASSWORD},
        headers=ORIGIN,
        environ_base=LOCAL,
    )
    assert r.status_code == 302


def test_step_up_data_initial_uses_saved_settings_after_wrong_password(app_module, client):
    app_module.update_settings({"app_url": "https://old.example.org"})
    _login_admin(client)

    r = client.post(
        "/admin/settings",
        data={
            "app_url": "https://new.example.org",
            "admin_current_password": "wrong-password",
            "settings_tab": "network",
        },
        headers=ORIGIN,
        environ_base=LOCAL,
    )
    assert r.status_code == 400
    body = r.get_data(as_text=True)

    # Submitted value is preserved in `value`, while `data-initial` stays on
    # the persisted setting so the step-up modal still reopens on retry.
    m = re.search(r'<input[^>]*id="app_url"[^>]*>', body)
    assert m is not None
    tag = m.group(0)
    assert 'value="https://new.example.org"' in tag
    assert 'data-initial="https://old.example.org"' in tag


def test_step_up_no_js_fallback_field_present(app_module, client):
    _login_admin(client)
    r = client.get("/admin/settings", environ_base=LOCAL)
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "data-step-up-fallback" in body
    assert 'id="admin_current_password"' in body
    assert 'name="admin_current_password"' in body
