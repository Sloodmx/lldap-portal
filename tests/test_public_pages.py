import re

import pytest

from conftest import ORIGIN


@pytest.fixture()
def signup_env(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "ldap_user_exists", lambda value: False)
    monkeypatch.setattr(app_module, "send_code_email", lambda *a, **k: None)
    _, code = app_module.create_invite(["media"], 1, 7, "test")
    return code


def _form(**over):
    data = {"username": "newuser", "email": "marco@example.org", "password": "Valid-pass-1",
            "confirm": "Valid-pass-1"}
    data.update(over)
    return data


def _input_tag(page, name):
    return re.search(r'<input[^>]*name="%s"[^>]*>' % name, page, re.S).group(0)


def test_error_is_shown_on_the_right_field(app_module, client, signup_env):
    r = client.post(f"/invite/{signup_env}", data=_form(password="nouppercase1!", confirm="nouppercase1!"),
                    headers=ORIGIN)
    page = r.data.decode()
    assert r.status_code == 400
    assert 'aria-invalid="true"' in _input_tag(page, "password")
    assert "autofocus" not in _input_tag(page, "username")
    assert 'id="password-error"' in page and "error-box" not in page


def test_mismatch_points_at_confirmation(app_module, client, signup_env):
    page = client.post(f"/invite/{signup_env}", data=_form(confirm="Other-pass-1"),
                       headers=ORIGIN).data.decode()
    assert 'aria-invalid="true"' in _input_tag(page, "confirm")


def test_rules_listed_and_field_order(app_module, client, signup_env):
    page = client.get(f"/invite/{signup_env}").data.decode()
    assert page.index('name="email"') < page.index('name="password"')
    for rule in ("length", "upper", "digit", "special"):
        assert f'data-rule="{rule}"' in page
    assert '/static/js/forms.js' in page


def test_verify_page_masks_email_and_restart_works(app_module, client, signup_env):
    page = client.post(f"/invite/{signup_env}", data=_form(), headers=ORIGIN).data.decode()
    assert "ma•••@example.org" in page and "marco@example.org" not in page
    assert 'data-countdown="60"' in page or 'data-countdown="59"' in page
    r = client.post("/verify/restart", headers=ORIGIN)
    assert r.status_code == 302 and r.headers["Location"].endswith(f"/invite/{signup_env}")
    assert client.post("/verify", data={"code": "123456"}, headers=ORIGIN).status_code == 410


def test_done_page_links_to_service(app_module, client, signup_env, monkeypatch):
    app_module.update_settings({"service_url": "https://media.example.com", "service_label": "Media"})
    monkeypatch.setattr(app_module, "_new_code", lambda: "123456")
    monkeypatch.setattr(app_module, "create_account_from_signup", lambda s, ip="-": "ok")
    client.post(f"/invite/{signup_env}", data=_form(), headers=ORIGIN)
    page = client.post("/verify", data={"code": "123456"}, headers=ORIGIN).data.decode()
    assert 'href="https://media.example.com"' in page and "newuser" in page


def test_service_url_must_be_http(admin):
    r = admin.post("/admin/settings", data={"service_url": "javascript:alert(1)"},
                   environ_base={"REMOTE_ADDR": "127.0.0.1"}, headers=ORIGIN)
    assert r.status_code == 400


def test_reset_page_names_the_account(app_module, client):
    token = app_module.create_reset_token("uid=alice,ou=people", "alice", "alice@example.org")
    page = client.get(f"/reset/{token}").data.decode()
    assert "<strong>alice</strong>" in page
    assert 'autocomplete="username"' in _input_tag(page, "username") and 'value="alice"' in page
    page = client.post(f"/reset/{token}", data={"password": "Valid-pass-1", "confirm": "nope"},
                       headers=ORIGIN).data.decode()
    assert 'aria-invalid="true"' in _input_tag(page, "confirm")


def test_expired_link_offers_new_request(client):
    page = client.get("/reset/abcdefghijklmnop").data.decode()
    assert 'href="/password-reset"' in page and "jelly-btn" in page


def test_reset_done_mentions_confirmation(app_module, client, monkeypatch):
    monkeypatch.setattr(app_module, "set_ldap_password", lambda *a, **k: None)
    monkeypatch.setattr(app_module, "validate_reset_account", lambda entry: (True, ""))
    app_module.update_settings({"login_url": "https://media.example.com"})
    token = app_module.create_reset_token("uid=bob,ou=people", "bob", "bob@example.org")
    page = client.post(f"/reset/{token}", data={"password": "Valid-pass-1", "confirm": "Valid-pass-1"},
                       headers=ORIGIN).data.decode()
    assert 'href="https://media.example.com"' in page
    assert "confirmation email" in page


def test_opening_an_invite_does_not_query_lldap(app_module, client, monkeypatch):
    calls = []
    monkeypatch.setattr(app_module, "_graphql", lambda q, v: calls.append(q) or {})
    _, code = app_module.create_invite(["11111111-1111-1111-1111-111111111111"], 1, 7, "Test")
    assert client.get(f"/invite/{code}").status_code == 200
    assert calls == []
