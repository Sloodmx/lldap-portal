import io
import json

import pytest

from conftest import ORIGIN


@pytest.fixture()
def turnstile(app_module, monkeypatch):
    app_module.update_settings({"turnstile_site_key": "1x00000000000000000000AA",
                                "turnstile_secret_key": "secret"})
    app_module._turnstile_seen.clear()
    calls = []
    used = set()

    def fake_urlopen(req, timeout=None):
        body = dict(p.split("=", 1) for p in req.data.decode().split("&"))
        calls.append(body["response"])
        ok = body["response"] not in used
        used.add(body["response"])
        payload = ({"success": True, "hostname": "auth.example.org"}
                   if ok else {"success": False, "error-codes": ["timeout-or-duplicate"]})
        return io.BytesIO(json.dumps(payload).encode())

    class _Ctx(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(app_module.urllib.request, "urlopen",
                        lambda req, timeout=None: _Ctx(fake_urlopen(req).getvalue()))
    monkeypatch.setattr(app_module, "ldap_user_exists", lambda value: False)
    return calls


def _invite(app_module):
    _, code = app_module.create_invite(["media"], 1, 7, "test")
    return code


def _form(**over):
    data = {"username": "newuser", "email": "new@example.org", "password": "Valid-pass-1",
            "confirm": "Valid-pass-1", "cf-turnstile-response": "tok-1"}
    data.update(over)
    return data


def test_field_error_does_not_use_token(app_module, client, turnstile):
    code = _invite(app_module)
    r = client.post(f"/invite/{code}", data=_form(password="weakpass1", confirm="weakpass1"),
                    headers=ORIGIN, environ_base={"REMOTE_ADDR": "203.0.113.5"})
    assert r.status_code == 400
    assert turnstile == []          # Cloudflare never asked, token still fresh
    r = client.post(f"/invite/{code}", data=_form(), headers=ORIGIN,
                    environ_base={"REMOTE_ADDR": "203.0.113.5"})
    assert r.status_code == 200 and turnstile == ["tok-1"]


def test_same_form_delivered_twice_is_accepted(app_module, client, turnstile):
    code = _invite(app_module)
    env = {"REMOTE_ADDR": "203.0.113.5"}
    with app_module.app.test_request_context(f"/invite/{code}", method="POST", data=_form(),
                                             environ_base=env):
        assert app_module.turnstile_ok("203.0.113.5")
        assert app_module.turnstile_ok("203.0.113.5")      # retry: served from cache
        assert not app_module.turnstile_ok("198.51.100.9")  # other IP: Cloudflare says duplicate
    assert turnstile == ["tok-1", "tok-1"]


def test_validation_messages_are_translated(app_module, client):
    app_module.update_settings({"default_lang": "fr"})
    code = _invite(app_module)
    r = client.post(f"/invite/{code}", data=_form(password="toutpetit1!", confirm="toutpetit1!"),
                    headers=ORIGIN)
    page = r.data.decode()
    assert "au moins une majuscule" in page
    app_module.update_settings({"default_lang": "en"})
    r = client.post(f"/invite/{code}", data=_form(password="nouppercase1!", confirm="nouppercase1!"),
                    headers=ORIGIN)
    assert "at least one uppercase letter" in r.data.decode()
