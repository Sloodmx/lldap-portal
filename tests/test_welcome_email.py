from conftest import LOCAL, ORIGIN
from test_public_pages import _form
from email import message_from_string


def test_send_welcome_email_includes_service_links(app_module, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))

    from portal.mail import send_welcome_email
    send_welcome_email(
        "alice@example.org",
        "alice",
        [
            {"label": "Jellyfin", "url": "https://jellyfin.example.org"},
            {"label": "BookOrbit", "url": "https://books.example.org"},
        ],
    )

    assert len(sent) == 1
    to, raw = sent[0]
    assert to == "alice@example.org"
    msg = message_from_string(raw)
    parts = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg.walk() if not p.is_multipart()}
    plain = parts["text/plain"]
    html = parts["text/html"]

    assert "alice" in plain
    assert "Jellyfin: https://jellyfin.example.org" in plain
    assert "BookOrbit: https://books.example.org" in plain
    assert 'href="https://jellyfin.example.org"' in html
    assert "Open Jellyfin" in html
    assert 'href="https://books.example.org"' in html
    assert "Open BookOrbit" in html


def test_send_welcome_email_falls_back_to_login_url(app_module, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))

    from portal.mail import send_welcome_email
    send_welcome_email("bob@example.org", "bob", [], login_url="https://auth.example.org")

    assert len(sent) == 1
    _, raw = sent[0]
    msg = message_from_string(raw)
    parts = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg.walk() if not p.is_multipart()}
    assert "https://auth.example.org" in parts["text/plain"]
    assert 'href="https://auth.example.org"' in parts["text/html"]
    assert "Sign in" in parts["text/html"]


def test_send_welcome_email_skips_when_no_links(app_module, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))

    from portal.mail import send_welcome_email
    send_welcome_email("carol@example.org", "carol", [], login_url="")

    assert sent == []


def _sign_up(app_module, client, monkeypatch):
    """Complete a signup and return the recipients of the emails sent once it is done."""
    from portal import tasks
    monkeypatch.setattr(tasks, "spawn", lambda fn, *args: fn(*args) or True)
    monkeypatch.setattr(app_module, "ldap_user_exists", lambda value: False)
    monkeypatch.setattr(app_module, "_new_code", lambda: "123456")
    monkeypatch.setattr(app_module, "create_account_from_signup", lambda s, ip="-": "ok")
    app_module.update_settings({"login_url": "https://auth.example.org"})
    _, code = app_module.create_invite(["media"], 1, 7, "Test")
    client.post(f"/invite/{code}", data=_form(), headers=ORIGIN)
    app_module.test_sent_mail.clear()
    assert client.post("/verify", data={"code": "123456"}, headers=ORIGIN).status_code == 200
    return [to for to, _ in app_module.test_sent_mail]


def test_welcome_email_is_sent_after_signup(app_module, client, monkeypatch):
    assert _sign_up(app_module, client, monkeypatch) == [_form()["email"]]


def test_welcome_email_can_be_disabled(app_module, admin, monkeypatch):
    r = admin.post("/admin/settings", data={"welcome_email_present": "1"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert app_module.WELCOME_EMAIL is False
    assert _sign_up(app_module, admin, monkeypatch) == []
