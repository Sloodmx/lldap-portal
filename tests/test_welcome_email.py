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
