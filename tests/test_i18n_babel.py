from email import message_from_string
import smtplib

from flask_babel import force_locale


def test_ui_renders_french_when_configured(app_module, admin):
    app_module.update_settings({"default_lang": "fr"})
    try:
        r = admin.get("/admin", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r.status_code == 200
        body = r.data.decode()
        assert '<html lang="fr">' in body
        assert "Invitations" in body and "Configuration" in body and "Se déconnecter" in body
    finally:
        app_module.update_settings({"default_lang": "en"})


def test_email_renders_french_outside_request_context(app_module, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({"default_lang": "fr"})
    try:
        from portal.mail import send_welcome_email
        send_welcome_email(
            "alice@example.org",
            "alice",
            [{"label": "Jellyfin", "url": "https://jellyfin.example.org"}],
        )
        assert len(sent) == 1
        msg = message_from_string(sent[0][1])
        subject = str(msg["Subject"])
        parts = {
            p.get_content_type(): p.get_payload(decode=True).decode("utf-8")
            for p in msg.walk()
            if not p.is_multipart()
        }
        assert "Ton compte est pr" in subject or "=?utf-8?" in subject.lower()
        assert "Ton compte" in parts["text/plain"]
        assert '<html lang="fr">' in parts["text/html"]
    finally:
        app_module.update_settings({"default_lang": "en"})


def test_audit_smtp_error_stays_english_with_force_locale(app_module):
    app_module.update_settings({"default_lang": "fr"})
    try:
        from portal.mail import _smtp_error_detail
        err = smtplib.SMTPAuthenticationError(535, b"Bad credentials")
        with app_module.app.app_context():
            fr_detail = _smtp_error_detail(err)
            with force_locale("en"):
                en_detail = _smtp_error_detail(err)
        assert "Identifiants refusés" in fr_detail
        assert "Credentials refused" in en_detail
    finally:
        app_module.update_settings({"default_lang": "en"})
