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


def test_mail_lang_overrides_app_lang_and_invite_overrides_mail_lang(app_module, admin, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({"default_lang": "en", "mail_lang": "fr"})
    try:
        # UI stays English
        r = admin.get("/admin", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r.status_code == 200
        assert '<html lang="en">' in r.data.decode()

        # Email uses mail_lang (French)
        from portal.mail import send_welcome_email
        send_welcome_email(
            "alice@example.org", "alice",
            [{"label": "Jellyfin", "url": "https://jellyfin.example.org"}],
        )
        msg_fr = message_from_string(sent[0][1])
        parts_fr = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg_fr.walk() if not p.is_multipart()}
        assert '<html lang="fr">' in parts_fr["text/html"]

        # Explicit lang override (English) wins over mail_lang (French)
        send_welcome_email(
            "bob@example.org", "bob",
            [{"label": "Jellyfin", "url": "https://jellyfin.example.org"}],
            lang="en",
        )
        msg_en = message_from_string(sent[1][1])
        parts_en = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg_en.walk() if not p.is_multipart()}
        assert '<html lang="en">' in parts_en["text/html"]
        assert "Your" in parts_en["text/plain"]
    finally:
        app_module.update_settings({"default_lang": "en", "mail_lang": ""})


def test_create_invite_stores_lang_override(app_module):
    inv_id, code = app_module.create_invite(["group-1"], 1, 7, name="Guest", lang="fr")
    inv = app_module.find_invite_by_code(code)
    assert inv is not None and inv["id"] == inv_id
    assert inv["lang"] == "fr"


def test_ui_and_email_render_italian_when_configured(app_module, admin, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({"default_lang": "it"})
    try:
        r = admin.get("/admin", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r.status_code == 200
        body = r.data.decode()
        assert '<html lang="it">' in body
        assert "Inviti" in body and "Configurazione" in body and "Esci" in body

        from portal.mail import send_welcome_email
        send_welcome_email(
            "alice@example.org",
            "alice",
            [{"label": "Jellyfin", "url": "https://jellyfin.example.org"}],
        )
        assert len(sent) == 1
        msg = message_from_string(sent[0][1])
        parts = {
            p.get_content_type(): p.get_payload(decode=True).decode("utf-8")
            for p in msg.walk()
            if not p.is_multipart()
        }
        assert '<html lang="it">' in parts["text/html"]
        assert "Il tuo account" in parts["text/plain"]
    finally:
        app_module.update_settings({"default_lang": "en"})


def test_email_placeholders_follow_mail_lang(app_module, admin):
    app_module.update_settings({"default_lang": "en", "mail_lang": "it"})
    try:
        r = admin.get("/admin/settings", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r.status_code == 200
        body = r.data.decode()
        assert '<html lang="en">' in body
        assert 'placeholder="[{app}] Codice di verifica"' in body
        assert 'placeholder="Ciao {name}, ecco il tuo codice di verifica per {app}:"' in body
        assert 'placeholder="[{app}] Il tuo account è pronto"' in body
    finally:
        app_module.update_settings({"default_lang": "en", "mail_lang": ""})


def test_catalogs_cover_every_marked_string(app_module):
    """Strings translated through a variable must be marked with N_ and translated."""
    import os
    from babel.messages.extract import DEFAULT_KEYWORDS, extract_from_dir
    from babel.messages.pofile import read_po
    root = app_module.app.root_path
    ids = set()
    for folder in ("portal", "templates"):
        methods = [("**.py", "python"), ("**.html", "jinja2")]
        for _file, _line, msg, _comments, _ctx in extract_from_dir(
                os.path.join(root, folder), method_map=methods,
                keywords={**DEFAULT_KEYWORDS, "_l": None}):
            ids.add(msg)
    assert {"Settings saved.", "Revoked", "This username or email cannot be used."} <= ids
    for lang in os.listdir(os.path.join(root, "translations")):
        path = os.path.join(root, "translations", lang, "LC_MESSAGES", "messages.po")
        if not os.path.exists(path):
            continue
        with open(path, "rb") as f:
            done = {m.id for m in read_po(f) if m.id and m.string and not m.fuzzy}
        assert not ids - done, (lang, sorted(ids - done))


def test_role_limit_message_is_filled_in(app_module):
    from flask_babel import force_locale, gettext
    from portal.routes_admin import ROLE_ERROR_TOO_MANY
    with app_module.app.app_context():
        assert gettext(ROLE_ERROR_TOO_MANY, n=5) == "5 roles maximum."
        with force_locale("fr"):
            assert gettext(ROLE_ERROR_TOO_MANY, n=5) == "5 rôles au maximum."


def test_settings_page_escapes_ip_placeholder_and_marks_secret(app_module, admin):
    env = {"REMOTE_ADDR": "127.0.0.1"}
    assert "http://&lt;ip&gt;:8080" in admin.get("/admin/settings", environ_base=env).data.decode()
    r = admin.post("/admin/settings", data={"smtp_host": "new.example.org"},
                   headers={"Origin": "http://localhost"}, environ_base=env)
    assert r.status_code == 400 and 'aria-invalid="true"' in r.data.decode()
