import os
import time
from email import message_from_string

from portal import access_notify


def test_diff_service_links_detects_add_update_remove():
    old = [
        {"label": "TV", "url": "https://tv.old.example.org"},
        {"label": "Docs", "url": "https://docs.example.org"},
        {"label": "OldApp", "url": "https://old.example.org"},
    ]
    new = [
        {"label": "TV", "url": "https://jellyfin.example.org"},
        {"label": "Wiki", "url": "https://docs.example.org"},
        {"label": "BookOrbit", "url": "https://books.example.org"},
    ]
    diff = access_notify.diff_service_links(old, new)
    assert diff["added"] == [{"label": "BookOrbit", "url": "https://books.example.org"}]
    assert diff["removed"] == [{"label": "OldApp", "url": "https://old.example.org"}]
    assert len(diff["updated"]) == 2
    assert {
        "old_label": "Docs",
        "new_label": "Wiki",
        "old_url": "https://docs.example.org",
        "new_url": "https://docs.example.org",
    } in diff["updated"]
    assert {
        "old_label": "TV",
        "new_label": "TV",
        "old_url": "https://tv.old.example.org",
        "new_url": "https://jellyfin.example.org",
    } in diff["updated"]


def test_queue_coalesces_changes_into_single_email(app_module, monkeypatch):
    access_notify.clear_all()
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    monkeypatch.setattr(access_notify, "lldap_list_users", lambda: [
        {"username": "alice", "email": "alice@example.org", "groups": [(7, "media")]},
    ])
    monkeypatch.setattr(access_notify, "lldap_list_groups", lambda: [
        {"id": 7, "uuid": "11111111-1111-1111-1111-111111111111", "name": "media"},
    ])
    monkeypatch.setattr(access_notify, "all_group_meta", lambda: {
        "11111111-1111-1111-1111-111111111111": {
            "label": "Media",
            "links": [
                {"label": "Jellyfin", "url": "https://jellyfin.example.org"},
                {"label": "BookOrbit", "url": "https://books.example.org"},
            ],
        }
    })
    app_module.update_settings({"notify_access_change": True, "access_change_delay": 3600})
    try:
        access_notify.queue_group_links_change(
            "11111111-1111-1111-1111-111111111111", "Media",
            [], [{"label": "Jellyfin", "url": "https://jellyfin.example.org"}],
        )
        access_notify.queue_group_links_change(
            "11111111-1111-1111-1111-111111111111", "Media",
            [{"label": "Jellyfin", "url": "https://jellyfin.example.org"}],
            [
                {"label": "Jellyfin", "url": "https://jellyfin.example.org"},
                {"label": "BookOrbit", "url": "https://books.example.org"},
            ],
        )
        assert sent == []  # still debounced
        access_notify.flush_all()
        assert len(sent) == 1
        to, raw = sent[0]
        assert to == "alice@example.org"
        msg = message_from_string(raw)
        parts = {
            p.get_content_type(): p.get_payload(decode=True).decode("utf-8")
            for p in msg.walk()
            if not p.is_multipart()
        }
        assert "Jellyfin: https://jellyfin.example.org" in parts["text/plain"]
        assert "BookOrbit: https://books.example.org" in parts["text/plain"]
        assert "Open Jellyfin" in parts["text/html"]
    finally:
        access_notify.clear_all()


def test_net_noop_cancels_pending_email(app_module, monkeypatch):
    access_notify.clear_all()
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({"notify_access_change": True, "access_change_delay": 3600})
    try:
        access_notify.queue_user_groups_change(
            "alice", "alice@example.org", [{"name": "Media", "links": []}], []
        )
        access_notify.queue_user_groups_change(
            "alice", "alice@example.org", [], ["Media"]
        )
        access_notify.flush_all()
        assert sent == []
    finally:
        access_notify.clear_all()


def test_disabled_toggle_skips_notifications(app_module, monkeypatch):
    access_notify.clear_all()
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({"notify_access_change": False, "access_change_delay": 0})
    try:
        access_notify.queue_user_groups_change(
            "alice", "alice@example.org", [{"name": "Media", "links": []}], []
        )
        access_notify.flush_all()
        assert sent == []
    finally:
        app_module.update_settings({"notify_access_change": True, "access_change_delay": 3600})
        access_notify.clear_all()


def test_access_change_email_french(app_module, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({"default_lang": "fr"})
    try:
        from portal.mail import send_access_change_email
        send_access_change_email(
            "alice@example.org",
            "alice",
            {
                "added": [{"label": "BookOrbit", "url": "https://books.example.org"}],
                "updated": [{
                    "old_label": "TV",
                    "new_label": "Jellyfin",
                    "old_url": "https://tv.old.example.org",
                    "new_url": "https://jellyfin.example.org",
                }],
                "removed": [{"label": "OldApp", "url": "https://old.example.org"}],
                "groups_added": [{"name": "Media", "links": []}],
                "groups_removed": ["Legacy"],
            },
            current_links=[{"label": "Jellyfin", "url": "https://jellyfin.example.org"}],
        )
        assert len(sent) == 1
        msg = message_from_string(sent[0][1])
        parts = {
            p.get_content_type(): p.get_payload(decode=True).decode("utf-8")
            for p in msg.walk()
            if not p.is_multipart()
        }
        assert '<html lang="fr">' in parts["text/html"]
        assert "Services ajoutés" in parts["text/plain"]
        assert "Services mis à jour" in parts["text/plain"]
        assert "Services retirés" in parts["text/plain"]
        assert "Nouveaux accès accordés" in parts["text/plain"]
        assert "Accès retirés" in parts["text/plain"]
    finally:
        app_module.update_settings({"default_lang": "en"})


def test_access_change_email_custom_subject_and_body(app_module, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({
        "mail_access_change_subject": "[{app}] Heads up {name}",
        "mail_access_change_body": "Hi {name},\n\nWe updated your {app} access:",
    })
    try:
        from portal.mail import send_access_change_email
        send_access_change_email(
            "alice@example.org",
            "alice",
            {
                "added": [{"label": "BookOrbit", "url": "https://books.example.org"}],
                "removed": [{"label": "OldApp", "url": "https://old.example.org"}],
            },
            current_links=[{"label": "BookOrbit", "url": "https://books.example.org"}],
        )
        assert len(sent) == 1
        msg = message_from_string(sent[0][1])
        assert msg["Subject"] == f"[{app_module.APP_NAME}] Heads up alice"
        parts = {
            p.get_content_type(): p.get_payload(decode=True).decode("utf-8")
            for p in msg.walk()
            if not p.is_multipart()
        }
        assert f"Hi alice,\n\nWe updated your {app_module.APP_NAME} access:" in parts["text/plain"]
        assert "BookOrbit: https://books.example.org" in parts["text/plain"]
        assert f"Hi alice,<br><br>We updated your {app_module.APP_NAME} access:" in parts["text/html"]
        assert "Open BookOrbit" in parts["text/html"]
    finally:
        app_module.update_settings({
            "mail_access_change_subject": "",
            "mail_access_change_body": "",
        })


def test_single_type_uses_own_template_and_combined_uses_general(app_module, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({
        "mail_access_change_subject": "[{app}] Combined for {name}",
        "mail_access_change_body": "Combined intro for {name}",
        "mail_links_added_subject": "[{app}] Added for {name}",
        "mail_links_added_body": "Added intro for {name}",
    })
    try:
        from portal.mail import send_access_change_email
        # Single type -> uses its own template
        send_access_change_email(
            "alice@example.org", "alice",
            {"added": [{"label": "BookOrbit", "url": "https://books.example.org"}]},
        )
        msg1 = message_from_string(sent[0][1])
        assert msg1["Subject"] == f"[{app_module.APP_NAME}] Added for alice"
        plain1 = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg1.walk() if not p.is_multipart()}["text/plain"]
        assert "Added intro for alice" in plain1

        # Multiple types -> uses combined template
        send_access_change_email(
            "alice@example.org", "alice",
            {
                "groups_added": [{"name": "Media", "links": []}],
                "groups_removed": ["Legacy"],
            },
        )
        msg2 = message_from_string(sent[1][1])
        assert msg2["Subject"] == f"[{app_module.APP_NAME}] Combined for alice"
        plain2 = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg2.walk() if not p.is_multipart()}["text/plain"]
        assert "Combined intro for alice" in plain2
    finally:
        app_module.update_settings({
            "mail_access_change_subject": "",
            "mail_access_change_body": "",
            "mail_links_added_subject": "",
            "mail_links_added_body": "",
        })


def test_per_type_toggle_filters_at_send_time(app_module, monkeypatch):
    access_notify.clear_all()
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    app_module.update_settings({
        "notify_access_change": True,
        "notify_groups_added": True,
        "notify_groups_removed": False,
        "access_change_delay": 3600,
    })
    try:
        access_notify.queue_user_groups_change(
            "alice", "alice@example.org",
            [{"name": "Media", "links": []}],
            ["Legacy"],
        )
        access_notify.flush_all()
        assert len(sent) == 1
        msg = message_from_string(sent[0][1])
        # Only groups_added remains, so it uses the single-type default subject
        assert msg["Subject"] == f"[{app_module.APP_NAME}] You were granted new access"
        plain = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg.walk() if not p.is_multipart()}["text/plain"]
        assert "Media" in plain
        assert "Legacy" not in plain

        # Toggle off groups_added too -> nothing sent
        app_module.update_settings({"notify_groups_added": False})
        access_notify.queue_user_groups_change(
            "alice", "alice@example.org",
            [{"name": "Media", "links": []}],
            ["Legacy"],
        )
        access_notify.flush_all()
        assert len(sent) == 1
    finally:
        app_module.update_settings({
            "notify_groups_added": True,
            "notify_groups_removed": True,
        })
        access_notify.clear_all()


def test_queue_collapses_added_then_updated_and_updated_then_removed(app_module, monkeypatch):
    access_notify.clear_all()
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append((to, raw)))
    monkeypatch.setattr(access_notify, "lldap_list_users", lambda: [
        {"username": "alice", "email": "alice@example.org", "groups": [(7, "media")]},
    ])
    monkeypatch.setattr(access_notify, "lldap_list_groups", lambda: [
        {"id": 7, "uuid": "11111111-1111-1111-1111-111111111111", "name": "media"},
    ])
    monkeypatch.setattr(access_notify, "all_group_meta", lambda: {})
    app_module.update_settings({
        "notify_access_change": True,
        "access_change_delay": 3600,
    })
    try:
        # Added A, then updated A -> B => collapses to added B only
        access_notify.queue_group_links_change(
            "11111111-1111-1111-1111-111111111111", "Media",
            [],
            [{"label": "TV", "url": "https://a.example.org"}],
        )
        access_notify.queue_group_links_change(
            "11111111-1111-1111-1111-111111111111", "Media",
            [{"label": "TV", "url": "https://a.example.org"}],
            [{"label": "TV", "url": "https://b.example.org"}],
        )
        access_notify.flush_all()
        assert len(sent) == 1
        msg = message_from_string(sent[0][1])
        assert msg["Subject"] == f"[{app_module.APP_NAME}] New services are available"
        plain = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg.walk() if not p.is_multipart()}["text/plain"]
        assert "https://b.example.org" in plain
        assert "Services updated" not in plain

        # Updated A -> B, then removed B => collapses to removed A only
        access_notify.queue_group_links_change(
            "11111111-1111-1111-1111-111111111111", "Media",
            [{"label": "Docs", "url": "https://old.example.org"}],
            [{"label": "Docs", "url": "https://new.example.org"}],
        )
        access_notify.queue_group_links_change(
            "11111111-1111-1111-1111-111111111111", "Media",
            [{"label": "Docs", "url": "https://new.example.org"}],
            [],
        )
        access_notify.flush_all()
        assert len(sent) == 2
        msg2 = message_from_string(sent[1][1])
        assert msg2["Subject"] == f"[{app_module.APP_NAME}] Some services were removed"
        plain2 = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in msg2.walk() if not p.is_multipart()}["text/plain"]
        assert "https://old.example.org" in plain2
        assert "Services updated" not in plain2
    finally:
        access_notify.clear_all()


def _twenty_members(monkeypatch):
    users = [{"username": f"u{i}", "email": f"u{i}@example.org", "groups": [(7, "media")]}
             for i in range(20)]
    monkeypatch.setattr(access_notify, "lldap_list_users", lambda: users)
    monkeypatch.setattr(access_notify, "lldap_list_groups", lambda: [
        {"id": 7, "uuid": "11111111-1111-1111-1111-111111111111", "name": "media"}])
    monkeypatch.setattr(access_notify, "all_group_meta", lambda: {})


def _queue_link():
    access_notify.queue_group_links_change(
        "11111111-1111-1111-1111-111111111111", "Media",
        [], [{"label": "Jellyfin", "url": "https://jellyfin.example.org"}])


def test_off_by_default(app_module):
    assert app_module.ENV_DEFAULTS["notify_access_change"] is False


def test_zero_delay_reaches_every_member(app_module, monkeypatch):
    access_notify.clear_all()
    sent = []

    def slow_send(to, raw):
        time.sleep(0.02)
        sent.append(to)
    monkeypatch.setattr(app_module, "_smtp_send", slow_send)
    _twenty_members(monkeypatch)
    app_module.update_settings({"notify_access_change": True, "access_change_delay": 0})
    _queue_link()
    deadline = time.monotonic() + 10
    while (access_notify._outbox or access_notify._worker) and time.monotonic() < deadline:
        time.sleep(0.02)
    assert sorted(sent) == sorted(f"u{i}@example.org" for i in range(20))
    assert not os.path.exists(access_notify._store_path())


def test_pending_emails_survive_a_restart(app_module, monkeypatch):
    access_notify.clear_all()
    sent = []
    monkeypatch.setattr(app_module, "_smtp_send", lambda to, raw: sent.append(to))
    _twenty_members(monkeypatch)
    app_module.update_settings({"notify_access_change": True, "access_change_delay": 3600})
    try:
        _queue_link()
        access_notify.queue_user_groups_change("u1", "u1@example.org", [], ["Old"])
        due = access_notify._pending["u1@example.org"]["due"]
        assert os.stat(access_notify._store_path()).st_mode & 0o777 == 0o600
        # Simulate a process restart: memory is gone, the file is still there.
        for entry in access_notify._pending.values():
            entry["timer"].cancel()
        access_notify._pending.clear()
        access_notify.restore()
        entry = access_notify._pending["u1@example.org"]
        assert len(access_notify._pending) == 20
        assert entry["groups_removed"] == {"Old"} and entry["links_added"]
        assert abs(entry["due"] - due) < 5
        access_notify.flush_all()
        assert len(sent) == 20
        assert not os.path.exists(access_notify._store_path())
    finally:
        access_notify.clear_all()


def test_corrupt_pending_file_is_ignored(app_module):
    access_notify.clear_all()
    for content in ("{broken", '[{"email": 1}, "x"]', "{}"):
        with open(access_notify._store_path(), "w", encoding="utf-8") as f:
            f.write(content)
        access_notify.restore()
        assert not access_notify._pending
