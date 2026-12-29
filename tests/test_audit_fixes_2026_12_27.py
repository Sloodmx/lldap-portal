"""Regression tests for the full audit fixes (27 December 2026)."""
import io
import json
import os
import re
from pathlib import Path

import pytest
from werkzeug.datastructures import MultiDict

from conftest import ADMIN_PASSWORD, LOCAL, ORIGIN


class _FakeCtx(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _signup_form(**over):
    data = {"username": "newuser", "email": "new@example.org",
            "password": "Valid-pass-1", "confirm": "Valid-pass-1"}
    data.update(over)
    return data


# --- H1/H2: URL validation and step-up guards -------------------------------

def test_app_url_change_requires_current_password_even_from_empty(admin, app_module):
    old = app_module.APP_URL
    for value in ("https://evil.com\\@auth.example.org",
                  "https://auth.example.org/other-path",
                  "https://new.example.org"):
        r = admin.post("/admin/settings", data={"app_url": value},
                       environ_base=LOCAL, headers=ORIGIN)
        assert r.status_code == 400
        assert app_module.APP_URL == old
    r = admin.post("/admin/settings",
                   data={"app_url": "https://new.example.org",
                         "admin_current_password": ADMIN_PASSWORD},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert app_module.APP_URL == "https://new.example.org"


def test_empty_to_set_app_url_also_requires_current_password(admin, app_module):
    app_module.update_settings({"app_url": ""})
    r = admin.post("/admin/settings", data={"app_url": "https://new.example.org"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400 and app_module.APP_URL == ""
    r = admin.post("/admin/settings",
                   data={"app_url": "https://new.example.org",
                         "admin_current_password": ADMIN_PASSWORD},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302 and app_module.APP_URL == "https://new.example.org"


def test_invalid_urls_return_400_and_never_corrupt_settings(admin, app_module):
    old_ldap = app_module.get_settings()["lldap_url"]
    for field, value in (
            ("lldap_url", "ldap://lldap:notaport"),
            ("app_url", "https://[::1"),
            ("logo_url", "https://[::1"),
            ("service_url", "http://plain.example.org"),
            ("lldap_public_url", "javascript:alert(1)"),
            ("login_url", "javascript:alert(1)"),
            ("app_url", "https://evil.com\\@auth.example.org")):
        r = admin.post("/admin/settings", data={field: value},
                       environ_base=LOCAL, headers=ORIGIN)
        assert r.status_code == 400, (field, value)
    assert app_module.get_settings()["lldap_url"] == old_ldap
    assert json.load(open(app_module.SETTINGS_PATH, encoding="utf-8"))["lldap_url"] == old_ldap


def test_apply_settings_ignores_malformed_ldap_url(app_module):
    cfg = dict(app_module.get_settings())
    cfg["lldap_url"] = "ldap://lldap:notaport"
    try:
        app_module._apply_settings(cfg)  # must not raise
        assert app_module.LDAP_HOST is None
    finally:
        app_module._apply_settings(app_module.get_settings())
        app_module.update_settings({"lldap_url": app_module.get_settings()["lldap_url"]})


def test_settings_update_rolls_back_memory_when_save_fails(app_module, monkeypatch):
    old_name = app_module.APP_NAME
    def boom(path, text):
        raise OSError("disk full")
    monkeypatch.setattr(app_module, "atomic_write_text", boom)
    with pytest.raises(app_module.DataDirError):
        app_module.update_settings({"app_name": "Broken"})
    assert app_module.APP_NAME == old_name
    assert app_module.get_settings()["app_name"] == old_name


# --- M17: unreadable/invalid settings files ---------------------------------

@pytest.mark.parametrize("content", ["null", "{}", '{"admin_password_hash": null}',
                                     '{"smtp_port": "not-an-int"}'])
def test_invalid_settings_file_keeps_setup_closed(client, app_module, content):
    with open(app_module.SETTINGS_PATH, "w", encoding="utf-8") as f:
        f.write(content)
    cfg = app_module.load_settings()
    app_module._apply_settings(cfg)
    assert app_module.SETTINGS_UNREADABLE is True
    assert client.get("/admin", environ_base=LOCAL).status_code == 503
    r = client.post("/admin/setup", data={"username": "mallory",
                                          "password": "Taken-over-1",
                                          "confirm": "Taken-over-1"},
                    environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 503


# --- M2/M3: corrupt JSON storage --------------------------------------------

def test_corrupt_invites_json_returns_controlled_error(client, app_module):
    with open(app_module.INVITES_PATH, "w", encoding="utf-8") as f:
        f.write("{broken")
    r = client.get("/invite/abcdefghij", environ_base=LOCAL)
    assert r.status_code == 500
    assert "Service temporarily unavailable" in r.data.decode()
    with open(app_module.INVITES_PATH, encoding="utf-8") as f:
        assert f.read() == "{broken"


def test_corrupt_accounts_json_is_not_silently_overwritten(app_module):
    with open(app_module.ACCOUNTS_PATH, "w", encoding="utf-8") as f:
        f.write('{"not": "a list"}')
    with pytest.raises(app_module.DataDirError):
        app_module.list_accounts()
    with pytest.raises(app_module.DataDirError):
        app_module.record_account({"username": "bob", "email": "b@example.org",
                                   "invite_id": "x", "apps": []}, "1.2.3.4")
    with open(app_module.ACCOUNTS_PATH, encoding="utf-8") as f:
        assert f.read() == '{"not": "a list"}'


# --- M4: resend quota / code lifecycle --------------------------------------

def _start_signup(app_module, client, monkeypatch, send=None):
    monkeypatch.setattr(app_module, "ldap_user_exists", lambda value: False)
    monkeypatch.setattr(app_module, "send_code_email",
                        send or (lambda *a, **k: None))
    _, code = app_module.create_invite(["media"], 1, 7, "test")
    r = client.post(f"/invite/{code}", data=_signup_form(), headers=ORIGIN,
                    environ_base={"REMOTE_ADDR": "203.0.113.20"})
    assert r.status_code == 200
    return code


def test_resend_cooldown_does_not_consume_address_quota(app_module, client, monkeypatch):
    _start_signup(app_module, client, monkeypatch)
    key = app_module._hash("new@example.org")
    assert len(app_module._addr_sends.get(key, [])) == 1
    for _ in range(2):
        r = client.post("/verify/resend", headers=ORIGIN,
                        environ_base={"REMOTE_ADDR": "203.0.113.20"})
        assert r.status_code == 429
    assert len(app_module._addr_sends.get(key, [])) == 1


def test_resend_mail_failure_keeps_old_code_and_refunds_quota(app_module, client, monkeypatch):
    _start_signup(app_module, client, monkeypatch)
    key = app_module._hash("new@example.org")
    signup = next(iter(app_module._signups.values()))
    old_hash = signup["code_hash"]
    signup["last_sent"] -= 61
    def boom(*a, **k):
        raise RuntimeError("smtp down")
    monkeypatch.setattr(app_module, "send_code_email", boom)
    r = client.post("/verify/resend", headers=ORIGIN,
                    environ_base={"REMOTE_ADDR": "203.0.113.20"})
    assert r.status_code == 502
    assert len(app_module._addr_sends.get(key, [])) == 1
    assert next(iter(app_module._signups.values()))["code_hash"] == old_hash


def test_failed_initial_mail_refunds_quotas(app_module, client, monkeypatch):
    monkeypatch.setattr(app_module, "ldap_user_exists", lambda value: False)
    def boom(*a, **k):
        raise RuntimeError("smtp down")
    monkeypatch.setattr(app_module, "send_code_email", boom)
    _, code = app_module.create_invite(["media"], 1, 7, "test")
    r = client.post(f"/invite/{code}", data=_signup_form(), headers=ORIGIN,
                    environ_base={"REMOTE_ADDR": "203.0.113.21"})
    assert r.status_code == 502
    key = app_module._hash("new@example.org")
    assert app_module._addr_sends.get(key, []) == []
    inv = app_module.find_invite_by_code(code)
    assert inv is not None and inv.get("codes_sent", 0) == 0


def test_invite_with_many_uses_can_send_more_than_twenty_codes(app_module):
    inv_id, _ = app_module.create_invite(["media"], 100, 7, "big")
    for _ in range(25):
        assert app_module.reserve_code_send(inv_id) is True
    inv = app_module._read_invites()[0]
    assert inv["codes_sent"] == 25


# --- M5/M13/H3: reset flow hardening ----------------------------------------

def test_reset_problem_requires_smtp(app_module):
    app_module.update_settings({"smtp_host": ""})
    assert app_module.reset_problem() == "SMTP not configured"


def test_reset_mail_failure_keeps_old_link_and_releases_cooldown(app_module, monkeypatch):
    old = app_module.create_reset_token("uid=alice,ou=people", "alice", "alice@example.org")
    user = {"dn": "uid=alice,ou=people", "uid": "alice", "mail": "alice@example.org",
            "groups": ["cn=media,ou=groups,dc=example,dc=org"], "uuid": "u1"}
    monkeypatch.setattr(app_module, "find_user", lambda query: user)
    def boom(*a, **k):
        raise RuntimeError("smtp down")
    monkeypatch.setattr(app_module, "send_reset_email", boom)
    app_module._process_reset("alice", "203.0.113.9")
    assert app_module.is_reset_token_valid(old)
    assert app_module.reserve_reset_slot("alice") == 0


def test_reset_consumption_rechecks_account_and_consumes_invalid_token(client, app_module, monkeypatch):
    token = app_module.create_reset_token("uid=alice,ou=people", "alice", "alice@example.org")
    monkeypatch.setattr(app_module, "validate_reset_account", lambda entry: (False, "missing"))
    monkeypatch.setattr(app_module, "set_ldap_password",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not set")))
    r = client.post(f"/reset/{token}",
                    data={"password": "Brand-new-1!", "confirm": "Brand-new-1!"},
                    headers=ORIGIN)
    assert r.status_code == 410
    assert not app_module.is_reset_token_valid(token)


def test_validate_reset_account_rejects_privileged_recreated_and_missing(app_module, monkeypatch):
    entry = {"uid": "alice", "mail": "alice@example.org", "uuid": "u1", "dn": "uid=alice"}
    monkeypatch.setattr(app_module, "find_user", lambda q: None)
    assert app_module.validate_reset_account(entry)[0] is False
    base = {"dn": "uid=alice,ou=people", "uid": "alice", "mail": "alice@example.org",
            "groups": ["cn=media,ou=groups,dc=example,dc=org"], "uuid": "u1"}
    monkeypatch.setattr(app_module, "find_user", lambda q: {**base, "uuid": "u2"})
    assert app_module.validate_reset_account(dict(entry))[0] is False
    monkeypatch.setattr(app_module, "find_user",
                        lambda q: {**base, "groups": ["cn=lldap_admin,ou=groups,dc=x"]})
    assert app_module.validate_reset_account(dict(entry))[0] is False


def test_sync_accounts_forgets_reset_tokens(app_module, monkeypatch):
    inv_id, _ = app_module.create_invite(["media"], 1, 7, "x")
    app_module.record_account({"username": "marco", "email": "marco@example.org",
                               "invite_id": inv_id, "apps": ["media"]}, "203.0.113.4")
    token = app_module.create_reset_token("uid=marco,ou=people", "marco", "marco@example.org")
    monkeypatch.setattr(app_module, "_graphql", lambda q, v: {"users": [{"id": "someone"}]})
    assert app_module.sync_accounts(force=True) == 1
    assert not app_module.is_reset_token_valid(token)
    assert app_module.get_account("marco") is None


def test_reset_group_check_fails_closed_and_parses_dn_escapes(app_module):
    assert app_module._reset_group_allowed(None) is False
    assert app_module._cn("cn=foo\\,bar,ou=groups,dc=example,dc=org") == "foo,bar"


def test_notification_thread_failure_does_not_misreport_password_change(
        client, app_module, monkeypatch):
    monkeypatch.setattr(app_module, "set_ldap_password", lambda *a, **k: None)
    monkeypatch.setattr(app_module, "validate_reset_account", lambda entry: (True, ""))
    import portal.tasks as tasks_module
    monkeypatch.setattr(tasks_module, "spawn", lambda *a, **k: False)
    token = app_module.create_reset_token("uid=bob,ou=people", "bob", "bob@example.org")
    r = client.post(f"/reset/{token}",
                    data={"password": "Brand-new-1!", "confirm": "Brand-new-1!"},
                    headers=ORIGIN)
    assert r.status_code == 200
    assert not app_module.is_reset_token_valid(token)


# --- M16/M18/M19/M20/M21: admin security ------------------------------------

def test_new_role_keys_are_never_reused(app_module):
    form = MultiDict({"role_label": "Media", "role_group": "media"})
    first, err1 = app_module._roles_from_form(form)
    second, err2 = app_module._roles_from_form(form)
    assert err1 is None and err2 is None
    assert first[0]["key"] != second[0]["key"]


@pytest.mark.parametrize("group", ["01", "001", "²", "１", "lldap_admin", "2"])
def test_reserved_or_ambiguous_numeric_groups_are_refused(admin, app_module, group):
    form = MultiDict({"role_label": "Sneaky", "role_group": group})
    r = admin.post("/admin/settings", data=form, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400


def test_remove_access_uses_stored_group_ids(admin, app_module, monkeypatch):
    uid = "00000000-0000-0000-0000-000000000001"
    app_module.record_account({"username": "marco", "email": "marco@example.org",
                               "invite_id": "x", "apps": ["media"], "group_ids": [5]},
                              "203.0.113.4")
    calls = []
    def fake_graphql(query, variables):
        calls.append((query, variables))
        if "uuid displayName email" in query:
            return {"users": [{"id": "marco", "uuid": uid, "groups": [
                {"id": 5, "displayName": "old"}, {"id": 7, "displayName": "media"},
                {"id": 9, "displayName": "other"}]}]}
        if "user(userId" in query:
            return {"user": {"id": "marco", "groups": [
                {"id": 5, "displayName": "old"}, {"id": 7, "displayName": "media"},
                {"id": 9, "displayName": "other"}]}}
        if "groups {" in query:
            return {"groups": [{"id": 7, "displayName": "media"}]}
        return {}
    monkeypatch.setattr(app_module, "_graphql", fake_graphql)
    r = admin.post(f"/admin/accounts/{uid}/remove-access",
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    removed = {v["g"] for q, v in calls if "removeUserFromGroup" in q}
    assert removed == {5, 7}
    assert app_module.get_account("marco")["state"] == "access_removed"


def test_trusted_proxies_change_requires_current_password_and_rejects_any(admin, app_module):
    old = app_module.get_settings()["trusted_proxies"]
    r = admin.post("/admin/settings", data={"trusted_proxies": "10.0.0.0/8"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400
    assert app_module.get_settings()["trusted_proxies"] == old
    r = admin.post("/admin/settings",
                   data={"trusted_proxies": "0.0.0.0/0",
                         "admin_current_password": ADMIN_PASSWORD},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400
    r = admin.post("/admin/settings",
                   data={"trusted_proxies": "10.0.0.0/8",
                         "admin_current_password": ADMIN_PASSWORD},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    assert app_module.get_settings()["trusted_proxies"] == "10.0.0.0/8"


def test_step_up_failures_count_toward_global_lockout(admin, app_module):
    app_module._ADMIN_FAILS.clear()
    r = admin.post("/admin/settings", data={"admin_new_password": "New-pass-456",
                                            "admin_confirm_password": "New-pass-456"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400
    assert len(app_module._ADMIN_FAILS) == 1


# --- M6/M10/M22/M23/M25: headers, cookies, Turnstile, networking ------------

def test_no_referrer_hsts_and_secure_cookie(app_module, client, admin):
    r = client.get("/password-reset", environ_base=LOCAL)
    assert r.headers["Referrer-Policy"] == "strict-origin"
    assert "Strict-Transport-Security" in r.headers
    r = client.post("/admin/login",
                    data={"username": "boss", "password": ADMIN_PASSWORD},
                    base_url="https://auth.example.org",
                    headers={"Origin": "https://auth.example.org"}, environ_base=LOCAL)
    assert r.status_code == 302
    assert "Secure" in r.headers.get("Set-Cookie", "")


def test_turnstile_requires_hostname_dict_and_matching_action(app_module, monkeypatch):
    app_module.update_settings({"turnstile_site_key": "1x00000000000000000000AA",
                                "turnstile_secret_key": "secret"})
    app_module._turnstile_seen.clear()
    payloads = []
    def fake_urlopen(req, timeout=None):
        return _FakeCtx(json.dumps(payloads.pop(0)).encode())
    monkeypatch.setattr(app_module.urllib.request, "urlopen", fake_urlopen)

    def check(payload, action=None):
        payloads.append(payload)
        with app_module.app.test_request_context(
                "/invite/x", method="POST",
                data={"cf-turnstile-response": "tok"}):
            return app_module.turnstile_ok("203.0.113.5", action=action)

    assert check({"success": True}) is False
    assert check({"success": True, "hostname": "evil.example"}) is False
    assert check([]) is False
    assert check({"success": True, "hostname": "auth.example.org", "action": "invite"},
                 action="password_reset") is False
    assert check({"success": True, "hostname": "auth.example.org", "action": "invite"},
                 action="invite") is True


def test_turnstile_disabled_without_public_url(app_module):
    app_module.update_settings({"turnstile_site_key": "1x00000000000000000000AA",
                                "turnstile_secret_key": "secret", "app_url": ""})
    assert app_module.turnstile_enabled() is False


def test_origin_check_includes_scheme(app_module):
    with app_module.app.test_request_context(
            "/admin/invites/purge", method="POST", base_url="https://auth.example.org",
            headers={"Origin": "http://auth.example.org"}):
        assert app_module._origin_ok() is False
    with app_module.app.test_request_context(
            "/admin/invites/purge", method="POST", base_url="https://auth.example.org",
            headers={"Origin": "https://auth.example.org"}):
        assert app_module._origin_ok() is True


def test_ipv4_mapped_ipv6_is_normalized(app_module, client):
    with app_module.app.test_request_context(
            "/", headers={"X-Forwarded-For": "203.0.113.9"},
            environ_base={"REMOTE_ADDR": "::ffff:10.0.0.5"}):
        assert app_module.get_client_ip() == "203.0.113.9"
    r = client.get("/admin", environ_base={"REMOTE_ADDR": "::ffff:127.0.0.1"})
    assert r.status_code == 200


def test_graphql_redirect_handler_refuses_cross_origin(app_module):
    from portal.directory import _SameOriginRedirectHandler, _origin
    assert _origin("http://example.org") == ("http", "example.org", 80)
    assert _origin("https://example.org") == ("https", "example.org", 443)
    handler = _SameOriginRedirectHandler()
    req = type("R", (), {"full_url": "https://lldap.example.org/api/graphql"})()
    assert handler.redirect_request(req, None, 302, "Found", {},
                                    "https://evil.example/steal") is None


# --- Misc UI/mail/audit/password fixes --------------------------------------

def test_code_email_from_falls_back_to_smtp_user(app_module):
    app_module.update_settings({"smtp_from": "", "smtp_user": "bot@example.org"})
    app_module.test_sent_mail.clear()
    app_module.send_code_email("user@example.org", "user", "123456")
    assert len(app_module.test_sent_mail) == 1
    message = app_module.test_sent_mail[0][1]
    from_line = [line for line in message.splitlines() if line.lower().startswith("from:")][0]
    assert "<bot@example.org>" in from_line


def test_password_policy_rejects_space_as_special_character(app_module):
    assert app_module.password_policy_problem("Password12 ") is not None
    assert app_module.password_policy_problem("Password12!") is None


def test_failed_settings_validation_does_not_show_unsaved_secret(admin, app_module):
    app_module.update_settings({"smtp_pass": ""})
    r = admin.post("/admin/settings",
                   data={"smtp_pass": "new-secret", "logo_url": "javascript:bad"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400
    page = r.data.decode()
    assert "new-secret" not in page
    assert not re.search(r'id="smtp_pass"[^>]*placeholder="Leave empty', page)
    assert app_module.SMTP_PASS == ""


def test_settings_page_has_novalidate_and_no_literal_name(admin):
    page = admin.get("/admin/settings", environ_base=LOCAL).data.decode()
    assert "novalidate" in page
    assert "Shown as “Open {name}”" not in page
    assert "Open e.g. Media library" in page


def test_css_hidden_attribute_rule_exists():
    css = (Path(__file__).resolve().parents[1] / "static" / "css" / "app.css").read_text()
    assert "[hidden]" in css


def test_audit_pagination_and_invalid_ip_not_linked(app_module, admin):
    for _ in range(55):
        app_module.audit("test_event", "ok", "203.0.113.7")
    app_module.audit("account_sync", "removed", "-")
    page = admin.get("/admin/audit?limit=50", environ_base=LOCAL).data.decode()
    assert "offset=50" in page
    assert "limit=50" in page
    r = admin.get("/admin/audit?limit=50&offset=50", environ_base=LOCAL)
    assert r.status_code == 200
    page = admin.get("/admin/audit?q=account_sync", environ_base=LOCAL).data.decode()
    assert "?ip=-" not in page and "ip=-&" not in page


def test_large_settings_form_is_accepted(admin, app_module):
    assert app_module.app.config["MAX_CONTENT_LENGTH"] >= 64 * 1024
    roles = []
    for i in range(20):
        roles.append(("role_label", f"Rôle numéro {i} éàü"))
        roles.append(("role_group", f"groupe-{i}"))
    form = [
        ("settings_tab", "roles"),
        ("mail_code_body", "é" * 2000),
        ("mail_reset_body", "é" * 2000),
        *roles,
    ]
    data = MultiDict(form)
    r = admin.post("/admin/settings", data=data, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302


def test_admin_login_error_is_translated(client, app_module):
    app_module.update_settings({"default_lang": "fr"})
    r = client.post("/admin/login", data={"username": "boss", "password": "wrong"},
                    headers=ORIGIN, environ_base=LOCAL)
    assert "mot de passe incorrect" in r.data.decode()
