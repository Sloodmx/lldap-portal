import ipaddress

from conftest import LOCAL, ORIGIN, ADMIN_PASSWORD


def client_ip(portal, headers, remote="10.0.0.5"):
    with portal.app.test_request_context("/", headers=headers, environ_base={"REMOTE_ADDR": remote}):
        return portal.get_client_ip()


def test_forged_cf_header_is_ignored(app_module):
    assert client_ip(app_module, {"CF-Connecting-IP": "127.0.0.1",
                                  "X-Forwarded-For": "203.0.113.9"}) == "203.0.113.9"


def test_cf_header_trusted_from_cloudflare_edge(app_module):
    assert client_ip(app_module, {"CF-Connecting-IP": "198.51.100.7",
                                  "X-Forwarded-For": "198.51.100.7, 172.64.1.1"}) == "198.51.100.7"


def test_untrusted_remote_ignores_headers(app_module):
    assert client_ip(app_module, {"X-Forwarded-For": "127.0.0.1"}, remote="203.0.113.1") == "203.0.113.1"


def test_admin_hidden_from_forged_header(client):
    r = client.get("/admin", headers={"CF-Connecting-IP": "127.0.0.1", "X-Forwarded-For": "203.0.113.9"},
                   environ_base={"REMOTE_ADDR": "10.0.0.5"})
    assert r.status_code == 404


def test_admin_post_requires_origin(admin):
    assert admin.post("/admin/invites/purge", environ_base=LOCAL).status_code == 403


def test_endpoint_change_requires_secret(admin, app_module):
    r = admin.post("/admin/settings", data={"smtp_host": "evil.example"}, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400 and app_module.SMTP_HOST == "mail.example.org"
    r = admin.post("/admin/settings", data={"smtp_host": "evil.example", "smtp_pass": "new"},
                   environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302 and app_module.SMTP_HOST == "evil.example"


def test_admin_password_change_needs_current(admin):
    data = {"admin_new_password": "New-pass-456", "admin_confirm_password": "New-pass-456"}
    assert admin.post("/admin/settings", data=data, environ_base=LOCAL, headers=ORIGIN).status_code == 400
    data["admin_current_password"] = ADMIN_PASSWORD
    assert admin.post("/admin/settings", data=data, environ_base=LOCAL, headers=ORIGIN).status_code == 302


def test_logo_url_scheme(admin):
    r = admin.post("/admin/settings", data={"logo_url": "javascript:alert(1)"}, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400


def test_info_param_not_reflected(admin):
    r = admin.get("/admin/settings?info=<b>pwned</b>", environ_base=LOCAL)
    assert b"pwned" not in r.data


def test_reset_refused_for_privileged_groups(app_module):
    assert not app_module._reset_group_allowed(["cn=lldap_admin,ou=groups,dc=x"])
    assert not app_module._reset_group_allowed(["cn=lldap_password_manager,ou=groups,dc=x"])
    assert app_module._reset_group_allowed(["cn=media,ou=groups,dc=x"])
    assert app_module._is_service_account("reset-svc")


def test_new_reset_link_invalidates_old(app_module):
    first = app_module.create_reset_token("uid=a", "a", "a@example.org")
    second = app_module.create_reset_token("uid=a", "a", "a@example.org")
    assert not app_module.is_reset_token_valid(first)
    assert app_module.is_reset_token_valid(second)


def test_admin_pages_allow_only_own_scripts(admin):
    csp = admin.get("/admin", environ_base=LOCAL).headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    public = admin.get("/password-reset").headers["Content-Security-Policy"]
    assert "script-src 'self'" in public and "unsafe-inline" not in public
