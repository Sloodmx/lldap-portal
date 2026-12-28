"""Regression tests for the second December 2026 security audit."""
import json
import logging
import smtplib
import socket
import ssl
import subprocess
import threading

import pytest

from conftest import ADMIN_PASSWORD, LOCAL, ORIGIN

PROXY = {"REMOTE_ADDR": "10.0.0.5"}


# --- secrets and forged entries in the logs --------------------------------

@pytest.mark.parametrize("prefix", ["/reset/", "/invite/"])
def test_rate_limit_log_never_contains_link_secrets(client, app_module, prefix):
    secret = "SuperSecretToken_0123456789abcdef"
    app_module.limiter.enabled = True
    try:
        for _ in range(35):
            r = client.get(prefix + secret, environ_base={"REMOTE_ADDR": "203.0.113.200"})
    finally:
        app_module.limiter.enabled = False
        app_module.limiter.reset()
    assert r.status_code == 429
    with open(app_module.AUDIT_LOG_PATH, encoding="utf-8") as f:
        text = f.read()
    assert "rate_limited" in text and secret not in text


def test_crash_log_never_contains_link_secrets(client, app_module, monkeypatch, caplog):
    def boom(token):
        raise ValueError("boom")
    monkeypatch.setattr(app_module, "peek_reset", boom)
    app_module.app.config["PROPAGATE_EXCEPTIONS"] = False
    with caplog.at_level(logging.ERROR):
        assert client.get("/reset/SuperSecretToken_0123456789abcdef").status_code == 500
    assert "boom" in caplog.text and "SuperSecretToken" not in caplog.text


@pytest.mark.parametrize("sep", ["\u2028", "\u2029", "\x85"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_unicode_line_separators_cannot_forge_audit_entries(app_module, sep, fmt):
    app_module.update_settings({"audit_log_format": fmt})
    forged = "2026-12-22T00:00:00-0500 [AUDIT] [INFO] admin_login result=ok ip=6.6.6.6"
    app_module.audit("rate_limited", "rate_limited", "203.0.113.9", path=f"/x{sep}{forged}{sep}y")
    entries, *_ = app_module.read_audit({}, 50)
    assert entries and not [e for e in entries if e["ip"] == "6.6.6.6"]


# --- rate limiting ---------------------------------------------------------

def test_rate_limit_groups_ipv6_by_64(client, app_module):
    app_module.limiter.enabled = True
    try:
        codes = [client.post("/password-reset", data={"email": ""}, headers=ORIGIN,
                             environ_base={"REMOTE_ADDR": f"2001:db8:1:2::{i:x}"}).status_code
                 for i in range(1, 9)]
        other = client.post("/password-reset", data={"email": ""}, headers=ORIGIN,
                            environ_base={"REMOTE_ADDR": "2001:db8:1:3::1"}).status_code
    finally:
        app_module.limiter.enabled = False
        app_module.limiter.reset()
    assert codes[-1] == 429 and other != 429


# --- email address parsing -------------------------------------------------

@pytest.mark.parametrize("address", [
    "<victim@example.org>", "x<victim@example.org>", "a,b@example.org", "(c)victim@example.org",
    "victim@example.org>", '"a"@example.org', "a@example.org;b", "a:b@example.org", "a@-x.org",
    "a@x..org", ".a@example.org", "a..b@example.org"])
def test_ambiguous_addresses_are_refused(app_module, address):
    assert app_module._signup_problem("newuser", address, "Valid-pass-1", "Valid-pass-1")[0] == "email"


@pytest.mark.parametrize("address", [
    "a@example.org", "first.last+tag@sub.example.co.uk", "o'neil_1@example-host.org", "x@xn--bcher-kva.ch"])
def test_normal_addresses_are_accepted(app_module, address):
    assert app_module._signup_problem("newuser", address, "Valid-pass-1", "Valid-pass-1") is None
    assert smtplib.quoteaddr(address) == f"<{address}>"


# --- directory connection --------------------------------------------------

@pytest.fixture()
def tls_listener(tmp_path):
    pem, key = tmp_path / "server.pem", tmp_path / "server.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", str(key), "-out", str(pem)], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem, key)
    sock = socket.create_server(("127.0.0.1", 0))
    received = []

    def serve():
        while True:
            try:
                raw, _ = sock.accept()
            except OSError:
                return
            try:
                raw.settimeout(3)
                with ctx.wrap_socket(raw, server_side=True) as conn:
                    data = conn.recv(4096)
                    if data:
                        received.append(data)
                    # BindResponse, messageID 1, invalidCredentials
                    conn.sendall(bytes.fromhex("300c02010161070a013104000400"))
            except OSError:
                pass
    threading.Thread(target=serve, daemon=True).start()
    yield sock.getsockname()[1], str(pem), received
    sock.close()


def _try_ldaps(app_module, host, port):
    app_module.update_settings({"lldap_url": f"ldaps://{host}:{port}"})
    with pytest.raises(Exception):
        app_module._ldap_connect()


def test_ldaps_password_not_sent_to_untrusted_server(app_module, tls_listener):
    port, _, received = tls_listener
    _try_ldaps(app_module, "localhost", port)
    assert not any(b"lldap-secret" in d for d in received)


def test_ldaps_custom_ca_is_accepted_and_host_checked(app_module, tls_listener, monkeypatch):
    port, pem, received = tls_listener
    monkeypatch.setenv("LDAP_CA_FILE", pem)
    _try_ldaps(app_module, "127.0.0.1", port)   # certificate is for "localhost"
    assert not any(b"lldap-secret" in d for d in received)
    _try_ldaps(app_module, "localhost", port)
    assert any(b"lldap-secret" in d for d in received)


def test_ldaps_verification_opt_out(app_module, tls_listener, monkeypatch):
    port, _, received = tls_listener
    monkeypatch.setenv("LDAP_TLS_VERIFY", "false")
    _try_ldaps(app_module, "localhost", port)
    assert any(b"lldap-secret" in d for d in received)


# --- admin area ------------------------------------------------------------

@pytest.mark.parametrize("content", ["{broken", "[]", ""])
def test_unreadable_settings_do_not_reopen_setup(client, app_module, content):
    with open(app_module.SETTINGS_PATH, "w", encoding="utf-8") as f:
        f.write(content)
    try:
        app_module._apply_settings(app_module.load_settings())
        r = client.post("/admin/setup", data={"username": "mallory", "password": "Taken-over-1",
                                              "confirm": "Taken-over-1"}, environ_base=LOCAL, headers=ORIGIN)
        assert r.status_code == 503
        assert client.get("/admin", environ_base=LOCAL).status_code == 503
        with open(app_module.SETTINGS_PATH, encoding="utf-8") as f:
            assert f.read() == content
    finally:
        app_module.save_settings(app_module.get_settings())
        app_module.load_settings()


def test_first_setup_still_works(client, app_module):
    app_module.update_settings({"admin_password_hash": ""})
    r = client.post("/admin/setup", data={"username": "boss", "password": "First-pass-1",
                                          "confirm": "First-pass-1"}, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302


def test_unparsable_forwarded_hop_does_not_open_admin(client):
    for value in ("203.0.113.9:4711", "unknown"):
        r = client.get("/admin", headers={"X-Forwarded-For": value}, environ_base=PROXY)
        assert r.status_code == 404


def test_logout_kills_a_copied_cookie(admin, app_module):
    stolen = admin.get_cookie("session").value
    admin.post("/admin/logout", environ_base=LOCAL, headers=ORIGIN)
    thief = app_module.app.test_client()
    thief.set_cookie("session", stolen)
    assert b'action="/admin/login"' in thief.get("/admin", environ_base=LOCAL).data


@pytest.mark.parametrize("field,secure,plain", [
    ("lldap_http_url", "https://lldap.example.org", "http://lldap.example.org"),
    ("lldap_url", "ldaps://lldap.example.org", "ldap://lldap.example.org")])
def test_tls_downgrade_requires_secret(admin, app_module, field, secure, plain):
    app_module.update_settings({field: secure})
    r = admin.post("/admin/settings", data={field: plain}, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400 and app_module.get_settings()[field] == secure


def test_public_url_change_requires_admin_password(admin, app_module):
    data = {"app_url": "https://evil.example"}
    r = admin.post("/admin/settings", data=data, environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 400 and app_module.APP_URL == "https://auth.example.org"
    data["admin_current_password"] = ADMIN_PASSWORD
    assert admin.post("/admin/settings", data=data, environ_base=LOCAL, headers=ORIGIN).status_code == 302


def test_logo_url_cannot_inject_csp(client, app_module):
    app_module.update_settings({"logo_url": "https://x;form-action *"})
    csp = client.get("/password-reset").headers["Content-Security-Policy"]
    assert "form-action *" not in csp
    app_module.update_settings({"logo_url": "https://cdn.example.org:8443/logo.png"})
    csp = client.get("/password-reset").headers["Content-Security-Policy"]
    assert "img-src 'self' https://cdn.example.org:8443;" in csp


# --- password reset --------------------------------------------------------

def test_readonly_directory_accounts_get_no_reset_link(app_module):
    assert not app_module._reset_group_allowed(["cn=lldap_strict_readonly,ou=groups,dc=x"])


def test_unknown_token_is_reported_even_with_a_bad_password(client, app_module):
    r = client.post("/reset/abcdefghijklmnop", data={"password": "x", "confirm": "x"}, headers=ORIGIN)
    assert r.status_code == 410


def test_deleting_an_account_kills_its_reset_links(admin, app_module, monkeypatch):
    uid = "00000000-0000-0000-0000-000000000001"
    app_module.record_account({"username": "marco", "email": "marco@example.org", "invite_id": "x",
                               "apps": []}, "203.0.113.4")
    token = app_module.create_reset_token("uid=marco,ou=people", "marco", "marco@example.org")
    def fake_graphql(q, v):
        if "uuid displayName email" in q:
            return {"users": [{"id": "marco", "uuid": uid, "groups": []}]}
        return {"user": {"id": "marco", "groups": []}}
    monkeypatch.setattr(app_module, "_graphql", fake_graphql)
    admin.post(f"/admin/accounts/{uid}/delete", data={"confirm_username": "marco"},
               environ_base=LOCAL, headers=ORIGIN)
    assert not app_module.is_reset_token_valid(token)


# --- misc ------------------------------------------------------------------

def test_signup_cookie_secure_over_https_without_public_url(app_module):
    app_module.update_settings({"app_url": ""})
    with app_module.app.test_request_context("/", base_url="https://portal.example.org"):
        resp = app_module.app.make_response("")
        app_module._set_signup_cookie(resp, "tok")
    assert "Secure" in resp.headers["Set-Cookie"]


def test_health_check_survives_concurrent_calls(app_module):
    results = []

    def probe():
        for _ in range(150):
            results.append(app_module._data_dir_writable())
    threads = [threading.Thread(target=probe) for _ in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert all(results)


def test_settings_file_stays_valid_json(app_module):
    with open(app_module.SETTINGS_PATH, encoding="utf-8") as f:
        assert isinstance(json.load(f), dict)
