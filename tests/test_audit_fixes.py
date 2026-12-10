"""Regression tests for the December 2026 security audit fixes."""
import logging

from werkzeug.security import generate_password_hash

PROXY = {"REMOTE_ADDR": "10.0.0.5"}


def test_cf_connecting_ip_never_opens_admin(client, app_module, monkeypatch):
    # A trusted proxy forwards a Cloudflare edge address plus a forged CF-Connecting-IP.
    monkeypatch.setattr(app_module, "_is_trusted_hop",
                        lambda a: str(a) == "10.0.0.5")
    r = client.get("/admin", headers={"X-Forwarded-For": "104.16.0.1",
                                      "CF-Connecting-IP": "127.0.0.1"}, environ_base=PROXY)
    assert r.status_code == 404


def test_admin_login_global_lockout(client, app_module):
    app_module.update_settings({"admin_username": "boss",
                                "admin_password_hash": generate_password_hash("Right-pass-123")})
    from portal import routes_admin
    routes_admin._ADMIN_FAILS.clear()
    app_module.limiter.enabled = False
    hdr = {"Origin": "http://localhost"}
    env = {"REMOTE_ADDR": "127.0.0.1"}
    for _ in range(routes_admin.ADMIN_FAIL_MAX):
        client.post("/admin/login", data={"username": "boss", "password": "nope"},
                    headers=hdr, environ_base=env)
    r = client.post("/admin/login", data={"username": "boss", "password": "Right-pass-123"},
                    headers=hdr, environ_base=env)
    assert r.status_code == 429
    routes_admin._ADMIN_FAILS.clear()


def test_turnstile_token_reused_at_most_once(app_module):
    from portal import turnstile
    turnstile._turnstile_remember("tok", "1.2.3.4")
    assert turnstile._turnstile_seen_ok("tok", "1.2.3.4") is True
    assert turnstile._turnstile_seen_ok("tok", "1.2.3.4") is False


def test_log_records_stay_on_one_line(caplog):
    from portal.auditlog import _OneLineFilter
    rec = logging.LogRecord("app", logging.INFO, __file__, 1, "x %s",
                            ("a\n2026-01-01 [AUDIT] forged",), None)
    _OneLineFilter().filter(rec)
    assert "\n" not in rec.getMessage()
