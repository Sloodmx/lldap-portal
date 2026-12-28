import json
import os
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_DATA = tempfile.mkdtemp(prefix="lldap-portal-test-")
os.environ["DATA_DIR"] = _DATA
os.environ["TRUSTED_PROXIES"] = "10.0.0.5"

import app as portal  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

portal.limiter.enabled = False

LOCAL = {"REMOTE_ADDR": "127.0.0.1"}
ORIGIN = {"Origin": "http://localhost"}
ADMIN_PASSWORD = "Old-pass-123"


@pytest.fixture()
def app_module(monkeypatch):
    for name in os.listdir(_DATA):
        path = os.path.join(_DATA, name)
        if os.path.isfile(path) and name != ".secret_key":
            os.remove(path)
    portal.limiter.enabled = False
    portal._resets.clear()
    portal._signups.clear()
    portal._reset_cooldowns.clear()
    portal._addr_sends.clear()
    portal._addr_fails.clear()
    portal._closed_sessions.clear()
    portal._turnstile_seen.clear()
    portal._ADMIN_FAILS.clear()
    portal._denied_audit.clear()
    portal._health_cache = (0.0, False)
    portal.SETTINGS_UNREADABLE = False
    settings = dict(portal.ENV_DEFAULTS)
    settings.update({
        "admin_username": "boss",
        "admin_password_hash": generate_password_hash(ADMIN_PASSWORD),
        "smtp_host": "mail.example.org", "smtp_pass": "smtp-secret", "smtp_from": "contact@example.org",
        "lldap_url": "ldap://lldap:3890", "lldap_base_dn": "ou=people,dc=example,dc=org",
        "lldap_http_url": "http://lldap:17170", "lldap_admin_password": "lldap-secret",
        "reset_bind_user": "reset-svc", "reset_bind_password": "reset-secret",
        "app_url": "https://auth.example.org",
        "roles": json.dumps([{"label": "Media", "group": "media"}]),
        "session_epoch": 0, "audit_log_format": "text", "notify_password_change": True,
        "password_reset_enabled": True,
    })
    portal.update_settings(settings)
    portal._audit_set_file(portal.AUDIT_LOG_PATH)
    portal._accounts_synced_at = 0.0

    def no_lldap(query, variables):
        raise RuntimeError("LLDAP not available in tests")
    monkeypatch.setattr(portal, "_graphql", no_lldap)
    sent = []
    monkeypatch.setattr(portal, "_smtp_send", lambda to, msg: sent.append((to, msg)))
    portal.test_sent_mail = sent
    return portal


@pytest.fixture()
def client(app_module):
    return app_module.app.test_client()


@pytest.fixture()
def admin(client):
    r = client.post("/admin/login", data={"username": "boss", "password": ADMIN_PASSWORD},
                    environ_base=LOCAL, headers=ORIGIN)
    assert r.status_code == 302
    return client
