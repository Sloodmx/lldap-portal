import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_password_reset_disabled_by_default_returns_404(app_module, client):
    app_module.update_settings({"password_reset_enabled": False, "login_url": ""})
    pub = {"REMOTE_ADDR": "203.0.113.10"}
    assert client.get("/password-reset", environ_base=pub).status_code == 404
    assert client.get("/reset/not-a-valid-token", environ_base=pub).status_code == 404
    assert client.get("/", environ_base=pub).status_code == 404


def test_root_redirects_to_login_url_when_reset_disabled(app_module, client):
    app_module.update_settings({
        "password_reset_enabled": False,
        "login_url": "https://auth.example.org",
    })
    r = client.get("/", environ_base={"REMOTE_ADDR": "203.0.113.10"})
    assert r.status_code == 302
    assert r.headers["Location"] == "https://auth.example.org"


def test_existing_settings_without_key_keeps_password_reset_enabled(app_module):
    import json
    from portal import settings as conf

    assert conf.ENV_DEFAULTS["password_reset_enabled"] is False
    assert conf.ENV_DEFAULTS["notify_password_change"] is True

    raw = json.loads(open(conf.SETTINGS_PATH, encoding="utf-8").read())
    raw.pop("password_reset_enabled", None)
    with open(conf.SETTINGS_PATH, "w", encoding="utf-8") as f:
        json.dump(raw, f)

    loaded = conf.load_settings()
    assert loaded["password_reset_enabled"] is True
    assert loaded["notify_password_change"] is True

    raw["password_reset_enabled"] = False
    with open(conf.SETTINGS_PATH, "w", encoding="utf-8") as f:
        json.dump(raw, f)

    loaded_off = conf.load_settings()
    assert loaded_off["password_reset_enabled"] is False


@pytest.mark.parametrize("bind_user, expected", [("resetsvc", "True"), ("", "False")])
def test_environment_only_install_follows_reset_bind_user(tmp_path, bind_user, expected):
    env = {**os.environ, "DATA_DIR": str(tmp_path), "RESET_BIND_USER": bind_user}
    for key in ("SETTINGS_PATH", "AUDIT_LOG_PATH", "INVITES_PATH", "ACCOUNTS_PATH"):
        env.pop(key, None)
    out = subprocess.run(
        [sys.executable, "-c",
         "import app; from portal import settings; print(settings.PASSWORD_RESET_ENABLED)"],
        cwd=ROOT, env=env, capture_output=True, text=True, check=True)
    assert out.stdout.strip().splitlines()[-1] == expected
