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
