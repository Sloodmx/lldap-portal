def test_password_reset_disabled_by_default_returns_404(app_module, client):
    app_module.update_settings({"password_reset_enabled": False, "login_url": ""})
    assert client.get("/password-reset").status_code == 404
    assert client.get("/reset/not-a-valid-token").status_code == 404
    assert client.get("/").status_code == 404


def test_root_redirects_to_login_url_when_reset_disabled(app_module, client):
    app_module.update_settings({
        "password_reset_enabled": False,
        "login_url": "https://auth.example.org",
    })
    r = client.get("/")
    assert r.status_code == 302
    assert r.headers["Location"] == "https://auth.example.org"
