from conftest import ADMIN_PASSWORD


def test_lan_http_admin_login_cookie_not_secure_when_app_url_is_https(app_module, client):
    app_module.update_settings({"app_url": "https://join.example.org"})

    # Direct plain-HTTP LAN access to /admin must not force Secure, otherwise
    # browsers drop the cookie and loop on /admin/login.
    r = client.post(
        "/admin/login",
        data={"username": "boss", "password": ADMIN_PASSWORD},
        base_url="http://10.0.0.10:5000",
        headers={"Origin": "http://10.0.0.10:5000"},
        environ_base={"REMOTE_ADDR": "10.0.0.20"},
    )
    assert r.status_code == 302
    cookie = r.headers.get("Set-Cookie", "")
    assert "Secure" not in cookie

    # Accessing via the configured public host still forces Secure even if
    # X-Forwarded-Proto was omitted.
    r2 = client.post(
        "/admin/login",
        data={"username": "boss", "password": ADMIN_PASSWORD},
        base_url="http://join.example.org",
        headers={"Origin": "http://join.example.org"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert r2.status_code == 302
    assert "Secure" in r2.headers.get("Set-Cookie", "")
