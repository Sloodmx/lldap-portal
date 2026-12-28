from conftest import LOCAL


def test_root_redirects_lan_http_to_admin(client):
    r = client.get("/", environ_base=LOCAL)
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/admin")


def test_root_redirects_https_to_password_reset(client):
    r = client.get(
        "/",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/password-reset")


def test_root_redirects_public_http_to_password_reset(client):
    r = client.get("/", environ_base={"REMOTE_ADDR": "203.0.113.10"})
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/password-reset")
