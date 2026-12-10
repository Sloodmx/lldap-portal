def test_default_favicon(client):
    r = client.get("/password-reset")
    assert b'href="/static/favicon.svg"' in r.data


def test_custom_favicon_and_csp(client, app_module):
    app_module.update_settings({"favicon_url": "https://cdn.example.org/fav.png"})
    r = client.get("/password-reset")
    assert b'href="https://cdn.example.org/fav.png"' in r.data
    assert b"favicon.ico" not in r.data
    assert "https://cdn.example.org" in r.headers["Content-Security-Policy"]
