from conftest import LOCAL


def test_admin_uses_same_origin_referrer_policy(client):
    r = client.get("/admin", environ_base=LOCAL)
    assert r.status_code == 200
    assert r.headers["Referrer-Policy"] == "same-origin"


def test_public_token_routes_keep_strict_origin_referrer_policy(client):
    r = client.get("/password-reset", environ_base=LOCAL)
    assert r.headers["Referrer-Policy"] == "strict-origin"
    r = client.get("/invite/not-a-valid-code", environ_base=LOCAL)
    assert r.headers["Referrer-Policy"] == "strict-origin"
    r = client.get("/reset/not-a-valid-token", environ_base=LOCAL)
    assert r.headers["Referrer-Policy"] == "strict-origin"
