from conftest import LOCAL, ORIGIN


def test_no_background_by_default(client):
    r = client.get("/theme.css")
    assert b"--page-bg-image" not in r.data


def test_background_in_theme_and_csp(client, app_module):
    app_module.update_settings({"background_url": "https://media.example.org/Branding/Splashscreen"})
    css = client.get("/theme.css").data
    assert b'--page-bg-image:url("https://media.example.org/Branding/Splashscreen")' in css
    r = client.get("/password-reset")
    assert "https://media.example.org" in r.headers["Content-Security-Policy"]


def test_background_url_rejects_bad_values(admin):
    for bad in ("javascript:alert(1)", 'https://x.org/a.png");}body{color:red', "https://x.org/a b.png"):
        r = admin.post("/admin/settings", data={"background_url": bad}, environ_base=LOCAL, headers=ORIGIN)
        assert r.status_code == 400, bad
