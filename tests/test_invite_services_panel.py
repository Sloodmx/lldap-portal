"""Tests for the invite side panel and optional Learn more URL on service links."""

from flask import render_template

from portal import routes_admin, routes_public, storage

G_MEDIA = "11111111-1111-1111-1111-111111111111"
LOCAL = {"REMOTE_ADDR": "127.0.0.1"}
ORIGIN = {"Origin": "http://localhost"}


def test_group_link_info_url_validation_and_persistence(app_module, admin, monkeypatch):
    fake_groups = [{"id": 10, "name": "media", "uuid": G_MEDIA}]
    monkeypatch.setattr(routes_admin, "lldap_list_groups", lambda include_reserved=False: fake_groups)
    monkeypatch.setattr(routes_admin, "lldap_list_users", lambda: [])

    # Reject non-https info_url
    bad = admin.post(f"/admin/groups/{G_MEDIA}", data={
        "label": "Media",
        "link_label": ["Immich"],
        "link_url": ["https://immich.internal.example.org"],
        "link_info_url": ["http://immich.app"],
    }, environ_base=LOCAL, headers=ORIGIN)
    assert bad.status_code == 400

    # Accept valid https info_url and keep second link without info_url clean
    ok = admin.post(f"/admin/groups/{G_MEDIA}", data={
        "label": "Media",
        "link_label": ["Immich", "Docs"],
        "link_url": ["https://immich.internal.example.org", "https://docs.internal.example.org"],
        "link_info_url": ["https://immich.app", ""],
    }, environ_base=LOCAL, headers=ORIGIN)
    assert ok.status_code == 302

    meta = storage.get_group_meta(G_MEDIA)
    assert meta["links"] == [
        {"label": "Immich", "url": "https://immich.internal.example.org", "info_url": "https://immich.app"},
        {"label": "Docs", "url": "https://docs.internal.example.org"},
    ]


def test_invite_form_and_verify_show_side_panel_without_leaking_service_url(app_module, monkeypatch):
    storage.set_group_meta(G_MEDIA, "Media", [
        {"label": "Immich", "url": "https://immich.internal.example.org", "info_url": "https://immich.app"},
        {"label": "Docs", "url": "https://docs.internal.example.org"},
    ])
    _inv_id, code = storage.create_invite([G_MEDIA], 1, 7, "Friends")

    client = app_module.app.test_client()
    resp = client.get(f"/invite/{code}", environ_base=LOCAL)
    assert resp.status_code == 200
    html = resp.data.decode()
    assert "Included services" in html
    assert "Immich" in html
    assert "Docs" in html
    assert "https://immich.app" in html
    assert "Learn more" in html
    # Private service URLs must never appear before verification
    assert "immich.internal.example.org" not in html
    assert "docs.internal.example.org" not in html

    # Verify step keeps side panel visible and still hides private URLs
    with app_module.app.test_request_context("/verify"):
        verify_html = routes_public._verify_page({
            "email": "alice@example.org",
            "apps": [G_MEDIA],
            "invite_code": code,
            "last_sent": 0,
        }).get_data(as_text=True)
    assert "Included services" in verify_html
    assert "Immich" in verify_html
    assert "https://immich.app" in verify_html
    assert "immich.internal.example.org" not in verify_html
    assert "docs.internal.example.org" not in verify_html

    # Done step hides side panel and shows actual Open buttons
    links = routes_public._service_links([G_MEDIA])
    with app_module.app.test_request_context("/verify"):
        done_html = render_template(
            "invite.html",
            app_name="Portal",
            state="done",
            username="alice",
            service_links=links,
            service_items=routes_public._service_preview([G_MEDIA]),
            login_url="",
            lang="en",
        )
    assert "svc-side" not in done_html
    assert "Open Immich" in done_html
    assert "https://immich.internal.example.org" in done_html
