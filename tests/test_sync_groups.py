"""Tests for lazy LLDAP deleted-group sync, pruning, and member notification."""

import json
import os
from unittest.mock import patch

import pytest

import app as portal_app
from portal import directory, storage, stub_groups


G1_UUID = "11111111-1111-1111-1111-111111111111"
G2_UUID = "22222222-2222-2222-2222-222222222222"


@pytest.fixture
def isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(portal_app, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(directory, "_groups_synced_at", 0.0)
    return tmp_path


def test_first_sync_creates_baseline_only(isolated_data_dir):
    groups = [
        {"id": 10, "name": "family", "uuid": G1_UUID},
        {"id": 11, "name": "media", "uuid": G2_UUID},
    ]
    users = [
        {"username": "alice", "email": "alice@example.com", "groups": [(10, "family"), (11, "media")]},
    ]
    storage.set_group_meta(G1_UUID, "Family", [{"label": "Docs", "url": "https://docs.example.com"}])

    with patch.object(directory, "lldap_list_groups", return_value=groups), \
         patch.object(directory, "lldap_list_users", return_value=users), \
         patch("portal.access_notify.queue_user_groups_change") as mock_notify:
        removed = directory.sync_groups(force=True)

    assert removed == 0
    mock_notify.assert_not_called()
    snap = storage.read_groups_snapshot()
    assert set(snap.keys()) == {G1_UUID, G2_UUID}
    assert snap[G1_UUID]["label"] == "Family"
    assert snap[G1_UUID]["members"] == [{"username": "alice", "email": "alice@example.com"}]


def test_deleted_group_prunes_state_and_notifies_live_members(isolated_data_dir):
    # Initial baseline with two groups and two users (bob will be deleted before next sync)
    initial_groups = [
        {"id": 10, "name": "family", "uuid": G1_UUID},
        {"id": 11, "name": "media", "uuid": G2_UUID},
    ]
    initial_users = [
        {"username": "alice", "email": "alice@example.com", "groups": [(10, "family"), (11, "media")]},
        {"username": "bob", "email": "bob@example.com", "groups": [(10, "family")]},
    ]
    storage.set_group_meta(G1_UUID, "Family", [{"label": "Docs", "url": "https://docs.example.com"}])
    storage.set_group_meta(G2_UUID, "Media", [{"label": "Plex", "url": "https://plex.example.com"}])
    sid = stub_groups.save_stub_group(None, "Bundle", "desc", [G1_UUID, G2_UUID], [])

    with patch.object(directory, "lldap_list_groups", return_value=initial_groups), \
         patch.object(directory, "lldap_list_users", return_value=initial_users):
        assert directory.sync_groups(force=True) == 0

    # G1 and bob were deleted in LLDAP while portal was offline
    remaining_groups = [{"id": 11, "name": "media", "uuid": G2_UUID}]
    remaining_users = [
        {"username": "alice", "email": "alice@example.com", "groups": [(11, "media")]},
    ]
    with patch.object(directory, "lldap_list_groups", return_value=remaining_groups), \
         patch.object(directory, "lldap_list_users", return_value=remaining_users), \
         patch("portal.access_notify.queue_user_groups_change") as mock_notify, \
         patch.object(directory, "audit") as mock_audit:
        removed = directory.sync_groups(force=True)

    assert removed == 1
    meta = storage.all_group_meta()
    assert G1_UUID not in meta
    assert G2_UUID in meta
    stub = stub_groups.get_stub_group(sid)
    assert stub["groups"] == [G2_UUID]
    # Only live user alice is notified (deleted user bob is skipped)
    mock_notify.assert_called_once_with("alice", "alice@example.com", [], ["Family"])
    mock_audit.assert_called_once()
    assert mock_audit.call_args[0][:2] == ("group_sync", "removed")


def test_unreachable_lldap_does_not_modify_state(isolated_data_dir):
    storage.set_group_meta(G1_UUID, "Family", [{"label": "Docs", "url": "https://docs.example.com"}])
    storage.write_groups_snapshot({
        G1_UUID: {"name": "family", "label": "Family", "members": [{"username": "alice", "email": "alice@example.com"}]}
    })
    sid = stub_groups.save_stub_group(None, "Bundle", "", [G1_UUID], [])

    with patch.object(directory, "lldap_list_groups", side_effect=RuntimeError("offline")), \
         patch("portal.access_notify.queue_user_groups_change") as mock_notify:
        res = directory.sync_groups(force=True)

    assert res is None
    mock_notify.assert_not_called()
    assert G1_UUID in storage.all_group_meta()
    assert stub_groups.get_stub_group(sid)["groups"] == [G1_UUID]
    assert G1_UUID in storage.read_groups_snapshot()


def test_derived_links_filters_invalid_uuids(isolated_data_dir):
    meta = {
        G1_UUID: {"label": "Family", "links": [{"label": "Docs", "url": "https://docs.example.com"}]},
        G2_UUID: {"label": "Media", "links": [{"label": "Plex", "url": "https://plex.example.com"}]},
    }
    stub = {"groups": [G1_UUID, G2_UUID]}
    links = stub_groups.derived_links_for_stub(stub, meta, valid_uuids={G2_UUID})
    assert links == [{"label": "Plex", "url": "https://plex.example.com"}]


def test_poll_once_runs_both_syncs_when_configured(isolated_data_dir, monkeypatch):
    monkeypatch.setattr(portal_app, "LLDAP_HTTP_URL", "http://lldap.example.com:17170")
    with patch.object(directory, "sync_accounts") as mock_acc, \
         patch.object(directory, "sync_groups") as mock_grp:
        directory._poll_once()
    mock_acc.assert_called_once_with(force=True)
    mock_grp.assert_called_once_with(force=True)

    monkeypatch.setattr(portal_app, "LLDAP_HTTP_URL", "")
    with patch.object(directory, "sync_accounts") as mock_acc, \
         patch.object(directory, "sync_groups") as mock_grp:
        directory._poll_once()
    mock_acc.assert_not_called()
    mock_grp.assert_not_called()


def test_poll_interval_validation_and_clamping(isolated_data_dir):
    from portal import routes_admin, settings

    assert routes_admin.SETTINGS_INT_FIELDS["lldap_poll_interval"] == (1, 86400)
    settings.update_settings({"lldap_poll_interval": 0})
    assert settings.LLDAP_POLL_INTERVAL == 1
    settings.update_settings({"lldap_poll_interval": -10})
    assert settings.LLDAP_POLL_INTERVAL == 1
    settings.update_settings({"lldap_poll_interval": "invalid"})
    assert settings.LLDAP_POLL_INTERVAL == 60
    settings.update_settings({"lldap_poll_interval": 15})
    assert settings.LLDAP_POLL_INTERVAL == 15


def test_admin_settings_rejects_invalid_poll_interval(isolated_data_dir, monkeypatch):
    from portal import routes_admin

    monkeypatch.setattr(routes_admin, "_is_admin", lambda: True)
    client = portal_app.app.test_client()

    for bad in ("0", "-5", "1.5", "abc"):
        resp = client.post(
            "/admin/settings",
            data={"lldap_poll_interval": bad},
            headers={"Origin": "http://localhost"},
        )
        assert resp.status_code == 400, f"expected 400 for {bad!r}, got {resp.status_code}"
        assert b"Invalid numeric value: lldap_poll_interval, must be &gt;= 1 and int." in resp.data
