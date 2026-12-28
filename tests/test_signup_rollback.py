import pytest


def _signup(app_module):
    inv_id, code = app_module.create_invite(["media"], 1, 7, "Test")
    return code, {"username": "alice", "display_name": "alice", "email": "alice@example.org",
                  "password": "Strong!Password1", "invite_id": inv_id, "apps": ["media"]}


@pytest.mark.parametrize("message", ["UNIQUE constraint failed: users.user_id", "timed out"])
def test_unconfirmed_creation_never_deletes_existing_account(app_module, monkeypatch, message):
    calls = []

    def fake_graphql(query, variables):
        calls.append(query)
        raise RuntimeError(message)

    monkeypatch.setattr(app_module, "_graphql", fake_graphql)
    monkeypatch.setattr(app_module, "ldap_user_exists", lambda value: True)
    code, signup = _signup(app_module)
    # "conflict" is the clearer answer for a duplicate; both must keep the account.
    assert app_module.create_account_from_signup(signup) in ("failed", "conflict")
    assert calls == [app_module.CREATE_USER]
    assert app_module.find_invite_by_code(code) is not None


def test_confirmed_creation_is_still_rolled_back(app_module, monkeypatch):
    calls = []

    def fake_graphql(query, variables):
        calls.append(query)
        return {}

    def fail(*args, **kwargs):
        raise RuntimeError("password refused")

    monkeypatch.setattr(app_module, "_graphql", fake_graphql)
    monkeypatch.setattr(app_module, "set_ldap_password", fail)
    code, signup = _signup(app_module)
    assert app_module.create_account_from_signup(signup) == "failed"
    assert calls == [app_module.CREATE_USER, app_module.DELETE_USER]
    assert app_module.find_invite_by_code(code) is not None
