def test_create_account_unique_constraint_returns_conflict_without_delete(app_module, monkeypatch):
    inv_id, code = app_module.create_invite(["media"], uses=1, days=7, name="Dup")
    calls = []

    def fake_graphql(query, variables):
        calls.append(query)
        if query == app_module.CREATE_USER:
            raise RuntimeError(
                "GraphQL: Database error: UNIQUE constraint failed: users.lowercase_email"
            )
        raise AssertionError(f"unexpected graphql call: {query}")

    import portal.directory as directory
    monkeypatch.setattr(directory, "_graphql", fake_graphql)
    monkeypatch.setattr(directory, "ldap_user_exists", lambda _u: True)

    signup = {
        "username": "alice",
        "display_name": "alice",
        "email": "alice@example.org",
        "password": "Strong!Password1",
        "invite_id": inv_id,
        "apps": ["media"],
    }
    outcome = app_module.create_account_from_signup(signup, ip="127.0.0.1")
    assert outcome == "conflict"
    assert calls == [app_module.CREATE_USER]
    assert app_module.find_invite_by_code(code) is not None
