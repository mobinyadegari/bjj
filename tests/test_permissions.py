from conftest import auth as H, login, make_member

from app.deps import ALL_KEYS, DEFAULT_ADMIN_KEYS


def _admin(client, root):
    adm = make_member(client, root, name="ادمین دو", email="a2@test.com", pw="adminpw1", role="admin")
    return adm, login(client, "a2@test.com", "adminpw1")[0]


def _grant(client, token, uid, keys):
    return client.patch(f"/api/users/{uid}", headers=H(token), json={"adminPermissions": keys})


def test_serialized_defaults_and_super_only_editing(client, admin):
    root = admin[0]
    m = make_member(client, root)
    adm, token = _admin(client, root)
    assert m["adminPermissions"] == []
    assert adm["adminPermissions"] == DEFAULT_ADMIN_KEYS
    assert _grant(client, token, adm["id"], ALL_KEYS).status_code == 403
    r = _grant(client, root, adm["id"], ["canGivePoints", "bogus", "canGivePoints"])
    assert r.status_code == 200 and r.json()["adminPermissions"] == ["canGivePoints"]
    assert _grant(client, root, adm["id"], []).json()["adminPermissions"] == DEFAULT_ADMIN_KEYS
    assert _grant(client, root, admin[1], []).json()["adminPermissions"] == ALL_KEYS


def test_each_key_gates_its_actions(client, admin):
    root = admin[0]
    m = make_member(client, root)
    adm, token = _admin(client, root)
    u = f"/api/users/{m['id']}"
    msg = {"data": {"id": "m1", "type": "note", "createdAt": "2026-01-01T00:00:00", "expiresAt": "2030-01-01T00:00:00"}}
    actions = {
        "canAddUser": lambda: client.post("/api/users", headers=H(token), json={"fullName": "تازه وارد", "password": "abcdef"}),
        "canToggleActive": lambda: client.patch(u, headers=H(token), json={"isActive": True}),
        "canPostContent": lambda: client.put("/api/content/messages/m1", headers=H(token), json=msg),
        "canManageBelts": lambda: client.patch(u, headers=H(token), json={"beltKey": "blue"}),
        "canAwardItems": lambda: client.post(f"{u}/awards", headers=H(token), json={"title": "طلا"}),
        "canGivePoints": lambda: client.post(f"{u}/points", headers=H(token), json={"amount": 1}),
        "canManageUsers": lambda: client.post(f"{u}/password", headers=H(token), json={"newPassword": "newpass1"}),
    }
    for key, act in actions.items():
        others = [k for k in ALL_KEYS if k != key]
        _grant(client, root, adm["id"], others)
        assert act().status_code == 403, key
        _grant(client, root, adm["id"], [key])
        assert act().status_code < 300, key


def test_grants_never_reach_staff_or_super_only_content(client, admin):
    root, root_id = admin
    adm, token = _admin(client, root)
    _grant(client, root, adm["id"], ALL_KEYS)
    for uid in (root_id, adm["id"]):
        assert client.post(f"/api/users/{uid}/points", headers=H(token), json={"amount": 1}).status_code == 403
    assert client.delete(f"/api/users/{root_id}", headers=H(token)).status_code == 403
    assert client.put("/api/content/branches/b1", headers=H(token), json={"data": {"name": "x"}}).status_code == 403
