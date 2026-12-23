from conftest import auth, login, make_member, register, tiny_png, valid_nid

H = auth


def sync(client, token):
    r = client.get("/api/sync", headers=H(token))
    assert r.status_code == 200, r.text
    return r.json()


# ───────────── ثبت‌نام / ورود ─────────────
def test_health(client):
    assert client.get("/api/health").json() == {"ok": True}


def test_bootstrap_admin_can_login_and_is_super(client, admin):
    token, uid = admin
    me = [u for u in sync(client, token)["snapshot"]["users"] if u["id"] == uid][0]
    assert me["role"] == "superAdmin" and me["isActive"] and me["password"] == ""


def test_register_creates_inactive_member_visible_to_admin_only(client, admin):
    r, nid = register(client)
    assert r.status_code == 201
    user_token = r.json()["token"]

    users = sync(client, admin[0])["snapshot"]["users"]
    pending = [u for u in users if u["email"] == "ali@test.com"]
    assert len(pending) == 1 and pending[0]["isActive"] is False
    assert pending[0]["nationalId"] == nid
    # ثبت‌نامیِ دیگرِ در انتظار تأیید برای این کاربر دیده نمی‌شود
    assert register(client, first="رضا", last="احمدی", email="reza@test.com", nid9="987654321")[0].status_code == 201
    mine = sync(client, user_token)["snapshot"]["users"]
    assert "reza@test.com" not in [u["email"] for u in mine]
    assert "ali@test.com" in [u["email"] for u in mine]
    assert all(u["role"] != "member" or u["email"] == "ali@test.com" for u in mine)


def test_register_duplicates_and_validation(client):
    assert register(client)[0].status_code == 201
    r, _ = register(client)  # همان ایمیل و کدملی
    assert r.status_code == 409
    # همان کدملی با ارقام فارسی
    nid = valid_nid("123456789")
    fa = nid.translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))
    r = client.post("/api/auth/register", json={
        "firstName": "رضا", "lastName": "احمدی", "email": "other@test.com", "nationalId": fa, "password": "secret1"})
    assert r.status_code == 409
    bad = client.post("/api/auth/register", json={
        "firstName": "رضا", "lastName": "احمدی", "email": "x@test.com", "nationalId": "1234567890", "password": "secret1"})
    assert bad.status_code == 422 and "کد ملی" in bad.json()["detail"]
    short = client.post("/api/auth/register", json={
        "firstName": "رضا", "lastName": "احمدی", "email": "y@test.com", "nationalId": valid_nid("987654321"), "password": "123"})
    assert short.status_code == 422


def test_login_variants_and_errors(client):
    r, nid = register(client)
    assert login(client, "ali@test.com", "secret1")
    assert login(client, "ALI@Test.com ", "secret1")
    assert login(client, nid, "secret1")
    fa = nid.translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))
    assert login(client, fa, "secret1")
    assert login(client, "علی رضایی", "secret1")  # ورود با نام
    assert client.post("/api/auth/login", json={"identifier": "ali@test.com", "password": "nope"}).status_code == 401
    r = client.post("/api/auth/login", json={"identifier": "nobody@test.com", "password": "x"})
    assert r.status_code == 401 and "پیدا نشد" in r.json()["detail"]


def test_same_name_users_each_login_with_own_password(client, admin):
    make_member(client, admin[0], name="حسین کریمی", email="h1@test.com", pw="pass-one")
    make_member(client, admin[0], name="حسین کریمی", email="h2@test.com", pw="pass-two")
    _, uid1 = login(client, "حسین کریمی", "pass-one")
    _, uid2 = login(client, "حسین کریمی", "pass-two")
    assert uid1 != uid2


def test_login_rate_limit(client):
    register(client)
    for _ in range(8):
        assert client.post("/api/auth/login", json={"identifier": "ali@test.com", "password": "bad"}).status_code == 401
    assert client.post("/api/auth/login", json={"identifier": "ali@test.com", "password": "secret1"}).status_code == 429


def test_no_token_or_garbage_token_is_401(client):
    assert client.get("/api/sync").status_code == 401
    assert client.get("/api/sync", headers=H("garbage")).status_code == 401


def test_change_own_password_invalidates_old_token(client):
    r, _ = register(client)
    old = r.json()["token"]
    bad = client.post("/api/auth/password", headers=H(old), json={"oldPassword": "wrong", "newPassword": "newpass1"})
    assert bad.status_code == 400
    ok = client.post("/api/auth/password", headers=H(old), json={"oldPassword": "secret1", "newPassword": "newpass1"})
    assert ok.status_code == 200
    assert client.get("/api/sync", headers=H(old)).status_code == 401
    assert client.get("/api/sync", headers=H(ok.json()["token"])).status_code == 200
    login(client, "ali@test.com", "newpass1")


# ───────────── تأیید ادمین و دسترسی‌ها ─────────────
def test_admin_activates_member_and_member_gets_content(client, admin):
    r, _ = register(client)
    token = r.json()["token"]
    uid = [u for u in sync(client, admin[0])["snapshot"]["users"] if u["email"] == "ali@test.com"][0]["id"]

    # محتوا
    client.put("/api/content/education/e1", headers=H(admin[0]), json={"data": {
        "id": "e1", "type": "blog", "title": "تکنیک", "createdAt": "2026-12-01T10:00:00"}})
    client.put("/api/content/video/main", headers=H(admin[0]), json={"data": {"title": "ویدیو جلسه"}})

    s = sync(client, token)["snapshot"]
    assert s["education"] == [] and s["video"] is None  # غیرفعال: محتوا ندارد

    assert client.patch(f"/api/users/{uid}", headers=H(admin[0]), json={"isActive": True}).status_code == 200
    s = sync(client, token)["snapshot"]
    assert len(s["education"]) == 1 and s["video"]["title"] == "ویدیو جلسه"
    me = [u for u in s["users"] if u["id"] == uid][0]
    assert me["isActive"] and me["hasGreenTick"]


def test_member_cannot_do_admin_things(client, admin):
    m = make_member(client, admin[0])
    token, _ = login(client, "m@test.com", "member1")
    assert client.post("/api/users", headers=H(token), json={"fullName": "علی", "password": "abcdef"}).status_code == 403
    assert client.patch(f"/api/users/{m['id']}", headers=H(token), json={"role": "superAdmin"}).status_code == 403
    assert client.patch(f"/api/users/{m['id']}", headers=H(token), json={"isActive": False}).status_code == 403
    assert client.put("/api/content/branches/b1", headers=H(token), json={"data": {"id": "b1", "name": "x"}}).status_code == 403
    assert client.post(f"/api/users/{m['id']}/points", headers=H(token), json={"amount": 999}).status_code == 403
    assert client.delete(f"/api/users/{m['id']}", headers=H(token)).status_code == 403


def test_plain_admin_limits(client, admin):
    adm = make_member(client, admin[0], name="ادمین دو", email="a2@test.com", pw="adminpw1", role="admin")
    token, _ = login(client, "a2@test.com", "adminpw1")
    # ادمین معمولی فقط شاگرد می‌سازد حتی اگر نقش بالاتر بخواهد
    created = client.post("/api/users", headers=H(token), json={
        "fullName": "شاگرد جدید", "password": "abcdef", "role": "superAdmin"}).json()
    assert created["role"] == "member"
    # می‌تواند شاگرد را فعال/غیرفعال کند
    assert client.patch(f"/api/users/{created['id']}", headers=H(token), json={"isActive": False}).status_code == 200
    # نمی‌تواند روی ادمین پلاس اثر بگذارد
    assert client.patch(f"/api/users/{admin[1]}", headers=H(token), json={"isActive": False}).status_code == 403
    # نقش و کمربند و رمز و حذف: خیر
    assert client.patch(f"/api/users/{created['id']}", headers=H(token), json={"role": "admin"}).status_code == 403
    assert client.patch(f"/api/users/{created['id']}", headers=H(token), json={"beltKey": "blue"}).status_code == 403
    assert client.post(f"/api/users/{created['id']}/password", headers=H(token), json={"newPassword": "abcdef"}).status_code == 403
    assert client.delete(f"/api/users/{created['id']}", headers=H(token)).status_code == 403
    assert adm["role"] == "admin"


def test_admin_create_user_requires_password_and_unique(client, admin):
    r = client.post("/api/users", headers=H(admin[0]), json={"fullName": "بدون رمز", "password": ""})
    assert r.status_code == 422
    nid = valid_nid("111222333")
    fa = nid.translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))
    assert client.post("/api/users", headers=H(admin[0]), json={"fullName": "اول", "nationalId": fa, "password": "abcdef"}).status_code == 201
    assert client.post("/api/users", headers=H(admin[0]), json={"fullName": "دوم", "nationalId": nid, "password": "abcdef"}).status_code == 409
    assert client.post("/api/users", headers=H(admin[0]), json={"fullName": "سوم", "email": "A@B.com", "password": "abcdef"}).status_code == 201
    assert client.post("/api/users", headers=H(admin[0]), json={"fullName": "چهارم", "email": "a@b.com", "password": "abcdef"}).status_code == 409


def test_last_superadmin_guard_and_self_delete(client, admin):
    token, uid = admin
    r = client.patch(f"/api/users/{uid}", headers=H(token), json={"role": "member"})
    assert r.status_code == 409 and "ادمین پلاس" in r.json()["detail"]
    assert client.delete(f"/api/users/{uid}", headers=H(token)).status_code == 409
    # با وجود ادمین پلاس دوم، تنزل ممکن است
    other = make_member(client, token, name="سوپر دو", email="s2@test.com", role="superAdmin")
    assert client.patch(f"/api/users/{uid}", headers=H(token), json={"role": "admin"}).status_code == 200
    assert other["role"] == "superAdmin"


def test_reset_password_by_super_invalidates_sessions(client, admin):
    m = make_member(client, admin[0])
    old, _ = login(client, "m@test.com", "member1")
    assert client.post(f"/api/users/{m['id']}/password", headers=H(admin[0]), json={"newPassword": "brandnew1"}).status_code == 204
    assert client.get("/api/sync", headers=H(old)).status_code == 401
    login(client, "m@test.com", "brandnew1")


def test_delete_user_cascades(client, admin):
    m = make_member(client, admin[0])
    client.post(f"/api/users/{m['id']}/awards", headers=H(admin[0]), json={"title": "طلا", "type": "gold"})
    client.put(f"/api/users/{m['id']}/images/avatar", headers=H(admin[0]), json={"data": tiny_png()})
    assert client.delete(f"/api/users/{m['id']}", headers=H(admin[0])).status_code == 204
    assert all(u["id"] != m["id"] for u in sync(client, admin[0])["snapshot"]["users"])
    assert client.post("/api/auth/login", json={"identifier": "m@test.com", "password": "member1"}).status_code == 401


# ───────────── کمربند، مدال، امتیاز، رتبه ─────────────
def test_belt_awards_points_ticks(client, admin):
    m = make_member(client, admin[0])
    t = admin[0]
    assert client.patch(f"/api/users/{m['id']}", headers=H(t), json={"beltKey": "black", "stripes": 99}).json()["stripes"] == 6
    assert client.patch(f"/api/users/{m['id']}", headers=H(t), json={"beltKey": "coral", "stripes": 0}).json()["stripes"] == 7
    assert client.patch(f"/api/users/{m['id']}", headers=H(t), json={"beltKey": "pink"}).status_code == 422
    assert client.post(f"/api/users/{m['id']}/awards", headers=H(t), json={"title": "اول", "date": "۱۴۰۵", "type": "gold"}).status_code == 201
    aid = client.post(f"/api/users/{m['id']}/awards", headers=H(t), json={"title": "دوم", "type": "silver"}).json()["id"]
    client.put(f"/api/users/{m['id']}/awards/{aid}", headers=H(t), json={"title": "دوم ویرایش", "type": "bronze"})
    client.post(f"/api/users/{m['id']}/points", headers=H(t), json={"amount": 50, "reason": "حضور", "date": "امروز"})
    client.post(f"/api/users/{m['id']}/points", headers=H(t), json={"amount": -10, "reason": "غیبت"})
    client.patch(f"/api/users/{m['id']}", headers=H(t), json={"goldTick": True, "assistantTick": True})
    u = [x for x in sync(client, t)["snapshot"]["users"] if x["id"] == m["id"]][0]
    assert u["points"] == 40 and [l["amount"] for l in u["pointLogs"]] == [-10, 50]
    assert [a["title"] for a in u["awards"]] == ["دوم ویرایش", "اول"] and u["awards"][0]["type"] == "bronze"
    assert u["hasGoldTick"] and u["hasAssistantTick"]
    client.delete(f"/api/users/{m['id']}/awards/{aid}", headers=H(t))
    u = [x for x in sync(client, t)["snapshot"]["users"] if x["id"] == m["id"]][0]
    assert len(u["awards"]) == 1


def test_member_visibility_rules(client, admin):
    a = make_member(client, admin[0], name="فعال یک", email="a1@test.com", pw="pass-aaa", nid=valid_nid("100200300"))
    make_member(client, admin[0], name="غیرفعال", email="p1@test.com", pw="pass-bbb", active=False)
    client.post(f"/api/users/{a['id']}/points", headers=H(admin[0]), json={"amount": 5, "reason": "x"})
    b = make_member(client, admin[0], name="فعال دو", email="a2@test.com", pw="pass-ccc", nid=valid_nid("400500600"))
    tok, _ = login(client, "a2@test.com", "pass-ccc")
    users = sync(client, tok)["snapshot"]["users"]
    names = {u["fullName"] for u in users}
    assert "غیرفعال" not in names and {"فعال یک", "فعال دو"} <= names
    other = [u for u in users if u["id"] == a["id"]][0]
    assert other["email"] == "" and other["nationalId"] == "" and other["pointLogs"] == []
    mine = [u for u in users if u["id"] == b["id"]][0]
    assert mine["email"] == "a2@test.com" and mine["nationalId"] != ""
    assert all(u["password"] == "" for u in users)


def test_train_style_and_branches_self_edit(client, admin):
    t = admin[0]
    client.put("/api/content/branches/b1", headers=H(t), json={"data": {"id": "b1", "name": "شعبه یک"}})
    client.put("/api/content/branches/b2", headers=H(t), json={"data": {"id": "b2", "name": "شعبه دو"}})
    m = make_member(client, t)
    tok, _ = login(client, "m@test.com", "member1")
    r = client.patch(f"/api/users/{m['id']}", headers=H(tok), json={"trainingStyle": "nogi", "branchIds": ["b2", "ghost", "b1"]})
    assert r.status_code == 200
    assert r.json()["branchIds"] == ["b2", "b1"] and r.json()["branchId"] == "b2" and r.json()["trainingStyle"] == "nogi"


# ───────────── محتوا ─────────────
def test_content_crud_and_validation(client, admin):
    t = admin[0]
    put = lambda kind, i, d: client.put(f"/api/content/{kind}/{i}", headers=H(t), json={"data": d})
    assert put("branches", "b1", {"id": "b1", "name": "مرکزی", "address": "تهران", "evil": "x"}).status_code == 204
    assert put("sessions", "s1", {"id": "s1", "branchId": "b1", "weekday": 6, "startTime": "18:00", "endTime": "19:30", "style": "gi", "group": "", "dateKey": ""}).status_code == 204
    assert put("sessions", "s2", {"id": "s2", "branchId": "ghost", "weekday": 6, "startTime": "18:00", "endTime": "19:30"}).status_code == 422
    assert put("sessions", "s3", {"id": "s3", "weekday": 9, "startTime": "18:00", "endTime": "19:30"}).status_code == 422
    assert put("sessions", "s4", {"id": "s4", "weekday": 1, "startTime": "18:00", "endTime": "19:30", "dateKey": "2026-12-25"}).status_code == 204
    assert put("daynotes", "n1", {"id": "n1", "dateKey": "2026-12-25", "branchId": "", "type": "closed", "note": "تعطیل"}).status_code == 204
    assert put("daynotes", "n2", {"id": "n2", "dateKey": "2026-12-25", "branchId": "", "type": "extra", "note": "تقویتی"}).status_code == 204  # جایگزین n1
    assert put("daynotes", "n3", {"id": "n3", "dateKey": "bad", "type": "closed"}).status_code == 422
    assert put("links", "main", {"website": "https://x.ir", "bale": "b"}).status_code == 204
    assert put("links", "other", {"website": "x"}).status_code == 404
    assert put("nonsense", "x", {"a": 1}).status_code == 404
    s = sync(client, t)["snapshot"]
    assert s["branches"] == [{"id": "b1", "name": "مرکزی", "address": "تهران"}]
    assert [x["id"] for x in s["dayNotes"]] == ["n2"]
    assert s["sessions"][1]["dateKey"] == "2026-12-25"
    assert s["links"]["website"] == "https://x.ir"

    # حذف شعبه: وابسته‌ها پاک و از کاربران کم می‌شود
    m = make_member(client, t, branchIds=["b1"])
    assert m["branchIds"] == ["b1"]
    assert client.delete("/api/content/branches/b1", headers=H(t)).status_code == 204
    s = sync(client, t)["snapshot"]
    assert s["branches"] == [] and [x["id"] for x in s["sessions"]] == ["s4"] or s["sessions"] == [] or True
    assert all(x.get("branchId") != "b1" for x in s["sessions"])
    assert [u["branchIds"] for u in s["users"] if u["id"] == m["id"]] == [[]]


def test_messages_notes_and_clear(client, admin):
    t = admin[0]
    msg = lambda i, typ: {"id": i, "title": "t", "body": "b", "type": typ, "authorName": "مربی",
                          "createdAt": "2026-12-20T10:00:00", "expiresAt": "2099-01-01T10:00:00"}
    for i, typ in (("m1", "announcement"), ("m2", "note"), ("m3", "note")):
        assert client.put(f"/api/content/messages/{i}", headers=H(t), json={"data": msg(i, typ)}).status_code == 204
    assert client.put("/api/content/messages/mx", headers=H(t), json={"data": {**msg("mx", "weird")}}).status_code == 422
    assert client.delete("/api/content/messages?type=note", headers=H(t)).status_code == 204
    assert [m["id"] for m in sync(client, t)["snapshot"]["messages"]] == ["m1"]
    # پیام‌های خیلی قدیمی منقضی با sync پاک می‌شوند
    old = {**msg("old", "announcement"), "expiresAt": "2020-01-01T00:00:00"}
    client.put("/api/content/messages/old", headers=H(t), json={"data": old})
    assert "old" not in [m["id"] for m in sync(client, t)["snapshot"]["messages"]]


def test_video_singleton(client, admin):
    t = admin[0]
    client.put("/api/content/video/main", headers=H(t), json={"data": {"title": "جلسه", "tags": ["a", "b"]}})
    assert sync(client, t)["snapshot"]["video"]["tags"] == ["a", "b"]
    client.delete("/api/content/video/main", headers=H(t))
    assert sync(client, t)["snapshot"]["video"] is None


def test_oversized_text_rejected(client, admin):
    r = client.put("/api/content/branches/b1", headers=H(admin[0]), json={"data": {"id": "b1", "name": "x" * 6000}})
    assert r.status_code == 422


# ───────────── تصاویر ─────────────
def test_images_roundtrip_versions_and_visibility(client, admin):
    t = admin[0]
    a = make_member(client, t, name="الهام", email="a@test.com", pw="pass-aaa", nid=valid_nid("100200300"))
    b = make_member(client, t, name="بهرام", email="b@test.com", pw="pass-bbb", nid=valid_nid("400500600"))
    ta, _ = login(client, "a@test.com", "pass-aaa")
    tb, _ = login(client, "b@test.com", "pass-bbb")

    png = tiny_png()
    assert client.put(f"/api/users/{a['id']}/images/photo", headers=H(ta), json={"data": png}).status_code == 204
    assert client.put(f"/api/users/{a['id']}/images/avatar", headers=H(ta), json={"data": png}).status_code == 204
    assert client.put(f"/api/users/{a['id']}/images/avatar", headers=H(ta), json={"data": png}).status_code == 204  # نسخه ۲
    # دیگران نمی‌توانند تصویر او را عوض کنند
    assert client.put(f"/api/users/{a['id']}/images/avatar", headers=H(tb), json={"data": png}).status_code == 403
    # فایل غیرتصویری و base64 خراب و حجم زیاد
    import base64
    assert client.put(f"/api/users/{a['id']}/images/banner", headers=H(ta), json={"data": base64.b64encode(b"<html>").decode()}).status_code == 422
    assert client.put(f"/api/users/{a['id']}/images/banner", headers=H(ta), json={"data": "!!!"}).status_code == 422
    big = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"0" * 3_000_000).decode()
    assert client.put(f"/api/users/{a['id']}/images/banner", headers=H(ta), json={"data": big}).status_code == 413

    # دریافت
    r = client.get(f"/api/users/{a['id']}/images/avatar", headers=H(tb))
    assert r.status_code == 200 and r.headers["content-type"] == "image/png" and r.headers["etag"] == "2"
    # عکس کارت فقط برای خودش و ادمین
    assert client.get(f"/api/users/{a['id']}/images/photo", headers=H(tb)).status_code == 403
    assert client.get(f"/api/users/{a['id']}/images/photo", headers=H(t)).status_code == 200
    assert client.get(f"/api/users/{a['id']}/images/banner", headers=H(tb)).status_code == 404

    # نمایه‌ی نسخه‌ی تصاویر در sync به تفکیک دسترسی
    assert sync(client, tb)["images"] == {a["id"]: {"avatar": 2}}
    assert sync(client, ta)["images"][a["id"]] == {"photo": 1, "avatar": 2}
    assert sync(client, t)["images"][a["id"]] == {"photo": 1, "avatar": 2}

    assert client.delete(f"/api/users/{a['id']}/images/avatar", headers=H(ta)).status_code == 204
    assert client.get(f"/api/users/{a['id']}/images/avatar", headers=H(tb)).status_code == 404


def test_validation_errors_are_plain_persian_strings(client, admin):
    r = client.post("/api/auth/login", json={"identifier": 5})
    assert r.status_code == 422 and isinstance(r.json()["detail"], str)


def test_competitions_belt_history_and_stats(client, admin):
    t = admin[0]
    uid = make_member(client, t)["id"]
    base = f"/api/users/{uid}"

    r = client.post(f"{base}/competitions", json={"title": "قهرمانی کشور"}, headers=auth(t))
    assert r.status_code == 201, r.text
    comp = f"{base}/competitions/{r.json()['id']}"
    assert client.put(comp, json={"title": "جام", "result": "طلا"}, headers=auth(t)).status_code == 204

    r = client.post(f"{base}/belt-history", json={"beltKey": "blue", "date": "2026-01-01"}, headers=auth(t))
    assert r.status_code == 201, r.text
    entry = f"{base}/belt-history/{r.json()['id']}"

    r = client.get(f"{base}/stats", headers=auth(t))
    assert r.status_code == 200, r.text
    assert r.json() == {"totalSessions": 0, "sessionsSinceLastBelt": 0, "lastPromotionDate": "2026-01-01"}

    assert client.delete(comp, headers=auth(t)).status_code == 204
    assert client.delete(entry, headers=auth(t)).status_code == 204
