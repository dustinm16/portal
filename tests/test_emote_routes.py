"""Custom emotes: who may create, change and delete one, where the file lands, and who may fetch it.

POST /api/emotes, PUT /api/emotes/{id} and DELETE /api/emotes/{id} looked the caller up with db.get_user, a method that
never existed, so they answered 500 for everyone from the release that added emotes (1.1.0) to 1.28.0. The rule they
were written to enforce, and now do: administrators, superadmins and moderators manage emotes; members get 403; a request
with no credential gets 401. The stored file is 0600 in a 0700 folder. GET /static/uploads/emotes/<file> is public by
design (shared community content), GET /api/emotes needs a sign-in.

Run: venv/bin/python -B tests/test_emote_routes.py   (exit code 0 means pass)
"""
import asyncio
import os
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import grant_harness as h  # noqa: E402
from grant_harness import check  # noqa: E402
import exit_guard  # noqa: E402
exit_guard.install(h.failures, "test_emote_routes")

import aiohttp  # noqa: E402
import server  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 20


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def form(name, ctype="image/png", category="Test"):
    f = aiohttp.FormData()
    f.add_field("name", name)
    f.add_field("category", category)
    f.add_field("file", PNG, filename="e.png", content_type=ctype)
    return f


async def main():
    env = await h.boot(names=("member", "mod", "adm", "root"), superadmin=("root",))
    await env.db.set_user_role(env.uid["mod"], "moderator")
    await env.db.set_user_role(env.uid["adm"], "admin")
    anon = aiohttp.ClientSession()
    made = {}
    try:
        old = os.umask(0)
        try:
            async with env.sessions["member"].post(env.base + "/api/emotes", data=form("nopeone")) as r:
                check("a member cannot create an emote (403)", r.status == 403, str(r.status))
            async with anon.post(env.base + "/api/emotes", data=form("nopetwo")) as r:
                check("a request with no credential cannot create one (401)", r.status in (401, 403), str(r.status))
            for who in ("mod", "adm", "root"):
                async with env.sessions[who].post(env.base + "/api/emotes", data=form("emote_" + who)) as r:
                    body = await r.json()
                    check(f"a {who} can create an emote (201, with its url)", r.status == 201 and body.get("url", "").startswith("/static/uploads/emotes/"), f"{r.status} {body}")
                made[who] = body
            async with env.sessions["mod"].post(env.base + "/api/emotes", data=form("emote_mod")) as r:
                check("a second emote with a taken name is refused (409)", r.status == 409, str(r.status))
            async with env.sessions["mod"].post(env.base + "/api/emotes", data=form("fire")) as r:
                check("a built-in shortcode is refused (409)", r.status == 409, str(r.status))
            async with env.sessions["mod"].post(env.base + "/api/emotes", data=form("emote_bad", "text/html")) as r:
                check("a file type that is not an image is refused (400)", r.status == 400, str(r.status))
        finally:
            os.umask(old)
        f = Path(server.STATIC_DIR) / made["mod"]["url"].removeprefix("/static/")
        check("the stored emote file is 0600 in a 0700 folder (created under umask 0)", f.is_file() and mode(f) == 0o600 and mode(f.parent) == 0o700, (oct(mode(f)), oct(mode(f.parent))))

        async with env.sessions["member"].get(env.base + made["mod"]["url"]) as r:
            check("a signed-in member is served the emote", r.status == 200 and (await r.read()) == PNG, str(r.status))
        async with anon.get(env.base + made["mod"]["url"]) as r:
            check("an anonymous client is served the emote too (public by design, as before)", r.status == 200, str(r.status))
        async with env.sessions["member"].get(env.base + "/api/emotes") as r:
            lst = (await r.json())["emotes"]
            check("a signed-in member lists the emotes", r.status == 200 and {e["name"] for e in lst} >= {"emote_mod", "emote_adm", "emote_root"}, str(r.status))
        async with anon.get(env.base + "/api/emotes") as r:
            check("the list needs a sign-in", r.status in (401, 403), str(r.status))

        # input checks (1.28.1 review): categories, non-text fields, a body that is not an object, a trailing line break
        async def create(who, name, category):
            async with env.sessions[who].post(env.base + "/api/emotes", data=form(name, category=category)) as r:
                return r.status, await r.json()
        for bad in ("__proto__", "a/b", "x" * 33, "tab\there", "line\nbreak", "caf\u00e9"):
            st, body = await create("mod", "cat_" + str(abs(hash(bad)) % 10000), bad)
            check(f"category {bad!r} is refused on create (400, plain error)", st == 400 and "Category" in body.get("error", ""), f"{st} {body}")
        for good in ("Fun Stuff", "my-category", "snake_case", "A", "constructor", "toString"):
            st, body = await create("mod", "ok_" + good.replace(" ", "").replace("-", "").replace("_", "").lower()[:10] + "x", good)
            check(f"category {good!r} is accepted on create", st == 201, f"{st} {body}")
            if st == 201:
                made["cat_" + good] = body
        st, body = await create("mod", "defaultcat", "")
        async with env.sessions["mod"].get(env.base + "/api/emotes") as r:
            cats = {e["name"]: e["category"] for e in (await r.json())["emotes"]}
        check("an empty category on create becomes General (as before)", st == 201 and cats.get("defaultcat") == "General", f"{st} {cats.get('defaultcat')}")
        st, body = await create("mod", "5", "Test")
        check("a name of one digit is refused (400)", st == 400, f"{st} {body}")

        target = made["cat_Fun Stuff"]["id"]
        url = env.base + f"/api/emotes/{target}"
        for payload, label in (({"category": "__proto__"}, "category __proto__"),
                               ({"category": 5}, "category that is a number"), ({"category": ["x"]}, "category that is a list"),
                               ({"name": 5}, "name that is a number"), ({"name": ["abc"]}, "name that is a list"),
                               ({"name": "abc_name\n"}, "name with a trailing line break"), ({"name": "abc_name\t"}, "name with a trailing tab"),
                               ({"category": "x" * 33}, "category of 33 characters"), ({"category": ""}, "empty category")):
            async with env.sessions["mod"].put(url, json=payload) as r:
                body = await r.json()
                check(f"update with a {label} is refused (400, JSON error)", r.status == 400 and "error" in body, f"{r.status} {body}")
        for payload in ([], "text", 5, None, [{"name": "abc_name"}]):
            async with env.sessions["mod"].put(url, json=payload) as r:
                body = await r.json()
                check(f"update with a body of {payload!r} is 400, not 500", r.status == 400 and "error" in body, f"{r.status} {body}")
        async with env.sessions["mod"].put(url, data=b"{not json", headers={"Content-Type": "application/json"}) as r:
            check("update with a body that is not JSON is 400", r.status == 400, str(r.status))
        async with env.sessions["mod"].put(url, json={"name": "  spaced_name  ", "category": " Two Words-ok "}) as r:
            check("spaces around a valid name and category are stripped and accepted", r.status == 200, str(r.status))
        async with env.sessions["mod"].get(env.base + "/api/emotes") as r:
            row = [e for e in (await r.json())["emotes"] if e["id"] == target][0]
        check("the stored name and category are the stripped ones", row["name"] == "spaced_name" and row["category"] == "Two Words-ok", str(row))
        # the page keeps its categories in an object without a prototype
        page = (Path(server.__file__).parent / "static" / "chat.html").read_text(encoding="utf-8")
        check("chat.html keeps custom emotes by category in objects without a prototype",
              page.count("customEmotesByCategory = Object.create(null)") == 2 and "customEmotesByCategory = Object.create(null);\n" in page
              and "customEmotesByCategory = {}" not in page and "hasOwnProperty" not in page.split("customEmotesByCategory")[1][:200])

        eid = made["mod"]["id"]
        async with env.sessions["member"].put(env.base + f"/api/emotes/{eid}", json={"name": "renamed_by_member"}) as r:
            check("a member cannot change an emote (403)", r.status == 403, str(r.status))
        async with env.sessions["member"].delete(env.base + f"/api/emotes/{eid}") as r:
            check("a member cannot delete an emote (403)", r.status == 403, str(r.status))
        async with anon.put(env.base + f"/api/emotes/{eid}", json={"name": "x_anon"}) as r:
            check("no credential cannot change one", r.status in (401, 403), str(r.status))
        for who in ("mod", "adm", "root"):
            async with env.sessions[who].put(env.base + f"/api/emotes/{eid}", json={"name": f"renamed_{who}", "category": "New"}) as r:
                check(f"a {who} can change an emote", r.status == 200, str(r.status))
        async with env.sessions["mod"].put(env.base + f"/api/emotes/{eid}", json={"name": "emote_adm"}) as r:
            check("renaming onto a taken name is refused (409)", r.status == 409, str(r.status))
        async with env.sessions["mod"].put(env.base + "/api/emotes/99999", json={"name": "ghost_one"}) as r:
            check("changing an emote that does not exist is 404", r.status == 404, str(r.status))
        for who in ("mod", "adm", "root"):
            fx = Path(server.STATIC_DIR) / made[who]["url"].removeprefix("/static/")
            async with env.sessions[who].delete(env.base + f"/api/emotes/{made[who]['id']}") as r:
                check(f"a {who} can delete an emote, and its file goes", r.status == 200 and not fx.exists(), f"{r.status} {fx.exists()}")
        async with env.sessions["mod"].delete(env.base + f"/api/emotes/{made['mod']['id']}") as r:
            check("deleting it again is 404", r.status == 404, str(r.status))
        async with anon.get(env.base + made["mod"]["url"]) as r:
            check("a deleted emote is gone for everyone (404)", r.status == 404, str(r.status))
    finally:
        await anon.close()
    await h.shutdown(env)
    h.finish("test_emote_routes")


h.run(main, 120)
