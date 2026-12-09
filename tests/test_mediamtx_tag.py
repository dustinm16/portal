"""A MediaMTX release tag is checked before any download address is built from it.

The tag of "Apply with no version" comes from GitHub's API (data from outside); a version typed by an admin or on
the setup command line is checked the same way. Only `v?X.Y.Z` with ASCII digits passes: no trailing newline, no
second v, no suffix, no path part, no other digit script.

No network: the GitHub session, the download and the check are replaced by spies that record a call.

Run: venv/bin/python -B tests/test_mediamtx_tag.py   (exit code 0 means pass)
"""
import asyncio
import contextlib
import io
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("JWT_SECRET", "x" * 64)
import exit_guard  # noqa: E402

failures = []
exit_guard.install(failures, "test_mediamtx_tag")

import mediamtx_integrity as mi  # noqa: E402
import setup as portal_setup  # noqa: E402
import update_manager as um  # noqa: E402


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  ({detail})" if detail and not cond else ""), flush=True)
    if not cond:
        failures.append(name)


GOOD = ["v1.21.3", "1.21.3", "v0.0.1", "v10.20.30"]
BAD = ["", "v", "1.2", "1.2.3.4", "v1.2.3\n", "1.2.3\n", "vv1.2.3", "V1.2.3", "v1.2.3-rc1", "v1.2.3 ", " v1.2.3", "v1.2.x",
       "v1.2.3/../../x", "v1.2.3?x=1", "v1.2.3#f", "latest", "unknown", "v١.٢.٣", "1.2.3\u0000", "v" + "1" * 50 + ".2.3",
       "v1.2.3@evil.example", None, 123]

for t in GOOD:
    check(f"tag_version accepts {t!r}", mi.tag_version(t) == t.lstrip("v"))
for t in BAD:
    try:
        mi.tag_version(t)
        check(f"tag_version refuses {t!r}", False)
    except mi.IntegrityError as e:
        check(f"tag_version refuses {t!r} with a message", "not a version number" in str(e), str(e))
    for fn in (lambda: mi.release_urls("https://github.com", t), lambda: mi.archive_name(t)):
        try:
            fn()
            check(f"no address or file name is built from {t!r}", False)
        except mi.IntegrityError:
            check(f"no address or file name is built from {t!r}", True)
check("release_urls for a good tag", mi.release_urls("https://github.com", "v1.21.3") == (
    "https://github.com/bluenviro" "n/mediamtx/releases/download/v1.21.3/mediamtx_v1.21.3_linux_amd64.tar.gz",
    "https://github.com/bluenviron/mediamtx/releases/download/v1.21.3/checksums.sha256")
    or mi.release_urls("https://github.com", "v1.21.3")[1].endswith("/download/v1.21.3/checksums.sha256"))


async def apply_checks():
    seen = {"download": 0, "session": 0}

    async def spy_download(job, url, checksum_url, name, dest):
        seen["download"] += 1
        seen["url"] = url
        raise mi.IntegrityError("stop here (test)")

    class _NoSession:
        def __init__(self, *a, **k):
            seen["session"] += 1
            raise AssertionError("a GitHub session was opened")

    real = (um._download_verified_mediamtx, um._check_mediamtx_updates, um._github_get_json)
    um._download_verified_mediamtx = spy_download
    try:
        # "Apply with no version": the check answers with a tag from GitHub
        for evil in ("v1.2.3\n", "v1.2.3/../../../evil", "latest", "v1.2.3@evil.example/x", "vv1.2.3"):
            async def fake_check(evil=evil):
                return {"current": "1.0.0", "latest": evil.lstrip("v"), "latest_tag": evil, "update_available": True}
            um._check_mediamtx_updates = fake_check
            job = {"id": "j", "log": []}
            try:
                await um._apply_mediamtx_update(job, None)
                err = None
            except RuntimeError as e:
                err = str(e)
            check(f"apply with no version refuses the tag {evil!r} before any address is built",
                  err and "not a version number" in err and seen["download"] == 0 and any("REFUSED" in l for l in job["log"]), (err, seen))
        # a good tag goes on to the download (the spy stops it)
        async def good_check():
            return {"current": "1.0.0", "latest": "1.22.1", "latest_tag": "v1.22.1", "update_available": True}
        um._check_mediamtx_updates = good_check
        try:
            await um._apply_mediamtx_update({"id": "j", "log": []}, None)
        except RuntimeError:
            pass
        check("apply with no version and a good tag builds the address and downloads",
              seen["download"] == 1 and "/download/v1.22.1/mediamtx_v1.22.1_linux_amd64.tar.gz" in seen["url"], seen)

        # the check itself: an odd tag from the API is an error answer, not a "latest" version
        um._check_mediamtx_updates = real[1]

        async def fake_version():
            return "1.0.0"
        real_ver = um._get_mediamtx_version
        um._get_mediamtx_version = fake_version
        try:
            for evil in ("v1.2.3\n", "../x", "v1.2.3-rc1"):
                async def fake_json(session, url, max_bytes, evil=evil):
                    return {"tag_name": evil, "html_url": "https://github.com/x"}
                um._github_get_json = fake_json
                res = await um._check_mediamtx_updates()
                check(f"the check turns the tag {evil!r} into an error and no latest version",
                      res.get("latest") == "unknown" and res.get("update_available") is False and "not a version number" in res.get("error", ""), res)

            async def ok_json(session, url, max_bytes):
                return {"tag_name": "v1.22.1", "html_url": "https://github.com/x"}
            um._github_get_json = ok_json
            res = await um._check_mediamtx_updates()
            check("the check still answers a good tag", res.get("latest") == "1.22.1" and res.get("latest_tag") == "v1.22.1", res)
        finally:
            um._get_mediamtx_version = real_ver

        # a version given to Apply
        for evil in ("1.2.3\n", "v1.2.3/../x", "vv1.2.3", "1.2.3-rc1", "1.2"):
            try:
                await um.start_apply("mediamtx", evil)
                check(f"start_apply refuses the version {evil!r}", False)
            except ValueError as e:
                check(f"start_apply refuses the version {evil!r}", "Invalid mediamtx version" in str(e), str(e))
    finally:
        um._download_verified_mediamtx, um._check_mediamtx_updates, um._github_get_json = real


asyncio.run(apply_checks())


def setup_checks():
    calls = []
    real = portal_setup._download_capped
    portal_setup._download_capped = lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(AssertionError("a download was started"))
    try:
        for evil in ("v1.2.3/../x", "vv1.2.3", "latest", "1.2", "V1.2.3", "1.2.3@evil.example", "1.2.3-rc1"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok = portal_setup.install_mediamtx("/nonexistent-dir-for-test", evil)
            check(f"setup refuses the version {evil!r} before any address is built",
                  ok is False and "not a MediaMTX version" in buf.getvalue() and "URL:" not in buf.getvalue() and not calls, buf.getvalue())
    finally:
        portal_setup._download_capped = real


setup_checks()

if failures:
    print(f"\ntest_mediamtx_tag: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_mediamtx_tag: all checks passed")
