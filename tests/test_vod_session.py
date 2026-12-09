"""Whole-session VOD playback: the HLS playlist and the MPEG-TS segments of one session folder, against a
real loopback SFTP server and real ffmpeg / ffprobe on clips generated here (2 to 4 seconds, 160x120; the
cap test uses clips of about 0.4 MB). Everything is written into temporary folders and removed.

The routes run in a real aiohttp test server on loopback; only the sign-in is replaced (the header X-U
names the member), as in tests/test_vod_play.py.

Run: venv/bin/python tests/test_vod_session.py
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("JWT_SECRET", "x" * 64)

import test_vod_play as tvp  # noqa: E402  (installs the outbound guard and the staging patch)
import vod_play  # noqa: E402
from test_vod_play import ADMIN, OTHER, OWNER, Env, run, with_env  # noqa: E402
from test_vod_guard_stop import children_of_this_process  # noqa: E402

import server  # noqa: E402

CLIPS = tempfile.mkdtemp(prefix="vodsession_clips_")
FOLDER = "Show/2026-02-01"
DURATIONS = [2.0, 3.0, 4.0, 2.5]


def make(path, seconds, seed=0, kbps=None, nodur=False, vcodec="libx264", acodec="aac"):
    cmd = ["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", f"testsrc=size=160x120:rate=10:duration={seconds}",
           "-f", "lavfi", "-i", f"sine=frequency={440 + seed * 50}:duration={seconds}",
           "-c:v", vcodec, "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-g", "10", "-c:a", acodec, "-b:a", "32k"]
    if kbps:
        cmd += ["-b:v", f"{kbps}k", "-minrate", f"{kbps}k", "-maxrate", f"{kbps}k", "-bufsize", f"{kbps}k",
                "-x264-params", "nal-hrd=cbr"]
    else:
        cmd += ["-crf", "35"]
    if nodur:                       # written to a pipe: the matroska header has no duration
        proc = subprocess.run(cmd + ["-f", "matroska", "pipe:1"], capture_output=True, timeout=60, check=True)
        Path(path).write_bytes(proc.stdout)
    else:
        subprocess.run(cmd + [path], check=True, timeout=60)
    return Path(path).read_bytes()


def clip(seconds, seed=0, **kw):
    path = os.path.join(CLIPS, f"c_{seconds}_{seed}_{kw.get('kbps')}_{kw.get('nodur')}_{kw.get('vcodec')}.mkv")
    if not os.path.exists(path):
        make(path, seconds, seed, **kw)
    return Path(path).read_bytes()


def real_duration(path):
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", path],
                       capture_output=True, text=True, timeout=30)
    return float(r.stdout.strip())


def put_session(env, durations=DURATIONS, folder=FOLDER, root="/v", **kw):
    for i, d in enumerate(durations):
        env.put(f"{folder}/chunk_{i:03d}.mkv", clip(d, i, **kw), root=root)


async def playlist(env, folder=FOLDER, user=OWNER, wait=30):
    """GET the playlist, polling while it answers 202; returns the final response."""
    end = time.time() + wait
    while True:
        r = await env.client.get(f"/api/vods/session/{folder}/index.m3u8", headers={"X-U": str(user)})
        if r.status != 202 or time.time() > end:
            return r
        await asyncio.sleep(0.2)


async def playlist_listing(env, count, folder=FOLDER, user=OWNER, wait=30):
    """Like playlist(), for a live session: a playlist reload answers 200 with the chunks measured so far (see the
    live prefix in server._vod_session_playlist), so poll until it lists `count` chunks, as a player reloading it would."""
    end = time.time() + wait
    while True:
        r = await playlist(env, folder=folder, user=user, wait=max(0.0, end - time.time()))
        if r.status != 200:
            return r
        body = await r.text()
        if len(parse(body)[1]) >= count or time.time() > end:
            return _Replay(r.status, body)
        await asyncio.sleep(0.2)


class _Replay:
    """A response that was read already, with the read part of its interface the tests use."""

    def __init__(self, status, body):
        self.status, self._body = status, body

    async def text(self):
        return self._body


async def segment(env, name, folder=FOLDER, user=OWNER):
    return await env.client.get(f"/api/vods/session/{folder}/{name}", headers={"X-U": str(user)})


async def run_tool(argv, timeout=90):
    proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise
    return proc.returncode, out.decode(), err.decode()


def parse(text):
    lines = text.strip().splitlines()
    items, disc, pending = [], 0, None
    for ln in lines:
        if ln.startswith("#EXTINF:"):
            pending = float(ln[8:].rstrip(","))
        elif ln == "#EXT-X-DISCONTINUITY":
            disc += 1
        elif not ln.startswith("#"):
            items.append((ln, pending))
    return lines, items, disc


def probe_ts(path):
    r = subprocess.run(["ffprobe", "-v", "error", "-f", "mpegts", "-show_entries", "stream=codec_name",
                        "-show_entries", "format=duration", "-of", "json", path],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    info = json.loads(r.stdout)
    return [s["codec_name"] for s in info["streams"]], float(info["format"]["duration"])


# ---------------------------------------------------------------------------
# helpers without a server
# ---------------------------------------------------------------------------

def test_session_urls_and_chunk_order_and_playlist_text():
    f = vod_play.session_from_url
    assert f("Show/2026-02-01/index.m3u8") == ("Show/2026-02-01", "playlist", None)
    assert f("Show/2026-02-01/chunk_012.ts") == ("Show/2026-02-01", "segment", "chunk_012")
    assert f("Show/index.m3u8") == ("Show", "playlist", None)
    for bad in ("index.m3u8", "chunk_001.ts", "/Show/index.m3u8", "Show/../index.m3u8", "Show/.x/index.m3u8",
                "Show\\x/index.m3u8", "Show//index.m3u8", "Show/chunk_001.mp4", "Show/chunk_a.ts",
                "Show/chunk_001.ts/x", "Show/x\x00/index.m3u8", "Show/CHUNK_001.ts", "", "a/" * 20 + "index.m3u8"):
        assert f(bad) is None, bad
    names = [("chunk_999.mkv", 1, 1), ("chunk_1000.mkv", 1, 1), ("chunk_002.mkv", 1, 1), ("chunk_002.mp4", 1, 1),
             ("notes.txt", 1, 1), ("chunk_1.MKV", 1, 1)]
    assert [c[1] for c in vod_play.session_chunks(names)] == ["chunk_002.mkv", "chunk_999.mkv", "chunk_1000.mkv"]
    text = vod_play.playlist_text([("chunk_000.ts", 2.0), ("chunk_001.ts", 3.0412)], True)
    lines, items, disc = parse(text)
    assert lines[0] == "#EXTM3U" and "#EXT-X-PLAYLIST-TYPE:VOD" in lines and lines[-1] == "#EXT-X-ENDLIST"
    assert "#EXT-X-TARGETDURATION:4" in lines and disc == 1 and items == [("chunk_000.ts", 2.0), ("chunk_001.ts", 3.041)]
    live = vod_play.playlist_text([("chunk_000.ts", 2.0)], False)
    assert "#EXT-X-PLAYLIST-TYPE:EVENT" in live and "ENDLIST" not in live and "DISCONTINUITY" not in live


def test_ts_limit_holds_for_a_tiny_clip_and_a_five_minute_chunk_under_the_default_cap():
    # measured: a 3 second 45 KB chunk became a 62 KB segment (the per-second term, not the percentage)
    assert vod_play.output_limit(45092, "ts", 3.0) > 62040
    five_min = 225 * 1024 * 1024
    assert vod_play.job_reserve(five_min, "ts", 300.0) < vod_play.cache_cap_bytes(None)
    assert vod_play.output_limit(1000, "ts", None) > vod_play.output_limit(1000, "ts", 3.0)   # unknown: generous
    # the MP4 rule and key did not change
    assert vod_play.output_limit(1000) == 1000 + 200 + vod_play.OUTPUT_SLACK
    assert vod_play.entry_key(1, "i", "a/b.mkv", 5, 6) == vod_play.entry_key(1, "i", "a/b.mkv", 5, 6, "mp4")
    assert len({vod_play.entry_key(1, "i", "a/b.mkv", 5, 6, k) for k in ("mp4", "ts", "dur")}) == 3
    argv = vod_play.remux_argv("/x/src.mkv", "/x/out.ts", 1000, "ts")
    assert argv[argv.index("-f", argv.index("-c") + 2) + 1] == "mpegts" and "-movflags" not in argv
    assert "-protocol_whitelist" in argv and argv[argv.index("-protocol_whitelist") + 1] == "file"


def test_durations_are_kept_beside_the_index_purged_with_their_chunk_and_owner_and_survive_a_restart():
    with tempfile.TemporaryDirectory(prefix="vodsession_cache_") as t:
        root = os.path.join(t, "cache")
        vod_play.prepare_dir(root)
        cache = vod_play.PlayCache(root)
        cache.reconcile()
        cache.set_duration(1, "idA", "S/d/chunk_000.mkv", 10, 20, 3.5)
        cache.set_duration(1, "idA", "S/d/chunk_001.mkv", 11, 21, 4.5, False, "video codec vp9")
        cache.set_duration(2, "idB", "S/d/chunk_000.mkv", 10, 20, 9.0)
        cache.set_duration(1, "idA", "S/d/chunk_000.mkv", 12, 22, 3.6)       # a new version replaces the old
        assert cache.get_duration(1, "idA", "S/d/chunk_000.mkv", 10, 20) is None
        assert cache.get_duration(1, "idA", "S/d/chunk_000.mkv", 12, 22)["duration"] == 3.6
        assert cache.get_duration(1, "idA", "S/d/chunk_001.mkv", 11, 21)["playable"] is False
        assert [d["path"] for d in cache.session_durations(1, "idA", "S/d")] == ["S/d/chunk_000.mkv", "S/d/chunk_001.mkv"]
        assert cache.session_durations(1, "idA", "S") == []
        again = vod_play.PlayCache(root)
        stats = again.reconcile()
        assert again.get_duration(1, "idA", "S/d/chunk_000.mkv", 12, 22)["duration"] == 3.6
        assert stats["strays"] == 0 and os.path.exists(os.path.join(root, vod_play.DURATIONS_NAME))
        assert again.owners() == {1: {"idA"}, 2: {"idB"}}
        assert oct(os.stat(os.path.join(root, vod_play.DURATIONS_NAME)).st_mode & 0o777) == "0o600"
        again.purge(owner=1, path="S/d/chunk_001.mkv")
        assert again.get_duration(1, "idA", "S/d/chunk_001.mkv", 11, 21) is None
        assert again.get_duration(1, "idA", "S/d/chunk_000.mkv", 12, 22) is not None
        again.purge(owner=1, ident_not="idA")
        assert again.get_duration(1, "idA", "S/d/chunk_000.mkv", 12, 22) is not None
        again.purge(owner=1)
        assert again.get_duration(1, "idA", "S/d/chunk_000.mkv", 12, 22) is None
        assert again.get_duration(2, "idB", "S/d/chunk_000.mkv", 10, 20) is not None
        # reserving ahead never evicts
        again.entries["k"] = {"file": "k.ts", "size": 90, "used": 1.0, "owner": 2, "ident": "idB", "path": "p"}
        assert again.try_reserve_free(10, 100) and not again.try_reserve_free(11, 100) and "k" in again.entries


def fresh_cache(t):
    root = os.path.join(t, "cache")
    vod_play.prepare_dir(root)
    cache = vod_play.PlayCache(root)
    cache.reconcile()
    return root, cache


def test_lengths_are_found_by_key_and_folder_without_scanning_the_whole_map():
    class NoScan(dict):
        def _no(self, *a, **k):
            raise AssertionError("the whole durations map was scanned")
        items = values = keys = __iter__ = _no

    with tempfile.TemporaryDirectory(prefix="vodsession_cache_") as t:
        root, cache = fresh_cache(t)
        cache.durations = NoScan()
        for i in range(300):
            cache.set_duration(1, "id", f"S/d/chunk_{i:03d}.mkv", 10 + i, 20, 2.0, save=False)
        cache.set_duration(1, "id", "S/d/chunk_005.mkv", 99, 21, 3.0, save=False)        # a new version of one chunk
        assert cache.get_duration(1, "id", "S/d/chunk_005.mkv", 15, 20) is None
        assert cache.get_duration(1, "id", "S/d/chunk_005.mkv", 99, 21)["duration"] == 3.0
        got = cache.session_durations(1, "id", "S/d")
        assert len(got) == 300 and got[0]["path"] == "S/d/chunk_000.mkv" and cache.session_durations(2, "id", "S/d") == []
        assert len(cache.durations) == 300


def test_the_cap_forgets_the_oldest_lengths_first_and_the_folder_view_follows():
    with tempfile.TemporaryDirectory(prefix="vodsession_cache_") as t:
        root, cache = fresh_cache(t)
        with mock.patch.object(vod_play, "MAX_DURATIONS", 5):
            for i in range(8):
                cache.set_duration(1, "id", f"S/d/chunk_{i:03d}.mkv", 10, 20 + i, 2.0, save=False)
            cache.set_duration(1, "id", "S/d/chunk_003.mkv", 10, 23, 2.5, save=False)    # refreshed: now the newest
            cache.set_duration(1, "id", "S/d/chunk_008.mkv", 10, 28, 2.0, save=False)
        names = [d["path"] for d in cache.session_durations(1, "id", "S/d")]
        assert len(cache.durations) == 5 and names == [f"S/d/chunk_{i:03d}.mkv" for i in (3, 5, 6, 7, 8)], names


def test_lengths_are_written_in_a_thread_after_a_pause_and_flushed_on_demand():
    run(_written_in_a_thread())


async def _written_in_a_thread():
    import threading
    with tempfile.TemporaryDirectory(prefix="vodsession_cache_") as t:
        root, cache = fresh_cache(t)
        target = os.path.join(root, vod_play.DURATIONS_NAME)
        writers = []
        real = vod_play.PlayCache._write_durations

        def spy(self, *a, **k):
            writers.append(threading.current_thread() is threading.main_thread())
            return real(self, *a, **k)

        with mock.patch.object(vod_play, "DURATIONS_FLUSH_DELAY", 0.2), mock.patch.object(vod_play.PlayCache, "_write_durations", spy):
            for i in range(50):
                cache.set_duration(1, "id", f"S/d/chunk_{i:03d}.mkv", 10, 20, 2.0)
            assert not os.path.exists(target) and writers == [], "nothing is written on the event loop, per chunk"
            await asyncio.sleep(0.8)
            assert writers == [False], "one write, from a worker thread"
            assert len(json.loads(Path(target).read_text())["durations"]) == 50
            cache.set_duration(1, "id", "S/d/chunk_099.mkv", 10, 20, 2.0)
            cache.flush_durations()                                      # shutdown: written now, whatever the pause
            assert len(json.loads(Path(target).read_text())["durations"]) == 51
            n = len(writers)
            await asyncio.sleep(0.6)
            assert len(writers) == n, "nothing is left to write after a flush"
            cache.flush_durations()
            assert len(writers) == n


def test_a_failed_write_leaves_the_old_file_and_no_temporary_file_and_a_later_write_succeeds():
    with tempfile.TemporaryDirectory(prefix="vodsession_cache_") as t:
        root, cache = fresh_cache(t)
        target = os.path.join(root, vod_play.DURATIONS_NAME)
        cache.set_duration(1, "id", "S/d/chunk_000.mkv", 10, 20, 2.0)             # no loop: written at once
        before = Path(target).read_text()
        with mock.patch.object(vod_play.os, "replace", side_effect=OSError("disk full")):
            cache.set_duration(1, "id", "S/d/chunk_001.mkv", 10, 20, 2.0)
        assert Path(target).read_text() == before
        assert not os.path.exists(target + ".tmp") and sorted(os.listdir(root)).count("durations.json.tmp") == 0
        with mock.patch.object(vod_play.os, "fsync", side_effect=RuntimeError("bad")):
            cache.set_duration(1, "id", "S/d/chunk_002.mkv", 10, 20, 2.0)
        assert not os.path.exists(target + ".tmp") and Path(target).read_text() == before
        cache.flush_durations()
        assert len(json.loads(Path(target).read_text())["durations"]) == 3


def test_a_rollback_cleanup_freezes_the_lengths_so_a_late_write_cannot_bring_the_file_back():
    with tempfile.TemporaryDirectory(prefix="vodsession_cache_") as t:
        root, cache = fresh_cache(t)
        target = os.path.join(root, vod_play.DURATIONS_NAME)
        try:
            vod_play.freeze_durations_writes()
            cache.set_duration(1, "id", "S/d/chunk_000.mkv", 10, 20, 2.0)
            cache.flush_durations()
            assert not os.path.exists(target) and not os.path.exists(target + ".tmp")
        finally:
            vod_play.unfreeze_durations_writes()
        cache.flush_durations()
        assert os.path.exists(target)
    src = (ROOT / "update_manager.py").read_text()
    body = src[src.index("def _empty_vod_play_cache_dirs("):src.index("def _remove_cache_path(")]
    assert "vod_play.freeze_durations_writes()" in body
    assert body.index("freeze_durations_writes()") < body.index("for folder in _vod_play_cache_dirs()")


def test_the_server_flushes_the_lengths_at_shutdown():
    src = (ROOT / "server.py").read_text()
    stop = src[src.index("    async def stop(self) -> None:\n        \"\"\"Stop the server gracefully."):]
    stop = stop[:stop.index("await stop_device_metrics_recorder()")]
    # the recorders upload their last chunks (and store their lengths) in stop_all_recordings: flush after it
    assert stop.index("await stop_all_recordings()") < stop.index("flush_durations") < stop.index("cancel_flush()")
    assert stop.index("_vod_play_cancel_all()") < stop.index("await stop_all_recordings()")


def test_a_ts_entry_survives_reconcile_and_an_unknown_kind_is_dropped():
    with tempfile.TemporaryDirectory(prefix="vodsession_cache_") as t:
        root = os.path.join(t, "cache")
        vod_play.prepare_dir(root)
        cache = vod_play.PlayCache(root)
        cache.reconcile()
        work = cache.new_work_dir()
        out = os.path.join(work, "out.ts")
        Path(out).write_bytes(b"x" * 100)
        key = vod_play.entry_key(1, "i", "a/chunk_000.mkv", 5, 6, "ts")
        assert cache.add(key, out, {"owner": 1, "ident": "i", "path": "a/chunk_000.mkv", "rsize": 5, "rmtime": 6,
                                    "kind": "ts"}, 0)
        assert os.path.exists(os.path.join(root, key + ".ts"))
        again = vod_play.PlayCache(root)
        stats = again.reconcile()
        assert stats["kept"] == 1 and again.get(key) == os.path.join(root, key + ".ts")
        idx = json.loads(Path(root, "index.json").read_text())
        idx["entries"][key]["kind"] = "exe"
        Path(root, "index.json").write_text(json.dumps(idx))
        third = vod_play.PlayCache(root)
        assert third.reconcile()["dropped"] == 1 and not os.path.exists(os.path.join(root, key + ".ts"))


# ---------------------------------------------------------------------------
# the routes
# ---------------------------------------------------------------------------

@with_env
async def test_playlist_lists_the_chunks_in_order_with_measured_durations_and_pulls_no_chunk(env):
    put_session(env)
    pulls = []
    real_pull = server._vod_play_pull

    async def spy_pull(*a, **k):
        pulls.append(a[2])
        return await real_pull(*a, **k)

    with mock.patch.object(server, "_vod_play_pull", spy_pull):
        first = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
        assert first.status == 202 and first.headers.get("Retry-After")
        body = await first.json()
        assert body["state"] == "preparing" and body["total"] == 4
        r = await playlist(env)
    assert r.status == 200, await r.text()
    assert r.headers["Content-Type"].startswith("application/vnd.apple.mpegurl")
    assert "no-store" in r.headers["Cache-Control"]
    lines, items, disc = parse(await r.text())
    assert lines[0] == "#EXTM3U" and "#EXT-X-PLAYLIST-TYPE:VOD" in lines and lines[-1] == "#EXT-X-ENDLIST"
    assert [n for n, _d in items] == ["chunk_000.ts", "chunk_001.ts", "chunk_002.ts", "chunk_003.ts"]
    assert disc == 3
    for (n, d), want in zip(items, DURATIONS):
        assert abs(d - want) < 0.25, (n, d, want)             # measured, never a flat 300 seconds
        assert "/" not in n and "?" not in n and "token" not in n.lower()      # relative, no credential
    assert max(d for _n, d in items) < 6 and f"#EXT-X-TARGETDURATION:{int(max(d for _n, d in items)) + 1}" in lines
    assert pulls == [], "a duration must come from the first bytes, not from pulling the chunks"
    assert env.ffmpegs() == 0 and env.cache.entries == {}
    # the second request needs nothing from anywhere but the folder listing
    before = list(env.spawned)
    again = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
    assert again.status == 200 and env.spawned == before


@with_env
async def test_every_segment_is_valid_mpegts_and_ffmpeg_reads_one_timeline_through_the_server(env):
    put_session(env)
    assert (await playlist(env)).status == 200
    got = 0.0
    for i, want in enumerate(DURATIONS):
        r = await segment(env, f"chunk_{i:03d}.ts")
        assert r.status == 200 and r.headers["Content-Type"] == "video/mp2t"
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        out = os.path.join(env.t, f"seg{i}.ts")
        Path(out).write_bytes(await r.read())
        codecs, dur = probe_ts(out)
        assert codecs == ["h264", "aac"] and abs(dur - want) < 0.3, (i, codecs, dur)
        got += dur
    # ffprobe and ffmpeg read the playlist through the real HTTP server: one timeline
    url = f"http://127.0.0.1:{env.client.server.port}/api/vods/session/{FOLDER}/index.m3u8"
    hdr = ["-headers", f"X-U: {OWNER}\r\n", "-protocol_whitelist", "http,tcp,file,crypto"]
    # (run as child processes the loop awaits: the test server shares this loop)
    code, out_text, err = await run_tool(["ffprobe", "-v", "error"] + hdr +
                                         ["-show_entries", "format=duration", "-of", "csv=p=0", url])
    assert code == 0, err
    assert abs(float(out_text.strip()) - sum(DURATIONS)) < 0.5, out_text
    out = os.path.join(env.t, "all.mkv")
    code, _o, err = await run_tool(["ffmpeg", "-v", "error", "-y"] + hdr + ["-i", url, "-c", "copy", "-f", "matroska", out])
    assert code == 0, err
    assert abs(real_duration(out) - sum(DURATIONS)) < 0.6, (real_duration(out), sum(DURATIONS))


@with_env
async def test_another_member_and_an_administrator_get_404_for_the_playlist_and_a_segment(env):
    put_session(env)
    put_session(env, durations=[2.0], root="/w")            # the other member has a session of the same name
    assert (await playlist(env)).status == 200
    assert (await segment(env, "chunk_000.ts")).status == 200
    while [j for j in server._vod_play_jobs.values() if j["finished"] is None]:     # the owner's read-ahead
        await asyncio.sleep(0.1)
    spawned = list(env.spawned)
    r = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(ADMIN)})
    assert r.status == 404
    assert (await segment(env, "chunk_000.ts", user=ADMIN)).status == 404
    # another member sees only their own storage: chunk_001 is not there
    assert (await segment(env, "chunk_001.ts", user=OTHER)).status == 404
    assert (await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8")).status == 401
    assert (await env.client.get(f"/api/vods/session/{FOLDER}/chunk_000.ts")).status == 401
    assert env.spawned == spawned, "the refusals started no tool at all"
    # chunk_000 exists in the other member's own storage: they get their own file, never the owner's entry
    mine = await segment(env, "chunk_000.ts", user=OTHER)
    assert mine.status == 200
    other = await playlist(env, user=OTHER)
    assert other.status == 200 and len(parse(await other.text())[1]) == 1
    owners = {e["owner"]: e["path"] for e in env.cache.entries.values() if e["kind"] == "ts" and e["owner"] == OTHER}
    assert owners == {OTHER: f"{FOLDER}/chunk_000.mkv"}
    assert len({e["file"] for e in env.cache.entries.values() if e["kind"] == "ts"
                and e["path"].endswith("chunk_000.mkv")}) == 2


@with_env
async def test_unlisted_folders_and_odd_names_are_404_and_start_nothing(env):
    put_session(env)
    for url in (f"/api/vods/session/Nope/2026/index.m3u8", f"/api/vods/session/{FOLDER}/chunk_009.ts",
                f"/api/vods/session/{FOLDER}/chunk_0.ts", "/api/vods/session/index.m3u8",
                f"/api/vods/session/%2e%2e/{FOLDER}/index.m3u8", f"/api/vods/session/Show/%2e%2e/index.m3u8",
                f"/api/vods/session/{FOLDER}/chunk_000.mp4", f"/api/vods/session/.hidden/x/index.m3u8"):
        r = await env.client.get(url, headers={"X-U": str(OWNER)})
        assert r.status == 404, (url, r.status)
    assert env.spawned == [] and env.cache.entries == {}


@with_env(settings={"vod_play_cache_mb": "50"})
async def test_the_cache_stays_under_a_cap_that_holds_two_segments_while_all_four_are_played_in_order(env):
    sizes = []
    for i, d in enumerate([3, 3, 3, 3]):
        sizes.append(len(clip(d, i, kbps=1200)))
        env.put(f"{FOLDER}/chunk_{i:03d}.mkv", clip(d, i, kbps=1200))
    top = max(sizes)
    ts_est = int(top * 1.1) + 3 * vod_play.TS_BYTES_PER_SECOND                 # what a segment takes, about
    cap = vod_play.job_reserve(top, "ts", 3.0) + 100 * 1024
    assert cap < 3 * ts_est and cap >= vod_play.job_reserve(top, "ts", 3.0)    # two segments fit, three do not
    env.db.settings["vod_play_cache_mb"] = str(cap / 1024 / 1024)
    pl = await playlist(env)
    assert pl.status == 200
    peaks = []
    real_add = env.cache.add

    def watch(*a, **k):
        r = real_add(*a, **k)
        peaks.append(env.cache.disk_bytes())
        return r

    with mock.patch.object(env.cache, "add", watch):
        for i in range(4):
            r = await segment(env, f"chunk_{i:03d}.ts")
            assert r.status == 200, (i, await r.text())
            Path(env.t, f"s{i}.ts").write_bytes(await r.read())
            assert probe_ts(os.path.join(env.t, f"s{i}.ts"))[0] == ["h264", "aac"]
            assert env.cache.used_bytes() <= cap, (i, env.cache.used_bytes(), cap)      # the cap counts stored copies
    assert max(peaks) <= cap
    assert sum(os.path.getsize(os.path.join(env.t, f"s{i}.ts")) for i in range(4)) > cap, "the cap must really bind"
    ts = [e for e in env.cache.entries.values() if e["kind"] == "ts"]
    assert 1 <= len(ts) <= 2, len(ts)
    assert [e["path"] for e in ts][-1].endswith("chunk_003.mkv")
    assert env.ffmpegs() >= 4
    # the remembered lengths outlive the evicted segments: the playlist is still served without any work
    n = len(env.spawned)
    assert (await playlist(env)).status == 200 and len(env.spawned) == n
    assert not [f for f in os.listdir(env.cache.root) if f.startswith("work")] or \
        os.listdir(os.path.join(env.cache.root, "work")) == []


@with_env
async def test_the_next_segment_is_prepared_ahead_when_it_fits(env):
    put_session(env)
    assert (await playlist(env)).status == 200
    assert (await segment(env, "chunk_000.ts")).status == 200
    for _ in range(100):
        if any(e["path"].endswith("chunk_001.mkv") and e["kind"] == "ts" for e in env.cache.entries.values()):
            break
        await asyncio.sleep(0.1)
    else:
        raise AssertionError("the next segment was not prepared ahead")
    n = env.ffmpegs()
    r = await segment(env, "chunk_001.ts")            # already there: no new conversion for it
    assert r.status == 200 and env.ffmpegs() <= n + 2


@with_env(fast_wait=0.0)
async def test_a_segment_that_is_not_ready_in_time_answers_503_with_retry_after_never_202(env):
    put_session(env, durations=[2.0, 3.0])
    assert (await playlist(env)).status == 200
    real_pull = server._vod_play_pull

    async def slow_pull(*a, **k):
        await asyncio.sleep(1.6)
        return await real_pull(*a, **k)

    with mock.patch.object(server, "VOD_SESSION_SEG_WAIT", 1.0), mock.patch.object(server, "_vod_play_pull", slow_pull):
        r = await segment(env, "chunk_001.ts")
        assert r.status == 503 and r.headers.get("Retry-After")
        assert (await r.json())["state"] == "preparing"
        got = None
        for _ in range(100):
            await asyncio.sleep(0.2)
            r = await segment(env, "chunk_001.ts")
            if r.status == 200:
                got = r
                break
            assert r.status == 503
        assert got is not None
    assert (await got.read())[:1] == b"G"              # an MPEG-TS packet starts with 0x47


@with_env
async def test_a_header_without_duration_is_measured_by_converting_that_chunk_only(env):
    env.put(f"{FOLDER}/chunk_000.mkv", clip(2.0, 0))
    env.put(f"{FOLDER}/chunk_001.mkv", clip(3.0, 1, nodur=True))
    pulls = []
    real_pull = server._vod_play_pull

    async def spy_pull(*a, **k):
        pulls.append(a[2])
        return await real_pull(*a, **k)

    with mock.patch.object(server, "_vod_play_pull", spy_pull):
        r = await playlist(env)
    assert r.status == 200, await r.text()
    items = parse(await r.text())[1]
    assert abs(items[0][1] - 2.0) < 0.25 and abs(items[1][1] - 3.0) < 0.3, items
    assert pulls == [f"{FOLDER}/chunk_001.mkv"]


def big_keyframe_clip(pix_fmt="yuv420p", seed=0):
    """About 1.5 MB, one keyframe (a noisy 640x480 picture) larger than the 256 KB the header probe reads."""
    path = os.path.join(CLIPS, f"big_{pix_fmt}_{seed}.mkv")
    if not os.path.exists(path):
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=640x480:rate=5:duration=1",
                        "-f", "lavfi", "-i", f"sine=frequency={500 + seed}:duration=1", "-vf", "noise=alls=100:allf=t",
                        "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", pix_fmt, "-qp", "24", "-g", "50",
                        "-c:a", "aac", "-b:a", "32k", path], check=True, timeout=60)
    data = Path(path).read_bytes()
    assert len(data) > 2 * vod_play.HEAD_BYTES
    return data


def head_info(data):
    """What ffprobe says about the first HEAD_BYTES of a chunk (the portal's own argv)."""
    with tempfile.TemporaryDirectory(prefix="vodsession_head_") as t:
        head = os.path.join(t, "head.mkv")
        Path(head).write_bytes(data[:vod_play.HEAD_BYTES])
        r = subprocess.run(vod_play.head_probe_argv(head), capture_output=True, text=True, timeout=30)
        return json.loads(r.stdout)


@with_env
async def test_a_head_that_ends_inside_the_first_keyframe_is_inconclusive_and_never_stored_as_download_only(env):
    big = big_keyframe_clip()
    info = head_info(big)
    assert "pix_fmt" not in info["streams"][0], "the test clip must hide the picture format from the header read"
    assert vod_play.format_duration(info) is not None
    env.put(f"{FOLDER}/chunk_000.mkv", clip(2.0, 0))
    env.put(f"{FOLDER}/chunk_001.mkv", big)
    pulls = []
    real_pull = server._vod_play_pull

    async def spy_pull(*a, **k):
        pulls.append(a[2])
        return await real_pull(*a, **k)

    with mock.patch.object(server, "_vod_play_pull", spy_pull):
        r = await playlist(env)
        assert r.status == 200, await r.text()
        assert pulls == [], "the header gave a length: nothing is converted just to write the playlist"
        (d,) = [d for d in env.cache.durations.values() if d["path"].endswith("chunk_001.mkv")]
        assert d["playable"] is True and d["provisional"] is True
        s = await segment(env, "chunk_001.ts")
        assert s.status == 200 and (await s.read())[:1] == b"G"
    (d,) = [d for d in env.cache.durations.values() if d["path"].endswith("chunk_001.mkv")]
    assert d["playable"] is True and not d.get("provisional"), "the full check made it final"
    assert (await playlist(env)).status == 200


@with_env
async def test_a_provisional_length_turns_final_download_only_when_the_full_check_refuses_the_chunk(env):
    odd = big_keyframe_clip("yuv444p", 1)
    assert "pix_fmt" not in head_info(odd)["streams"][0]
    env.put(f"{FOLDER}/chunk_000.mkv", clip(2.0, 0))
    env.put(f"{FOLDER}/chunk_001.mkv", odd)
    r = await playlist(env)
    assert r.status == 200, "the header alone cannot say 4:4:4: the playlist is offered"
    s = await segment(env, "chunk_001.ts")
    assert s.status == 415 and "picture format" in (await s.json())["reason"]
    (d,) = [d for d in env.cache.durations.values() if d["path"].endswith("chunk_001.mkv")]
    assert d["playable"] is False and not d.get("provisional")
    r = await playlist(env)
    assert r.status == 415, "after the full check the verdict is final"


def test_a_header_verdict_is_final_only_for_a_codec_that_is_named_and_wrong():
    v = vod_play.head_verdict
    v264 = {"codec_type": "video", "codec_name": "h264"}
    assert v({"streams": [dict(v264, pix_fmt="yuv420p"), {"codec_type": "audio", "codec_name": "aac"}]})[0] == "ok"
    assert v({"streams": [v264]})[0] == "unsure"                                   # no picture format: cut inside the keyframe
    assert v({"streams": []})[0] == "unsure" and v({})[0] == "unsure" and v(None)[0] == "unsure"
    assert v({"streams": [{"codec_type": "audio", "codec_name": "aac"}]})[0] == "unsure"
    assert v({"streams": [{"codec_type": "video"}]})[0] == "unsure"
    assert v({"streams": [{"codec_type": "video", "codec_name": "vp9"}]}) == ("no", "video codec vp9")
    assert v({"streams": [dict(v264, pix_fmt="yuv444p")]})[0] == "no"
    assert v({"streams": [v264, {"codec_type": "audio", "codec_name": "opus"}]}) == ("no", "audio codec opus")
    assert v({"streams": [v264, {"codec_type": "audio"}]})[0] == "unsure"


@with_env
async def test_a_chunk_the_browser_cannot_play_makes_the_session_download_only(env):
    env.put(f"{FOLDER}/chunk_000.mkv", clip(2.0, 0))
    env.put(f"{FOLDER}/chunk_001.mkv", clip(2.0, 1, vcodec="mpeg4"))
    r = await playlist(env)
    assert r.status == 415 and (await r.json())["state"] == "unplayable"
    s = await segment(env, "chunk_001.ts")
    assert s.status == 415
    assert (await segment(env, "chunk_000.ts")).status == 200          # the playable chunks still play one by one


@with_env
async def test_the_newest_chunk_of_a_live_session_is_left_out_and_the_playlist_is_not_a_finished_vod(env):
    put_session(env, durations=[2.0, 3.0, 2.0])
    server.active_recordings[7] = {"remote_session_dir": f"/v/{FOLDER}", "user_id": OWNER}
    r = await playlist_listing(env, 2)
    assert r.status == 200
    lines, items, disc = parse(await r.text())
    assert [n for n, _d in items] == ["chunk_000.ts", "chunk_001.ts"]
    assert "#EXT-X-PLAYLIST-TYPE:EVENT" in lines and "#EXT-X-ENDLIST" not in lines
    n = len(env.spawned)
    s = await segment(env, "chunk_002.ts")
    assert s.status == 409 and len(env.spawned) == n
    assert (await segment(env, "chunk_001.ts")).status == 200
    server.active_recordings.clear()
    assert (await segment(env, "chunk_002.ts")).status == 200          # the stream has ended: it plays and is cached
    server.active_recordings[7] = {"remote_session_dir": f"/v/{FOLDER}", "user_id": OWNER}
    assert (await segment(env, "chunk_002.ts")).status == 409, "left out even when an earlier copy is cached"
    server.active_recordings.clear()
    done = await playlist(env)
    lines, items, _ = parse(await done.text())
    assert len(items) == 3 and "#EXT-X-ENDLIST" in lines and "#EXT-X-PLAYLIST-TYPE:VOD" in lines
    # a session with one chunk that is live has nothing to offer yet
    env.put("Solo/2026-02-02/chunk_000.mkv", clip(2.0, 0))
    server.active_recordings[8] = {"remote_session_dir": "/v/Solo/2026-02-02", "user_id": OWNER}
    r = await env.client.get("/api/vods/session/Solo/2026-02-02/index.m3u8", headers={"X-U": str(OWNER)})
    assert r.status == 409 and (await r.json())["state"] == "live"


@with_env
async def test_a_live_playlist_reload_keeps_the_measured_chunks_and_never_answers_202_after_the_first_200(env):
    put_session(env, durations=[2.0, 3.0, 2.0])
    server.active_recordings[7] = {"remote_session_dir": f"/v/{FOLDER}", "user_id": OWNER}
    first = await playlist_listing(env, 2)
    assert first.status == 200 and [n for n, _d in parse(await first.text())[1]] == ["chunk_000.ts", "chunk_001.ts"]
    # the recorder delivers chunk_003 (chunk_002 is finished now) and chunk_002 has no length yet
    env.put(f"{FOLDER}/chunk_003.mkv", clip(2.0, 3))
    reload = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
    assert reload.status == 200, await reload.text()
    assert reload.headers["Content-Type"].startswith("application/vnd.apple.mpegurl")
    lines, items, _ = parse(await reload.text())
    assert [n for n, _d in items] == ["chunk_000.ts", "chunk_001.ts"], "the chunk without a length is left out, not guessed"
    assert "#EXT-X-PLAYLIST-TYPE:EVENT" in lines and "#EXT-X-ENDLIST" not in lines
    # a later reload has it (the probe ran in the background), appended after the others
    got = None
    for _ in range(100):
        r = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
        assert r.status == 200 and r.headers["Content-Type"].startswith("application/vnd.apple.mpegurl")
        names = [n for n, _d in parse(await r.text())[1]]
        assert names == ["chunk_000.ts", "chunk_001.ts", "chunk_002.ts"][:len(names)]
        if len(names) == 3:
            got = names
            break
        await asyncio.sleep(0.2)
    assert got
    # a length that went missing in the middle never lets a later chunk jump ahead of it
    for k in [k for k, d in env.cache.durations.items() if d["path"].endswith("chunk_001.mkv")]:
        env.cache.durations.pop(k)
    with mock.patch.object(server, "VOD_SESSION_PROBE_MAX", 0):
        r = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
    assert r.status == 200 and [n for n, _d in parse(await r.text())[1]] == ["chunk_000.ts"]
    # nothing measured at all (the first request): still 202 with the measuring state, as before
    env.cache.durations.clear()
    r = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
    assert r.status == 202 and (await r.json())["state"] == "preparing"


@with_env
async def test_the_recorder_stores_a_duration_at_upload_time_so_no_probe_is_needed(env):
    local = os.path.join(env.t, "chunk_000.mkv")
    Path(local).write_bytes(clip(3.0, 0))
    env.put(f"{FOLDER}/chunk_000.mkv", clip(3.0, 0))
    conn, sftp, error = await server._connect_vod_sftp(OWNER)
    assert not error
    try:
        await server._vod_record_chunk_duration(OWNER, sftp, f"/v/{FOLDER}/chunk_000.mkv", local)
        await server._vod_record_chunk_duration(OWNER, sftp, "/elsewhere/x/chunk_000.mkv", local)   # not ours: ignored
        await server._vod_record_chunk_duration(OWNER, sftp, "/v/chunk_000.mkv", local)              # no session folder
    finally:
        conn.close()
    assert len(env.cache.durations) == 1
    spawned = len(env.spawned)
    r = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
    assert r.status == 200, "all durations known: offered at once, without a preparing state"
    assert abs(parse(await r.text())[1][0][1] - 3.0) < 0.25 and len(env.spawned) == spawned
    # a broken cache or ffprobe never fails the upload path
    with mock.patch.object(server, "_vod_play_cache", None):
        await server._vod_record_chunk_duration(OWNER, None, f"/v/{FOLDER}/chunk_000.mkv", local)


@with_env
async def test_deleting_a_chunk_forgets_its_duration_and_the_playlist_follows_the_folder(env):
    put_session(env, durations=[2.0, 3.0])
    assert (await playlist(env)).status == 200
    assert len(env.cache.durations) == 2
    env.cache.purge(owner=OWNER, path=f"{FOLDER}/chunk_000.mkv")
    os.unlink(env.remote.path(f"/v/{FOLDER}/chunk_000.mkv"))
    r = await playlist(env)
    assert r.status == 200 and [n for n, _d in parse(await r.text())[1]] == ["chunk_001.ts"]


@with_env
async def test_playback_off_and_a_stream_key_are_refused_like_the_single_chunk_route(env):
    put_session(env)
    env.db.settings["vod_play_cache_mb"] = "0"
    r = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
    assert r.status == 503 and (await r.json())["code"] == "playback_off"
    assert (await segment(env, "chunk_000.ts")).status == 503


@with_env
async def test_a_session_segment_does_not_make_the_single_chunk_status_ready(env):
    put_session(env, durations=[2.0, 3.0])
    assert (await playlist(env)).status == 200
    assert (await segment(env, "chunk_000.ts")).status == 200
    while [j for j in server._vod_play_jobs.values() if j["finished"] is None]:
        await asyncio.sleep(0.1)
    server._vod_play_jobs.clear()
    assert any(e["kind"] == "ts" and e["path"] == f"{FOLDER}/chunk_000.mkv" for e in env.cache.entries.values())
    code, body = await env.status(f"{FOLDER}/chunk_000.mkv")
    assert body["state"] == "idle", body                 # a TS segment is not an MP4 a <video> could play
    assert (await env.play(f"{FOLDER}/chunk_000.mkv")).status == 200
    assert (await env.status(f"{FOLDER}/chunk_000.mkv"))[1]["state"] == "ready"


@with_env
async def test_a_chunk_that_changed_while_its_job_runs_gets_its_own_job_never_the_old_ones_state(env):
    put_session(env, durations=[2.0, 3.0])
    assert (await playlist(env)).status == 200
    name = f"{FOLDER}/chunk_001.mkv"
    jobkey = (OWNER, name, "ts")
    gate = asyncio.Event()
    real_pull = server._vod_play_pull

    async def gated(*a, **k):
        await gate.wait()
        return await real_pull(*a, **k)

    with mock.patch.object(server, "VOD_SESSION_SEG_WAIT", 0.05), mock.patch.object(server, "_vod_play_pull", gated):
        r = await segment(env, "chunk_001.ts")
        assert r.status == 503
        old = server._vod_play_jobs[jobkey]
        old_key = old["key"]
        # the chunk is replaced on the storage by a longer one while the old job is still running
        data, newer = clip(4.0, 9), int(time.time()) + 100
        env.put(name, data, mtime=newer)
        r = await segment(env, "chunk_001.ts")
        assert r.status == 503 and (await r.json())["state"] == "preparing"
        new = server._vod_play_jobs[jobkey]
        assert new is not old and new["key"] != old_key, "the new request must not join the job of the other version"
        # an older version asking now, while the newer one is prepared, is told to wait and does not displace it
        env.put(name, clip(2.5, 8), mtime=int(time.time()) + 50)
        r = await segment(env, "chunk_001.ts")
        assert r.status == 503 and (await r.json())["state"] == "busy" and r.headers.get("Retry-After")
        assert server._vod_play_jobs[jobkey] is new
        env.put(name, data, mtime=newer)                  # the newer version is back, exactly as it was
        gate.set()
        got = None
        for _ in range(100):
            await asyncio.sleep(0.2)
            r = await segment(env, "chunk_001.ts")
            if r.status == 200:
                got = await r.read()
                break
            assert r.status == 503, r.status
        assert got
    assert old["state"] == "failed" and old.get("status") == 409, old
    assert new["key"] == server._vod_play_jobs[jobkey]["key"]
    path = os.path.join(env.t, "got.ts")
    Path(path).write_bytes(got)
    assert abs(probe_ts(path)[1] - 4.0) < 0.5, "the segment is the new version"


@with_env
async def test_one_deadline_covers_the_lookup_the_live_checks_and_the_wait_of_a_segment_request(env):
    put_session(env, durations=[2.0, 3.0, 2.0])
    assert (await playlist(env)).status == 200
    server.active_recordings[7] = {"remote_session_dir": f"/v/{FOLDER}", "user_id": OWNER}
    real_live = server._vod_play_is_live_newest
    real_pull = server._vod_play_pull

    async def slow_live(*a, **k):
        await asyncio.sleep(0.9)                         # a slow storage: each live check takes its time
        return await real_live(*a, **k)

    async def slow_pull(*a, **k):
        await asyncio.sleep(10)
        return await real_pull(*a, **k)

    with mock.patch.object(server, "VOD_SESSION_SEG_WAIT", 1.6), mock.patch.object(server, "_vod_play_is_live_newest", slow_live), \
            mock.patch.object(server, "_vod_play_pull", slow_pull):
        t0 = time.time()
        r = await segment(env, "chunk_001.ts")
        took = time.time() - t0
    # route live check 0.9 + the live check of the job start 0.9 + a wait: without one deadline that is 1.8 + 1.6 s
    assert r.status == 503 and r.headers.get("Retry-After"), r.status
    assert took < 2.0, f"the request was held {took:.2f} s for a budget of 1.6 s"


@with_env
async def test_a_slow_listing_cannot_hold_the_playlist_request_past_its_deadline(env):
    put_session(env, durations=[2.0, 3.0])
    real = server._vod_session_listing

    async def slow(*a, **k):
        await asyncio.sleep(10)
        return await real(*a, **k)

    with mock.patch.object(server, "VOD_SESSION_PLAYLIST_DEADLINE", 0.8), mock.patch.object(server, "_vod_session_listing", slow):
        t0 = time.time()
        r = await env.client.get(f"/api/vods/session/{FOLDER}/index.m3u8", headers={"X-U": str(OWNER)})
        took = time.time() - t0
    assert r.status == 503 and r.headers.get("Retry-After") and took < 1.6, (r.status, took)


@with_env
async def test_too_many_chunks_being_prepared_answers_503_for_a_segment_not_429(env):
    put_session(env, durations=[2.0, 3.0])
    assert (await playlist(env)).status == 200
    with mock.patch.object(server, "VOD_PLAY_MAX_PER_USER", 0):
        r = await segment(env, "chunk_001.ts")
        assert r.status == 503 and r.headers.get("Retry-After") and (await r.json())["state"] == "busy"
        single = await env.play(f"{FOLDER}/chunk_001.mkv")
        assert single.status == 429                      # the single-chunk route keeps its answer


@with_env
async def test_the_wait_for_a_segment_is_counted_from_the_arrival_of_the_request(env):
    put_session(env, durations=[2.0, 3.0])
    assert (await playlist(env)).status == 200
    real = server._vod_play_remote_stat

    async def slow(*a, **k):
        await asyncio.sleep(1.2)                         # a slow storage lookup eats into the budget
        return await real(*a, **k)

    waits = []
    real_obtain = server._vod_play_obtain

    async def spy(*a, **k):
        waits.append(a[7])
        return await real_obtain(*a, **k)

    with mock.patch.object(server, "VOD_SESSION_SEG_WAIT", 1.5), mock.patch.object(server, "_vod_play_remote_stat", slow), \
            mock.patch.object(server, "_vod_play_obtain", spy):
        t0 = time.time()
        r = await segment(env, "chunk_001.ts")
        took = time.time() - t0
    assert waits and waits[0] <= 0.35, waits               # 1.5 s budget minus the 1.2 s lookup, never the full 1.5 s
    assert r.status in (200, 503) and took < 4, (r.status, took)


def test_the_uploader_removes_a_delivered_chunk_even_when_measuring_it_is_cancelled():
    src = (ROOT / "server.py").read_text()
    for marker in ("await _vod_record_chunk_duration(user_id, sftp, remote_path, str(local_path))",
                   "await _vod_record_chunk_duration(user_id, sftp, final, local)"):
        at = src.index(marker)
        assert "finally:" in src[at:at + 300] and ("unlink()" in src[at:at + 400] or "os.unlink(local)" in src[at:at + 400])


def test_the_session_route_uses_the_same_gate_and_is_registered():
    src = (ROOT / "server.py").read_text()
    assert 'add_get("/api/vods/session/{name:.+}", http_play_session)' in src
    start = src.index("async def http_play_session(")
    body = src[start:src.index("\nasync def ", start + 10)]
    assert "_stream_user_auth(" in body and "authenticate_request(" not in body
    # one job path for both outputs, not a second copy
    assert src.count("asyncio.create_task(_vod_play_job(") == 1
    assert src.count("async def _vod_play_pull(") == 1


@with_env
async def test_a_linked_session_folder_is_404_with_no_count_and_starts_nothing(env):
    """The folder is checked before it is read: a link to a folder of another root gives 404 at the first
    answer (never a 202 that counts what lies there), and no tool is started."""
    put_session(env, durations=[2.0, 2.0, 2.0], folder="Other/2026-01-01", root="/w")
    os.makedirs(env.remote.path("/v/Show"), exist_ok=True)
    os.symlink("../../w/Other/2026-01-01", env.remote.path("/v/Show/2026-03-01"))
    r = await env.client.get("/api/vods/session/Show/2026-03-01/index.m3u8", headers={"X-U": str(OWNER)})
    assert r.status == 404, (r.status, await r.text())
    body = await r.json()
    assert "total" not in body and "chunks" not in body and "state" not in body, body
    assert env.ffmpegs() == 0, env.spawned


@with_env
async def test_the_head_probe_refuses_a_linked_chunk_by_itself(env):
    """The probe's own confinement, tested directly so the folder check cannot hide its removal."""
    env.put("Other/2026-01-01/chunk_000.mkv", clip(2.0), root="/w")
    os.makedirs(env.remote.path("/v/Show"), exist_ok=True)
    os.symlink("../../w/Other", env.remote.path("/v/Show/other"))
    storage = {"remote_path": "/v", "host": "h", "port": 22, "username": "u"}
    try:
        await server._vod_session_probe_head(OWNER, storage, vod_play.storage_ident(storage),
                                             "Show/other/2026-01-01/chunk_000.mkv", 1, 1)
    except server._VodPlayRemoteError as e:
        assert e.status == 404, e.status
    else:
        raise AssertionError("the probe read a chunk outside the root")
    assert env.ffmpegs() == 0, env.spawned


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"ok   {name}")
            except BaseException as e:  # noqa: BLE001
                fails += 1
                import traceback
                traceback.print_exc()
                print(f"FAIL {name}: {e!r}")
    import shutil
    shutil.rmtree(CLIPS, ignore_errors=True)
    shutil.rmtree(tvp.CLIPS, ignore_errors=True)
    print("FAILED" if fails else "all passed")
    sys.exit(1 if fails else 0)
