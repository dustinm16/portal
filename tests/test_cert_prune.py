"""Old server certificate folders: `cert_manager.list_unused_pairs()` and `server.py make-cert --prune`.

Every "Use the portal's own certificate authority for this server" run leaves a server-* folder with a private key under
data/certs. The list holds the folders nothing uses; the command deletes them only on --yes or a typed word.

A temporary tree stands in for the installation (data/certs, data/ca, certs, .env). Checked: what is kept (named in .env
directly, through a link to the folder, through a link to the file, through a relative path, an additional pair, the
pair the last issue-server run replaced), what is never listed (links, dotted staging folders, folders that are not
certificate pairs, certs/, data/ca), that an unreadable .env lists and deletes nothing, that nothing is deleted without
--yes or the typed word, and the card's count.

Run: venv/bin/python -B tests/test_cert_prune.py   (exit code 0 means pass)
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import exit_guard  # noqa: E402

failures = []
exit_guard.install(failures, "test_cert_prune")
import cert_fixtures as fx  # noqa: E402
import cert_manager as cm  # noqa: E402
import tls_context as tc  # noqa: E402


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  ({detail})" if detail and not cond else ""), flush=True)
    if not cond:
        failures.append(name)


work = Path(tempfile.mkdtemp(prefix="cert-prune-"))
try:
    R = work / "inst"
    certs = R / "data" / "certs"
    ca_dir = R / "data" / "ca"
    legacy = R / "certs"
    env = R / ".env"
    for d in (certs, ca_dir, legacy):
        d.mkdir(parents=True)

    def folder(name, kind="p256", where=None):
        d = (where or certs) / name
        fx.make_pair(d, kind)
        return d

    def pair(d, kind="p256"):
        return str(d / f"{kind}_cert.pem"), str(d / f"{kind}_key.pem")

    def write_env(**kv):
        env.write_text("JWT_SECRET=x\n" + "".join(f"{k}={v}\n" for k, v in kv.items()))

    def names(lst=None, **kw):
        kw.setdefault("also_named", [])
        kw.setdefault("protect", [])
        kw.setdefault("also_text", [])
        return sorted(f["name"] for f in (lst if lst is not None else cm.list_unused_pairs(str(certs), str(env), **kw)))

    # --- the fixtures
    used = folder("server-20260101-000001-0001")          # named by .env directly
    via_dir_link = folder("server-20260101-000002-0002")  # named through a link to the folder
    via_file_link = folder("server-20260101-000003-0003")  # named through a link to the file
    via_rel = folder("server-20260101-000004-0004")       # named through a relative path
    via_dots = folder("server-20260101-000005-0005")      # named through a path with ../
    extra_pq = folder("made-20260101-000006", "p384")     # the additional pair
    old1 = folder("server-20260101-000007-0007", "rsa2048")
    old2 = folder("made-20260102-000000", "p384")
    # things that must never be listed
    (certs / ".issue-abc123").mkdir()
    fx.make_pair(certs / ".issue-abc123", "p256")
    (certs / "notes").mkdir()
    (certs / "notes" / "readme.txt").write_text("not a certificate folder")
    outside = work / "outside-pair"
    fx.make_pair(outside, "p256")
    os.symlink(outside, certs / "linked-folder")
    fx.make_pair(ca_dir, "p256")                           # the CA folder holds a certificate and a key
    (certs / "ca").mkdir()
    fx.make_pair(certs / "ca", "p256")                    # a data/certs/ca (the default of make-cert --ca without a CA dir)
    legacy_pair = folder("old-pair", where=legacy)         # certs/: another place entirely
    odd = folder("server-20260101-000008-0008")           # holds a sub folder: listed, never deleted
    (odd / "sub").mkdir()
    (odd / cm.PREVIOUS_RECORD).write_text("{}")        # the newest server folder has a record: no legacy way-back rule here
    os.symlink(str(via_dir_link), R / "folder-link")
    os.symlink(pair(via_file_link)[0], R / "cert-link.pem")
    os.symlink(pair(via_file_link)[1], R / "key-link.pem")
    (used / cm.PREVIOUS_RECORD).write_text("{}")           # the newest server folder has a record: no legacy rule in this part
    stat_before = {p: p.read_bytes() for p in certs.rglob("*") if p.is_file()}

    write_env(SSL_CERT=pair(used)[0], SSL_KEY=pair(used)[1],
              SSL_PQ_CERT=pair(extra_pq, "p384")[0], SSL_PQ_KEY=pair(extra_pq, "p384")[1])
    got = names()
    check("a folder .env names (SSL_CERT/SSL_KEY, and the additional pair) is kept",
          "server-20260101-000001-0001" not in got and "made-20260101-000006" not in got, str(got))
    check("unused folders are listed, the unexpected one flagged and not deletable",
          got == sorted(["server-20260101-000002-0002", "server-20260101-000003-0003", "server-20260101-000004-0004",
                         "server-20260101-000005-0005", "server-20260101-000007-0007", "made-20260102-000000",
                         "server-20260101-000008-0008"]), str(got))
    by = {f["name"]: f for f in cm.list_unused_pairs(str(certs), str(env), also_named=[], protect=[], also_text=[])}
    check("each entry has a creation time, a key type and the key flag",
          by["made-20260102-000000"]["key_types"] == ["ECDSA P-384"] and by["server-20260101-000007-0007"]["key_types"] == ["RSA 2048"]
          and by["made-20260102-000000"]["created"].endswith("UTC") and by["made-20260102-000000"]["has_key"] is True, str(by["made-20260102-000000"]))
    check("a folder with a sub folder is listed but not deletable", by["server-20260101-000008-0008"]["deletable"] is False)
    check("a link, a dotted staging folder, a folder with no certificate and a data/certs/ca folder are never listed",
          not {"linked-folder", ".issue-abc123", "notes", "ca"} & set(got), str(got))

    write_env(SSL_CERT=str(R / "folder-link" / "p256_cert.pem"), SSL_KEY=str(R / "folder-link" / "p256_key.pem"))
    check("a pair named through a link to its folder is kept", "server-20260101-000002-0002" not in names(), str(names()))
    write_env(SSL_CERT=str(R / "cert-link.pem"), SSL_KEY=str(R / "key-link.pem"))
    check("a pair named through links to its files is kept", "server-20260101-000003-0003" not in names(), str(names()))
    write_env(SSL_CERT="data/certs/server-20260101-000004-0004/p256_cert.pem", SSL_KEY="data/certs/server-20260101-000004-0004/p256_key.pem")
    check("a pair named by a relative path is kept", "server-20260101-000004-0004" not in names(), str(names()))
    write_env(SSL_CERT="./data/../data/certs/server-20260101-000005-0005/p256_cert.pem",
              SSL_KEY="certs/../data/certs/server-20260101-000005-0005/p256_key.pem")
    check("a pair named through ../ is kept", "server-20260101-000005-0005" not in names(), str(names()))
    write_env(SSL_CERT=pair(used)[0], SSL_KEY=pair(used)[1],
              SSL_PQ_CERT=pair(extra_pq, "p384")[0], SSL_PQ_KEY=pair(extra_pq, "p384")[1])
    check("the running server's own values (also_named) keep a folder too",
          "made-20260102-000000" not in names(also_named=[pair(old2, "p256")[0]]), str(names(also_named=[pair(old2, "p256")[0]])))
    check("protect keeps a folder (certs/, data/ca, or a folder holding or inside one)",
          "made-20260102-000000" not in names(protect=[str(old2)])
          and "made-20260102-000000" not in names(protect=[str(old2 / "sub")]) and "made-20260102-000000" in names())

    # --- .env that cannot be read
    for label in ("missing", "a folder"):
        saved = env.read_bytes() if env.exists() and env.is_file() else b""
        if env.exists() and env.is_file():
            env.unlink()
        if label == "a folder":
            env.mkdir()
        lines = []
        try:
            cm.list_unused_pairs(str(certs), str(env), also_named=[], protect=[], also_text=[])
            check(f"an unreadable .env ({label}) refuses to list", False)
        except cm.CertError as e:
            check(f"an unreadable .env ({label}) refuses to list", "could not be read" in str(e), str(e))
        rc = cm.cli_prune(str(certs), str(env), also_named=[], protect=[], also_text=[], assume_yes=True, echo=lines.append)
        check(f"an unreadable .env ({label}): the command exits 1 and deletes nothing even with --yes",
              rc == 1 and old1.exists() and old2.exists() and any("could not be read" in x for x in lines), (rc, lines))
        if env.is_dir():
            env.rmdir()
        env.write_bytes(saved)
    env.write_bytes(b"\xff\xfe not utf-8\n")
    try:
        cm.list_unused_pairs(str(certs), str(env), also_named=[], protect=[], also_text=[])
        check("an .env that is not text refuses to list", False)
    except cm.CertError:
        check("an .env that is not text refuses to list", True)
    write_env(SSL_CERT=pair(used)[0], SSL_KEY=pair(used)[1],
              SSL_PQ_CERT=pair(extra_pq, "p384")[0], SSL_PQ_KEY=pair(extra_pq, "p384")[1])

    # --- the command
    lines = []
    rc = cm.cli_prune(str(certs), str(env), also_named=[], protect=[], also_text=[], echo=lines.append)
    check("no --yes and no terminal: it lists, deletes nothing and exits 2",
          rc == 2 and old1.exists() and old2.exists() and any("Nothing was deleted" in x for x in lines)
          and any("server-20260101-000007-0007" in x and "RSA 2048" in x and "created" in x for x in lines), (rc, lines))
    lines = []
    rc = cm.cli_prune(str(certs), str(env), also_named=[], protect=[], also_text=[], ask=lambda q: "no", echo=lines.append)
    check("a wrong typed word deletes nothing", rc == 2 and old1.exists() and old2.exists(), (rc, lines))
    lines = []
    rc = cm.cli_prune(str(certs), str(env), ask=lambda q: "delete", echo=lines.append,
                      also_named=[], protect=[str(ca_dir), str(legacy)], also_text=[])
    gone = [n for n in ("server-20260101-000007-0007", "made-20260102-000000", "server-20260101-000002-0002",
                        "server-20260101-000003-0003", "server-20260101-000004-0004", "server-20260101-000005-0005") if (certs / n).exists()]
    check("the typed word deletes the unused folders and says so", rc == 0 and not gone and sum(x.startswith("Deleted ") for x in lines) == 6, (rc, gone, lines))
    check("the folder named in .env, the unexpected-content folder, the link, the staging folder, the plain folder, certs/ and data/ca stay",
          used.exists() and odd.exists() and (certs / "linked-folder").is_symlink() and (outside / "p256_key.pem").exists()
          and (certs / ".issue-abc123").exists() and (certs / "notes").exists() and (certs / "ca").exists()
          and legacy_pair.exists() and (ca_dir / "p256_key.pem").exists() and (extra_pq / "p384_key.pem").exists(), "")
    check("every file of the kept folders is byte for byte as before",
          all(p.read_bytes() == b for p, b in stat_before.items() if p.exists()) and
          all(p.exists() for p in stat_before if p.parent in (used, extra_pq, odd)), "")
    lines = []
    rc = cm.cli_prune(str(certs), str(env), also_named=[], protect=[], also_text=[], assume_yes=True, echo=lines.append)
    check("--yes with only a folder of unexpected content left lists it and deletes nothing (exit 2)", rc == 2 and odd.exists(), (rc, lines))
    shutil.rmtree(odd)
    fx.make_pair(certs / "made-20260103-000000", "p256")
    lines = []
    rc = cm.cli_prune(str(certs), str(env), also_named=[], protect=[], also_text=[], assume_yes=True, echo=lines.append)
    check("--yes deletes without asking", rc == 0 and not (certs / "made-20260103-000000").exists(), (rc, lines))
    lines = []
    rc = cm.cli_prune(str(certs), str(env), also_named=[], protect=[], also_text=[], assume_yes=True, echo=lines.append)
    check("nothing to do: exit 0", rc == 0 and any("No unused" in x for x in lines), (rc, lines))
    check("a certs folder that does not exist lists nothing", cm.list_unused_pairs(str(work / "nowhere"), str(env), also_named=[], protect=[], also_text=[]) == [])

    # --- the way back, through the real issue-server code
    shutil.rmtree(certs)
    certs.mkdir()
    cm.create_ca(str(ca_dir), overwrite=True)
    old_c, old_k = cm.generate_self_signed_cert("old.example.org", str(legacy), stem="legacy")
    write_env(SSL_CERT=old_c, SSL_KEY=old_k, CERT_METHOD="selfsigned")

    def issue():
        e = cm._env_read(env.read_text())
        prev = {"cert": e["SSL_CERT"], "key": e["SSL_KEY"]}
        return tc.issue_server_certificates(ca_dir, certs, str(env), "portal.example.org", "", prev)

    import time
    r1 = issue()
    time.sleep(1.05)               # the run time in a folder name is in seconds
    rec = Path(r1["folder"]) / cm.PREVIOUS_RECORD
    check("issue-server writes what it replaced inside the new folder, owner only",
          rec.is_file() and (rec.stat().st_mode & 0o777) == 0o600 and old_c in rec.read_text(), rec.read_text() if rec.exists() else "")
    check("after the first run nothing is unused (the new pair is in .env, the old one is in certs/)", names() == [], str(names()))
    r2 = issue()
    time.sleep(1.05)
    check("after the second run the first server pair is the way back: kept", names() == [], str(names()))
    r3 = issue()
    n3 = names()
    check("after the third run the first pair is listed and the second (the way back) is kept",
          n3 == [Path(r1["folder"]).name], (n3, Path(r2["folder"]).name))
    lines = []
    cm.cli_prune(str(certs), str(env), also_named=[], protect=[], also_text=[], echo=lines.append)
    check("the command says which pair it keeps as the way back", any("way back" in x and Path(r2["folder"]).name in x for x in lines), lines)
    # a file added to an OLDER server folder changes that folder's own time: the order of the runs is the one in the names
    (Path(r1["folder"]) / "added-later.txt").write_text("x")
    check("a file added to an older server folder does not change which pair is the way back",
          names() == [Path(r1["folder"]).name], str(names()))
    os.unlink(Path(r1["folder"]) / "added-later.txt")
    # a generated MediaMTX configuration that names a folder keeps it
    conf = R / "data" / "service_9.conf"
    conf.write_text("serverKey: %s/ecdsa-p256_key.pem\nserverCert: %s/ecdsa-p256_cert.pem\n" % (r1["folder"], r1["folder"]))
    check("a folder a generated MediaMTX configuration names is kept, one it does not name is listed",
          names(also_text=[str(conf)]) == [] and names() == [Path(r1["folder"]).name] and names(also_text=[]) == [Path(r1["folder"]).name], str(names(also_text=[str(conf)])))
    conf.write_text("serverKey: %s-other/k.pem\n" % r1["folder"])
    check("a folder whose name only starts like the one in the configuration is not kept by it", names(also_text=[str(conf)]) == [Path(r1["folder"]).name])
    conf.unlink()
    # a legacy newest folder (no record, as 1.28.0 made them): the one before it is kept
    os.unlink(Path(r3["folder"]) / cm.PREVIOUS_RECORD)
    check("a newest folder without a record guesses no way back: the newest folder nothing uses stays, the older one is listed",
          names() == [Path(r1["folder"]).name], str(names()))
    lines = []
    cm.cli_prune(str(certs), str(env), also_named=[], protect=[], also_text=[], echo=lines.append)
    check("the listing says which folder was kept for want of a record",
          any(x.startswith("Kept: " + Path(r2["folder"]).name) and "no record of which pair came before" in x for x in lines), lines)
    (Path(r3["folder"]) / cm.PREVIOUS_RECORD).write_text("{}")      # back to a normal newest folder
    shutil.rmtree(r1["folder"])
    # the .env lock: prune waits for a writer, and judges .env after the wait
    import fcntl
    import threading
    fx.make_pair(certs / "made-20260105-000000", "p256")
    victim = certs / "made-20260105-000000"
    box = {}

    def holder():
        with cm._env_lock(Path(os.path.realpath(env))):
            box["locked"] = time.time()
            time.sleep(1.2)
            # the writer (issue-server) names the folder while it holds the lock
            cm.update_env_values(str(env), {"SSL_CERT": str(victim / "p256_cert.pem"), "SSL_KEY": str(victim / "p256_key.pem")})
            box["released"] = time.time()

    t = threading.Thread(target=holder)
    t.start()
    while "locked" not in box:
        time.sleep(0.02)
    res = cm.prune_unused_pairs(str(certs), str(env), also_named=[], protect=[], also_text=[])
    done = time.time()
    t.join()
    check("prune waits for the holder of .env.lock and then reads .env again: the folder the writer just named is not deleted",
          done >= box["released"] - 0.01 and victim.exists() and "made-20260105-000000" not in res["deleted"], (res, done - box["released"]))
    check("prune deletes only what was confirmed (a folder that appeared after the listing stays)",
          (lambda: (fx.make_pair(certs / "made-20260106-000000", "p256"),
                    cm.prune_unused_pairs(str(certs), str(env), also_named=[], protect=[], also_text=[], only={"nothing-like-this"}),
                    (certs / "made-20260106-000000").exists())[2])())
    # issue-server holds the lock from the move of the folder to the .env write
    held = {}
    real_update = cm.update_env_values

    def spy_update(path, values):
        probe = os.open(str(Path(os.path.realpath(path)).with_name(".env.lock")), os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held["blocked"] = False
        except OSError:
            held["blocked"] = True
        finally:
            os.close(probe)
        return real_update(path, values)
    cm.update_env_values = spy_update
    try:
        e = cm._env_read(env.read_text())
        tc.issue_server_certificates(ca_dir, certs, str(env), "portal.example.org", "", {"cert": e["SSL_CERT"], "key": e["SSL_KEY"]})
    finally:
        cm.update_env_values = real_update
    check("issue-server holds .env.lock while it writes .env (another process cannot take it then)", held.get("blocked") is True, str(held))
    # the card's facts
    import server  # noqa: E402
    server.Config.DATA_CERTS_DIR = str(certs)
    server.Config.SSL_CERT, server.Config.SSL_KEY = r3["cert"], r3["key"]
    server.Config.SSL_PQ_CERT = server.Config.SSL_PQ_KEY = ""
    server.Config.CA_DIR = str(ca_dir)
    fx.make_pair(certs / "made-20260104-000000", "p256")
    facts = server._unused_certificates_facts(str(env))
    expect = len(cm.list_unused_pairs(str(certs), str(env), also_named=[server.Config.SSL_CERT, server.Config.SSL_KEY], protect=[str(ca_dir)], also_text=[]))
    check("the card facts are a count (what list_unused_pairs finds) and the command, no names or paths",
          set(facts) == {"count", "command"} and facts["count"] == expect and expect >= 1 and "make-cert --prune" in facts["command"], str((facts, expect)))
    check("the card facts say None, and still carry the command, when .env cannot be read",
          server._unused_certificates_facts(str(work / "no-such-env")) == {"count": None, "command": cm.PRUNE_COMMAND})
    check("the text for the card and check-tls names the count and the command",
          ("%d folder" % facts["count"]) in tc.unused_certificates_text(facts) and "under data/certs" in tc.unused_certificates_text(facts)
          and cm.PRUNE_COMMAND in tc.unused_certificates_text(facts))
    fake = {"interpreter": "Python", "openssl": "OpenSSL", "hybrid_key_exchange": "x", "hybrid_basis": "version", "hybrid_detail": {},
            "key_exchange_groups": {"mode": "library default", "reason": "r"}, "primary_certificate": {}, "additional_chain": {"status": "not configured"},
            "certificate_authority": {"present": False}, "outbound_ssh": {}, "media": {"note": "m"}, "not_post_quantum": ["one", "two"], "notes": []}
    plain = tc.format_status(fake).splitlines()
    fake["unused_certificates"] = {"count": 2, "command": cm.PRUNE_COMMAND}
    shown = tc.format_status(fake).splitlines()
    check("check-tls shows one line for the old folders (after Restart pending, before the list of what is not changed) only when there are some",
          len(shown) == len(plain) + 1 and "Old certificate folders" in shown[[i for i, x in enumerate(shown) if "Restart pending" in x][0] + 1]
          and "2 folders under data/certs" in "\n".join(shown) and not any("Old certificate folders" in x for x in plain))
    # the command line (the worktree has no .env: an unreadable .env is the case to see end to end)
    import subprocess
    root = Path(__file__).resolve().parent.parent
    def cli(*args):
        r = subprocess.run([sys.executable, "-B", str(root / "server.py"), "make-cert", *args], cwd=str(root), capture_output=True, text=True, timeout=120)
        return r.returncode, r.stdout + r.stderr
    if not (root / ".env").exists():
        rc, out = cli("--prune", "--yes")
        check("server.py make-cert --prune --yes with no readable .env exits 1 and says so", rc == 1 and "could not be read" in out, (rc, out[-200:]))
    rc, out = cli("--prune", "--install")
    check("--prune stands alone (exit 2)", rc == 2 and "stands alone" in out, (rc, out[-200:]))
    rc, out = cli("--yes")
    check("--yes without --prune is refused (exit 2)", rc == 2 and "only goes with --prune" in out, (rc, out[-200:]))
    # --- the way back of the pair .env names now, when it is not the newest folder (1.28.1 review)
    import json
    shutil.rmtree(certs)
    certs.mkdir()
    fold_c = folder("server-20260301-000001-aaaa")        # the oldest: what A replaced
    fold_a = folder("server-20260301-000002-bbbb")        # named in .env now (an older pair put back)
    fold_b = folder("server-20260301-000003-cccc")        # the newest, never installed
    (fold_a / cm.PREVIOUS_RECORD).write_text(json.dumps({"cert": pair(fold_c)[0], "key": pair(fold_c)[1]}))
    (fold_b / cm.PREVIOUS_RECORD).write_text(json.dumps({"cert": pair(fold_a)[0], "key": pair(fold_a)[1]}))
    write_env(SSL_CERT=pair(fold_a)[0], SSL_KEY=pair(fold_a)[1])
    check("the pair .env names is not the newest: the pair its own record names is kept as its way back, only the unused newest is listed",
          names() == [fold_b.name], str(names()))
    res = cm.prune_unused_pairs(str(certs), str(env), also_named=[], protect=[], also_text=[])
    check("prune does not delete the pair the current pair's record names",
          fold_c.exists() and fold_a.exists() and res["deleted"] == [fold_b.name], str((res, sorted(os.listdir(certs)))))
    # the additional pair's record counts too
    fold_d = folder("made-20260301-000004", "p384")
    fold_e = folder("server-20260301-000000-dddd")
    (fold_d / cm.PREVIOUS_RECORD).write_text(json.dumps({"cert": pair(fold_e)[0], "key": pair(fold_e)[1]}))
    write_env(SSL_CERT=pair(fold_a)[0], SSL_KEY=pair(fold_a)[1], SSL_PQ_CERT=pair(fold_d, "p384")[0], SSL_PQ_KEY=pair(fold_d, "p384")[1])
    check("a record named by the additional pair .env points at keeps its folder too", names() == [], str(names()))

finally:
    shutil.rmtree(work, ignore_errors=True)

if failures:
    print(f"\ntest_cert_prune: {len(failures)} FAILED: " + "; ".join(failures))
    sys.exit(1)
print("\ntest_cert_prune: all checks passed")
