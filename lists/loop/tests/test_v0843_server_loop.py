# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.43: the nightly filter loop runs on Pax's own server (lists/loop/nightly.py,
lists/loop/server/). Channels, floors (tightening only), publish, the key, the
systemd units and the Caddy addition. No network."""
import base64
import gzip
import json
import os
import stat
import sys
import time
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

LOOP = Path(__file__).resolve().parents[1]
REPO = LOOP.parents[1]
sys.path.insert(0, str(LOOP))
sys.path.insert(0, str(LOOP / "server"))
import loop_util as lu  # noqa: E402
import ed25519  # noqa: E402
import filter_lists as fl  # noqa: E402
import pack  # noqa: E402
import pax_signing  # noqa: E402
import run as loop  # noqa: E402
import nightly  # noqa: E402
import install  # noqa: E402

SEED = bytes(range(40, 72))
PUB = ed25519.public_key(SEED)


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setattr(pax_signing, "FILTER_PUBLIC_KEYS_HEX", [PUB.hex()])
    return SEED.hex()


def lists(block=("a.example", "b.example"), bypass=("p.example",), nrd=("n.example",)):
    return {"pax-block": lu.gz_bytes(list(block), "# block\n"), "pax-bypass": lu.gz_bytes(list(bypass)),
            "pax-nrd": lu.gz_bytes(list(nrd))}


def signed_pack(d: Path, version: str, key_hex: str, **kw) -> dict:
    pack.assemble(d, lists(**kw), version)
    return pack.sign(d, key_hex)


def dir_fetch(mapping):
    """fetch() over {base: directory or exception}."""
    def fetch(url):
        for base, where in mapping.items():
            if url.startswith(base):
                if isinstance(where, Exception):
                    raise where
                p = Path(where) / url[len(base):]
                if not p.exists():
                    raise urllib.error.HTTPError(url, 404, "nf", {}, None)
                return p.read_bytes()
        raise urllib.error.URLError("unknown host")
    return fetch


# ------------------------------------------------------------ channels
def test_newest_signed_pack_on_any_channel_wins_and_404_is_not_a_reset(tmp_path, key):
    old, new = tmp_path / "old", tmp_path / "new"
    signed_pack(old, "2026.1201.2018", key)
    signed_pack(new, "2026.1227.300", key, block=("a.example", "b.example", "c.example"))
    f = dir_fetch({"https://gh/": urllib.error.HTTPError("x", 404, "nf", {}, None),
                   "https://old/": old, "https://new/": new})
    payload, files, base = pack.fetch_last(["https://gh/", "https://old/", "https://new/"], fetch=f)
    assert payload["version"] == "2026.1227.300" and base == "https://new/"
    assert "c.example" in pack.domains("pax-block", files["pax-block"])


def test_bad_or_unreachable_channels_are_skipped_but_none_reached_raises(tmp_path, key):
    good = tmp_path / "good"
    signed_pack(good, "2026.1201.2018", key)
    bad = tmp_path / "bad"
    pack.assemble(bad, lists(), "2026.1230.1")
    doc = pax_signing.sign_document(json.loads((bad / "payload.json").read_text()), bytes(32),
                                    context=pax_signing.FILTER_CONTEXT)   # not a pinned key
    (bad / fl.PACK_MANIFEST).write_text(json.dumps(doc))
    f = dir_fetch({"https://bad/": bad, "https://down/": urllib.error.URLError("timeout"), "https://good/": good})
    payload, _, base = pack.fetch_last(["https://bad/", "https://down/", "https://good/"], fetch=f)
    assert payload["version"] == "2026.1201.2018" and base == "https://good/"
    with pytest.raises(RuntimeError):
        pack.fetch_last(["https://down/"], fetch=f)
    assert pack.fetch_last(["https://none/"], fetch=dir_fetch({"https://none/": tmp_path / "empty"}))[0] is None


def test_a_local_publish_directory_is_a_channel(tmp_path, key):
    d = tmp_path / "pub"
    signed_pack(d, "2026.1227.300", key)
    payload, _, _ = pack.fetch_last([d.resolve().as_uri() + "/"])
    assert payload["version"] == "2026.1227.300"
    assert pack.fetch_last([(tmp_path / "missing").resolve().as_uri() + "/"])[0] is None


# --------------------------------------------------------------- floors
def test_tightening_only_puts_back_everything_a_floor_blocks():
    new = lists(block=("a.example", "z.example"), bypass=(), nrd=("n2.example",))
    floors = [lists(), {"pax-block": lu.gz_bytes(["live.example"])}]
    out, put_back = pack.tighten_only(new, floors)
    assert pack.domains("pax-block", out["pax-block"]) == {"a.example", "b.example", "z.example", "live.example"}
    assert pack.domains("pax-bypass", out["pax-bypass"]) == {"p.example"}
    assert pack.domains("pax-nrd", out["pax-nrd"]) == {"n.example", "n2.example"}
    assert put_back == {"pax-block": 2, "pax-bypass": 1, "pax-nrd": 1}
    assert gzip.decompress(out["pax-block"]).startswith(b"# block\n")      # header kept
    assert pack.superset_failures(out, floors) == []
    fails = pack.superset_failures(new, floors)
    assert any("pax-block: 2 entries would be removed" in f for f in fails)
    # nothing to put back: the bytes are untouched (reproducible builds stay reproducible)
    same, _ = pack.tighten_only(lists(), [lists(block=("a.example",))])
    assert same["pax-block"] == lists()["pax-block"]


def test_lists_in_use_count_only_when_their_hashes_match(tmp_path):
    d = tmp_path / "in-use"
    d.mkdir()
    data = lu.gz_bytes(["live.example"])
    (d / "pax-block.txt.gz").write_bytes(data)
    (d / "pax-bypass.txt.gz").write_bytes(b"tampered")
    (d / "manifest.json").write_text(json.dumps({"version": "2026.1201.2018", "lists": {
        "pax-block": {"file": "pax-block.txt.gz", "sha256": lu.sha256(data)},
        "pax-bypass": {"file": "pax-bypass.txt.gz", "sha256": "0" * 64}}}))
    man, files = pack.read_in_use(d)
    assert man["version"] == "2026.1201.2018" and set(files) == {"pax-block"}
    assert pack.read_in_use(tmp_path / "nothing") == (None, {})


def _run_args(tmp_path, **kw):
    a = SimpleNamespace(work=str(tmp_path / "w"), state=str(tmp_path / "s"), out=str(tmp_path / "o"),
                        version=None, code="v0.8.43", qps=8.0, ref_budget=10, verify_max=0, adult_n=0,
                        benign_n=0, proxy_n=0, proxy_fresh_n=0, dns_max=0, crawl_max=0,
                        pack_base=["file:///nonexistent/"], floor_dir=[str(tmp_path / "in-use")],
                        require_floor=True)
    a.__dict__.update(kw)
    return a


def test_the_run_refuses_without_the_lists_in_use_and_before_any_network(tmp_path, monkeypatch):
    monkeypatch.setattr(pack, "fetch_last", lambda bases=None: (None, {}, None))
    monkeypatch.setattr(loop, "fetch_sources", lambda *a, **k: pytest.fail("network before the floor check"))
    assert loop.run(_run_args(tmp_path)) == loop.EXIT_REFUSED
    r = json.loads((tmp_path / "o" / "result.json").read_text())
    assert not r["ok"] and "refusing to build without that floor" in r["failures"][0]


def test_the_run_refuses_a_version_that_is_not_newer(tmp_path, monkeypatch):
    d = tmp_path / "in-use"
    d.mkdir()
    ls = lists()
    man = {"version": "2099.101.1", "lists": {}}
    for lid, data in ls.items():
        (d / f"{lid}.txt.gz").write_bytes(data)
        man["lists"][lid] = {"file": f"{lid}.txt.gz", "sha256": lu.sha256(data)}
    (d / "manifest.json").write_text(json.dumps(man))
    monkeypatch.setattr(pack, "fetch_last", lambda bases=None: (None, {}, None))
    monkeypatch.setattr(loop, "fetch_sources", lambda *a, **k: pytest.fail("network"))
    assert loop.run(_run_args(tmp_path, version="2026.1227.300")) == loop.EXIT_REFUSED
    r = json.loads((tmp_path / "o" / "result.json").read_text())
    assert "not newer than 2099.101.1" in r["failures"][0]


# -------------------------------------------------------------- publish
def test_publish_is_atomic_refuses_older_and_prunes(tmp_path, key):
    out1, out2, pub = tmp_path / "o1", tmp_path / "o2", tmp_path / "pub"
    signed_pack(out1, "2026.1227.300", key)
    assert nightly.publish(out1, pub) == "2026.1227.300"
    first = {p.name for p in pub.iterdir()}
    signed_pack(out2, "2026.1228.300", key, block=("a.example", "b.example", "c.example"))
    (out2 / "keep.txt").write_text("")
    assert nightly.publish(out2, pub) == "2026.1228.300"
    names = {p.name for p in pub.iterdir()}
    assert not any(n.startswith(".") for n in names)                       # no temp files left
    old_block = json.loads((out1 / "payload.json").read_text())["lists"]["pax-block"]["object"]
    assert old_block in first and old_block not in names                   # pruned (not in keep.txt)
    assert pack.verify(json.loads((pub / fl.PACK_MANIFEST).read_text()), pub)["version"] == "2026.1228.300"
    with pytest.raises(RuntimeError):
        nightly.publish(out1, pub)                                          # older: refused
    with pytest.raises(RuntimeError):
        nightly.publish(out2, pub)                                          # same: refused
    assert oct(stat.S_IMODE(os.stat(pub / fl.PACK_MANIFEST).st_mode)) == "0o644"


def test_a_published_pack_is_taken_by_the_guard_from_the_server_channel(tmp_path, key):
    sys.path.insert(0, str(REPO / "guard" / "tests"))
    import test_v08_lists as base
    b, man = base.make_bundle(tmp_path, base.BLOCK)
    out, pub = tmp_path / "out", tmp_path / "pub"
    import unittest.mock as um
    with um.patch.object(pack, "bundled_manifest", lambda: man):
        pack.assemble(out, {"pax-block": base.gz(base.BLOCK + ["fresh.example"])}, "2026.1227.300")
        pack.sign(out, key)
        nightly.publish(out, pub)
    st = base.store(tmp_path, b)
    rep = st.update(dir_fetch({fl.SERVER_FILTER_PACKS: pub}), bases=[fl.SERVER_FILTER_PACKS], canary=lambda fs: [])
    assert rep["changed"] == ["pax-block"] and st.load().blocked_by("fresh.example")


def test_the_server_channel_is_tried_after_the_website():
    i = fl.PACK_BASES.index(fl.WEBSITE_FILTER_PACKS)
    assert fl.PACK_BASES[i + 1] == fl.SERVER_FILTER_PACKS == "https://api.paxpeace.com/filter-packs/"
    assert nightly.PUBLIC_BASES == [fl.SERVER_FILTER_PACKS, fl.WEBSITE_FILTER_PACKS]
    rd = (LOOP / "server" / "website-_redirects").read_text().split()
    assert rd == ["/filter-packs/*", "https://api.paxpeace.com/filter-packs/:splat", "302"]


# ------------------------------------------------------------ the night
FAKE_RUN = r'''
import json, os, shutil, sys
out = sys.argv[1]; tpl = sys.argv[2]; ok = sys.argv[3] == "ok"
shutil.copytree(tpl, out)
assert "PAX_FILTER_SIGNING_KEY" not in os.environ and "CREDENTIALS_DIRECTORY" not in os.environ
json.dump({"ok": ok, "version": "2026.1227.300", "failures": [] if ok else ["3 of the 57 everyday UK sites would be blocked"]},
          open(os.path.join(out, "result.json"), "w"))
sys.exit(0 if ok else 3)
'''


def night(tmp_path, monkeypatch, key_text, ok=True, **kw):
    tpl = tmp_path / "tpl"
    if not tpl.exists():
        pack.assemble(tpl, lists(), "2026.1227.300")
        (tpl / "keep.txt").write_text("")
    fake = tmp_path / "fake_run.py"
    fake.write_text(FAKE_RUN)
    monkeypatch.setattr(nightly, "loop_args", lambda a, out: [sys.executable, str(fake), str(out), str(tpl),
                                                               "ok" if ok else "no"])
    kf = tmp_path / "creds" / "pax-filter-key"
    if key_text is not None:
        kf.parent.mkdir(exist_ok=True)
        kf.write_text(key_text)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(kf.parent))
    monkeypatch.setenv("PAX_FILTER_SIGNING_KEY", "must-not-leak")
    root, pub = tmp_path / "root", tmp_path / "pub"
    skip = ["--skip-tests"] if kw.get("skip", True) else []
    code = nightly.main(["run", "--root", str(root), "--publish", str(pub), "--no-public-check",
                         "--in-use", str(tmp_path / "in-use")] + skip + kw.get("extra", []))
    rep = json.loads((root / "last-run.json").read_text())
    return code, rep, pub


def test_a_night_that_passes_is_signed_published_and_recorded(tmp_path, monkeypatch, key):
    code, rep, pub = night(tmp_path, monkeypatch, key)
    assert code == 0 and rep["published"] and rep["version"] == "2026.1227.300"
    assert pack.verify(json.loads((pub / fl.PACK_MANIFEST).read_text()), pub)["version"] == "2026.1227.300"
    packs = json.loads((tmp_path / "root" / "state" / "state" / "packs.json").read_text()) \
        if (tmp_path / "root" / "state" / "state" / "packs.json").exists() else \
        json.loads((tmp_path / "root" / "state" / "packs.json").read_text())
    assert packs[-1]["version"] == "2026.1227.300"


def test_a_refused_night_publishes_nothing(tmp_path, monkeypatch, key):
    code, rep, pub = night(tmp_path, monkeypatch, key, ok=False)
    assert code == nightly.EXIT_REFUSED and not rep["published"]
    assert "UK sites" in rep["failures"][0] and not (pub / fl.PACK_MANIFEST).exists()


def test_a_dry_run_never_signs(tmp_path, monkeypatch, key):
    code, rep, pub = night(tmp_path, monkeypatch, key, extra=["--dry-run"])
    assert code == 0 and not rep["published"] and not (tmp_path / "root" / "out" / fl.PACK_MANIFEST).exists()


def test_a_missing_or_wrong_key_stops_before_any_work(tmp_path, monkeypatch, key):
    code, rep, pub = night(tmp_path, monkeypatch, None)
    assert code == 1 and "credential is missing" in rep["failures"][0] and not (tmp_path / "root" / "out").exists()
    code, rep, pub = night(tmp_path, monkeypatch, bytes(32).hex())
    assert code == 1 and "does not match a pinned filter key" in rep["failures"][0]
    assert bytes(32).hex() not in json.dumps(rep) and not (pub / fl.PACK_MANIFEST).exists()


def test_failing_unit_tests_publish_nothing(tmp_path, monkeypatch, key):
    monkeypatch.setattr(nightly, "run_tests", lambda py, repo: (False, "gate 1: the guard tests failed (1 failed)"))
    code, rep, pub = night(tmp_path, monkeypatch, key, skip=False)
    assert code == nightly.EXIT_REFUSED and "gate 1" in rep["failures"][0] and not pub.exists()


# ------------------------------------------------------------------ key
def test_import_key_accepts_hex_or_base64_stores_hex_root_only(tmp_path, monkeypatch, key):
    import io
    for text in (SEED.hex(), base64.b64encode(SEED).decode(), " " + SEED.hex().upper() + " "):
        dest = tmp_path / "credstore" / "pax-filter-key"
        monkeypatch.setattr(sys, "stdin", io.StringIO(text + "\n"))
        assert nightly.main(["import-key", "--dest", str(dest)]) == 0
        assert dest.read_text().strip() == SEED.hex()
        assert stat.S_IMODE(os.stat(dest).st_mode) == 0o400
        assert stat.S_IMODE(os.stat(dest.parent).st_mode) == 0o700
        os.chmod(dest, 0o600)
    monkeypatch.setattr(sys, "stdin", io.StringIO(bytes(32).hex() + "\n"))
    with pytest.raises(SystemExit, match="not a pinned filter key"):
        nightly.main(["import-key", "--dest", str(tmp_path / "other")])
    assert not (tmp_path / "other").exists()


def test_check_key_prints_only_the_public_half(tmp_path, capsys, key):
    kf = tmp_path / "k"
    kf.write_text(SEED.hex())
    assert nightly.main(["check-key", "--key-file", str(kf)]) == 0
    printed = capsys.readouterr().out
    assert PUB.hex() in printed and SEED.hex() not in printed


# ------------------------------------------------------- systemd + caddy
def test_units_shape():
    svc = (LOOP / "server" / "pax-filter-loop.service").read_text()
    tmr = (LOOP / "server" / "pax-filter-loop.timer").read_text()
    assert "User=paxloop" in svc and "Type=oneshot" in svc and "NoNewPrivileges=yes" in svc
    assert "LoadCredential=pax-filter-key:/etc/credstore/pax-filter-key" in svc
    assert "ProtectSystem=strict" in svc and "ReadWritePaths=/var/lib/pax-loop /var/www/filter-packs" in svc
    assert "ExecStartPre=+/usr/bin/python3 /opt/pax/current/src/lists/loop/nightly.py stage-in-use" in svc
    assert "ExecStart=/opt/pax-loop/venv/bin/python /opt/pax/current/src/lists/loop/nightly.py run" in svc
    assert "PAX_FILTER_SIGNING_KEY" not in svc and "PAX_UPDATE_SIGNING_KEY" not in svc
    assert "OnCalendar=*-*-* 03:00:00 UTC" in tmr and "Persistent=true" in tmr


def test_packs_every_two_weeks():
    # Ruben, 27 Dec 2026: a pack every 2 weeks, not every night. The timer fires daily;
    # the service skips unless the last good run is 13+ days old; only a good run stamps.
    svc = (LOOP / "server" / "pax-filter-loop.service").read_text()
    cond = [l for l in svc.splitlines() if l.startswith("ExecCondition=")]
    assert len(cond) == 1 and "/var/lib/pax-loop/last-success" in cond[0] and "-mmin +18720" in cond[0]
    assert "$$(" in cond[0]                     # systemd must not expand it itself
    assert 18720 == 13 * 24 * 60
    assert "ExecStartPost=/usr/bin/touch /var/lib/pax-loop/last-success" in svc
    assert svc.index("ExecStart=") < svc.index("ExecStartPost=")


def test_the_two_week_check(tmp_path):
    import shutil, subprocess
    if not shutil.which("find"):
        return
    svc = (LOOP / "server" / "pax-filter-loop.service").read_text()
    line = [l for l in svc.splitlines() if l.startswith("ExecCondition=")][0]
    script = line.split("-c ", 1)[1].strip("'").replace("$$", "$").replace("/var/lib/pax-loop", str(tmp_path))
    ok = lambda: subprocess.run(["/bin/sh", "-c", script]).returncode == 0
    stamp = tmp_path / "last-success"
    assert ok()                                 # never run: run
    stamp.touch()
    assert not ok()                             # just ran: skip
    old = time.time() - 12 * 86400
    os.utime(stamp, (old, old))
    assert not ok()                             # 12 days: skip
    old = time.time() - (13 * 86400 + 3600)
    os.utime(stamp, (old, old))
    assert ok()                                 # 13 days and more: run


def test_the_github_filter_workflow_is_gone():
    # GitHub refused Actions that download third-party lists (Dec 2026): the loop
    # never runs there again.
    assert not (REPO / ".github" / "workflows" / "filter-loop.yml").exists()


def test_install_command_has_no_console_unsafe_characters():
    cmd = "python3 /opt/pax/current/src/lists/loop/server/install.py"
    key_cmd = "python3 /opt/pax/current/src/lists/loop/nightly.py import-key"
    assert not set('&|":$') & set(cmd + key_cmd)
    assert (REPO / cmd.split()[1].replace("/opt/pax/current/src/", "")).exists()


CADDY = """api.paxpeace.com {
  encode gzip
  handle /v1/* {
    reverse_proxy 127.0.0.1:8080
  }
  handle {
    respond "Pax escrow" 200
  }
  header -Server
}
dns.paxpeace.com {
  handle {
    respond 404
  }
}
"""


def test_caddy_handler_goes_inside_the_api_site_before_its_catch_all():
    snip = (LOOP / "server" / "caddy-filter-packs.snippet").read_text()
    out = install.add_to_caddyfile(CADDY, snip)
    api = out.split("dns.paxpeace.com {")[0]
    assert api.index("handle /filter-packs/* {") < api.index("handle {\n")
    assert "  handle /filter-packs/* {\n    @manifest path /filter-packs/filter-pack.json\n" in api
    assert "root * /var/www" in api and out.count("handle /filter-packs/*") == 1
    assert install.add_to_caddyfile(out, snip) == out                   # idempotent
    assert out.count("{") == out.count("}")
    with pytest.raises(SystemExit):
        install.add_to_caddyfile("dns.paxpeace.com {\n}\n", snip)


def test_stage_in_use_copies_the_current_lists(tmp_path):
    src = tmp_path / "current"
    src.mkdir()
    (src / "manifest.json").write_text("{}")
    (src / "pax-block.txt.gz").write_bytes(b"x")
    dst = tmp_path / "in-use"
    assert nightly.main(["stage-in-use", "--src", str(src), "--dst", str(dst), "--owner", ""]) == 0
    assert (dst / "pax-block.txt.gz").read_bytes() == b"x"
    assert nightly.main(["stage-in-use", "--src", str(tmp_path / "none"), "--dst", str(dst), "--owner", ""]) == 0
    assert not dst.exists()                    # stale copy removed: the run then refuses


# ------------------------------------------- the two-lists-agree source
def test_consensus_candidates_need_two_sources_and_skip_ranked_names(tmp_path):
    texts = {"list_a": "a2.example\nboth-ab.example\nwww.ranked-sub.top.example\n",
             "list_b": "both-ab.example\n0.0.0.0 b-and-c.example\nwww.ranked-sub.top.example\n",
             "list_c": "b-and-c.example\nonly-c.example\nc-and-checked.example\n"}
    checked = ["c-and-checked.example", "solo.example"]
    got = loop.consensus_candidates(tmp_path, checked, ["top.example"], text=texts.__getitem__)
    assert got == ["b-and-c.example", "both-ab.example", "c-and-checked.example"]


def test_consensus_verdict_is_stricter_than_the_plain_verdict():
    import homepage
    body_only = {"st": 200, "title": "Welcome", "adl": 12}
    assert homepage.verdict(body_only) == "adult"
    assert homepage.consensus_verdict(body_only) == "other"         # body word counts alone: not enough
    assert homepage.consensus_verdict({"st": 200, "title": "Welcome", "rta": True}) == "adult"
    assert homepage.consensus_verdict({"st": 500}) == "down"


def test_dry_run_runs_as_the_loop_user_with_the_credential():
    cmd = install.dry_run_cmd(Path("/opt/pax/current/src"))
    assert cmd[:2] == ["systemd-run", "--wait"] and "paxloop" in cmd and cmd[-2:] == ["run", "--dry-run"]
    assert "LoadCredential=pax-filter-key:/etc/credstore/pax-filter-key" in cmd
