# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.41: app updates and filter packs come from an ordered list of channels
(the repo's new home, its jsDelivr mirror, www.paxpeace.com, then the repo's
previous home). Every channel is verified exactly the same way, so the order only
decides where Pax asks first: a channel that is down, or answers with something
not signed by a pinned key, is skipped, and nothing unsigned or older is taken."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import filter_lists as fl  # noqa: E402
import pax_signing  # noqa: E402
import pax_update as pu  # noqa: E402
import test_v0819_filter_pack as fp  # noqa: E402
import test_v08_lists as lists_base  # noqa: E402
from test_v08_update import SEED, publish, setup  # noqa: E402

NEW = "PaxTechnologiesRDNVentures/pax-apple"
OLD = "paxtechnologies/pax-apple"

APP_CHANNELS = [
    f"https://github.com/{NEW}/releases/latest/download/pax-update.json",
    f"https://cdn.jsdelivr.net/gh/{NEW}@releases/pax-update.json",
    "https://www.paxpeace.com/updates/pax-update.json",
    "https://codeberg.org/paxpeace/pax-apple/releases/download/latest/pax-update.json",   # v0.8.43
    f"https://github.com/{OLD}/releases/latest/download/pax-update.json",
    f"https://cdn.jsdelivr.net/gh/{OLD}@releases/pax-update.json",
]
PACK_CHANNELS = [
    f"https://github.com/{NEW}/releases/download/filter-pack/",
    f"https://cdn.jsdelivr.net/gh/{NEW}@filter-packs/",
    "https://www.paxpeace.com/filter-packs/",
    "https://api.paxpeace.com/filter-packs/",           # v0.8.43: Pax's own server
    "https://codeberg.org/paxpeace/pax-apple/releases/download/filter-pack/",          # v0.8.43
    f"https://github.com/{OLD}/releases/download/filter-pack/",
    f"https://cdn.jsdelivr.net/gh/{OLD}@filter-packs/",
]


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ------------------------------------------------------------------ the lists
def test_app_update_channels_in_order():
    assert pu.MANIFEST_URLS == APP_CHANNELS
    assert pu.REPO_SLUG == NEW


def test_swift_app_lists_the_same_channels_in_the_same_order():
    src = (REPO / "mac-app/Sources/PaxCore/Updates.swift").read_text()
    block = src.split("public static let manifestURLs = [", 1)[1].split("]", 1)[0]
    assert re.findall(r'URL\(string: "([^"]+)"\)', block) == APP_CHANNELS


def test_filter_pack_channels_in_order():
    assert fl.PACK_BASES == PACK_CHANNELS
    assert fl.LISTS_BASES is fl.PACK_BASES
    assert all(b.startswith("https://") and b.endswith("/") for b in fl.PACK_BASES)


def test_new_slug_everywhere_the_repo_is_named():
    for rel in ("scripts/sign-release.py", "lists/loop/loop_util.py"):
        text = (REPO / rel).read_text()
        assert NEW in text and OLD not in text, rel


# ---------------------------------------------------------------- app updates
def _publish_to(s, url, **kw):
    publish(s, **kw)
    s.urls[url] = s.urls.pop("https://releases.test/pax-update.json")


def test_app_update_falls_through_to_the_first_channel_with_a_signed_manifest(tmp_path):
    up, s, notes, logs, app, gbin = setup(tmp_path)
    up.urls = list(pu.MANIFEST_URLS)
    # (a) down (nothing there), (b) tampered, (c) the website: valid -> used; (d) never asked.
    _publish_to(s, APP_CHANNELS[1], tamper=True)
    _publish_to(s, APP_CHANNELS[2], version="0.8.2")
    _publish_to(s, APP_CHANNELS[3], version="0.8.3")
    m = up.fetch_manifest()
    assert m["version"] == "0.8.2"
    assert any("PAX-UPDATE-002" in x and APP_CHANNELS[1] in x for x in logs)


def test_app_update_first_channel_wins_when_it_answers(tmp_path):
    up, s, *_ = setup(tmp_path)
    up.urls = list(pu.MANIFEST_URLS)
    _publish_to(s, APP_CHANNELS[0], version="0.8.1")
    _publish_to(s, APP_CHANNELS[2], version="0.8.2")
    assert up.fetch_manifest()["version"] == "0.8.1"


def test_old_home_is_the_last_fallback(tmp_path):
    up, s, *_ = setup(tmp_path)
    up.urls = list(pu.MANIFEST_URLS)
    _publish_to(s, APP_CHANNELS[-1], version="0.8.1")
    assert up.fetch_manifest()["version"] == "0.8.1"


def test_no_channel_signed_means_no_update(tmp_path):
    up, s, *_ = setup(tmp_path)
    up.urls = list(pu.MANIFEST_URLS)
    for u in APP_CHANNELS:
        _publish_to(s, u, seed=b"\x09" * 32)          # signed, but not by a pinned key
    with pytest.raises(pu.UpdateError) as e:
        up.fetch_manifest()
    assert e.value.code == "PAX-UPDATE-001"


def test_an_older_manifest_from_a_fallback_is_still_refused(tmp_path):
    up, s, *_ = setup(tmp_path)
    up.urls = list(pu.MANIFEST_URLS)
    _publish_to(s, APP_CHANNELS[3], version="0.8.1")
    st = up.state()
    st["highest_seen"] = "0.8.5"
    up._save(st)
    out = up.check(force=True)
    assert "PAX-UPDATE-003" in (out.get("last_error") or "")
    assert out["state"] != "trial"


# ----------------------------------------------------------------- filter packs
@pytest.fixture
def pinned(monkeypatch):
    monkeypatch.setattr(pax_signing, "FILTER_PUBLIC_KEYS_HEX", [fp.PUB.hex()])


def _rebase(urls, base):
    return {base + u[len(lists_base.BASE):]: v for u, v in urls.items()}


def test_filter_pack_falls_through_to_the_website_copy(tmp_path, pinned):
    b, man = lists_base.make_bundle(tmp_path, fp.BLOCK)
    st = lists_base.store(tmp_path, b)
    good = fp.pack(man, "2026.1227.1", {"pax-block": lists_base.gz(fp.BLOCK + ["one.example"])})
    bad = fp.pack(man, "2026.1227.9", {"pax-block": lists_base.gz(fp.BLOCK + ["two.example"])}, seed=b"\x09" * 32)
    urls = {}
    urls.update(_rebase(bad, PACK_CHANNELS[1]))        # (b) wrong key: refused
    urls.update(_rebase(good, PACK_CHANNELS[2]))       # (c) the website copy
    rep = st.update(fp.fetcher(urls))                  # default bases = PACK_BASES
    assert rep["ok"] and rep.get("version") == "2026.1227.1", rep
    assert "pax-block" in rep["changed"]


def test_filter_pack_from_the_old_home_only_when_the_rest_are_down(tmp_path, pinned):
    b, man = lists_base.make_bundle(tmp_path, fp.BLOCK)
    st = lists_base.store(tmp_path, b)
    good = fp.pack(man, "2026.1227.2", {"pax-block": lists_base.gz(fp.BLOCK + ["one.example"])})
    rep = st.update(fp.fetcher(_rebase(good, PACK_CHANNELS[-2])))
    assert rep["ok"] and rep.get("version") == "2026.1227.2", rep


# ------------------------------------------------- signing + the website copy
def test_signed_parts_list_names_the_website_copy_last(tmp_path):
    sr = _load("sign_release", "scripts/sign-release.py")
    z = tmp_path / "Pax-0.8.41.zip"
    z.write_bytes(b"PK" + b"x" * 5000)
    parts = sr.split_zip(z, tmp_path / "parts", 2000)
    jsd = f"https://cdn.jsdelivr.net/gh/{NEW}@releases/parts/0.8.41/"
    gh = f"https://github.com/{NEW}/releases/download/v0.8.41/"
    p = sr.build_payload(z, "0.8.41", "0.8.0", None, [], None, parts, [jsd, gh])
    assert p["parts"]["base_urls"] == [jsd, gh, "https://codeberg.org/paxpeace/pax-apple/releases/download/v0.8.41/",
                                       "https://www.paxpeace.com/updates/parts/0.8.41/"]
    assert p["url"] == f"https://github.com/{NEW}/releases/download/v0.8.41/Pax-0.8.41.zip"
    p2 = sr.build_payload(z, "0.8.41", "0.8.0", None, [], None, parts, [jsd], website=False, codeberg=False)
    assert p2["parts"]["base_urls"] == [jsd]
    pu.validate_manifest(p)
    assert sr.PART_SIZE < 20 * 1000 * 1000 < 25 * 1024 * 1024    # fits jsDelivr and Cloudflare Pages


def test_stage_website_mirror_copies_only_verified_files(tmp_path, monkeypatch):
    sr = _load("sign_release", "scripts/sign-release.py")
    sm = _load("stage_website_mirror", "scripts/stage-website-mirror.py")
    import ed25519
    monkeypatch.setattr(pax_signing, "PUBLIC_KEYS_HEX", [ed25519.public_key(SEED).hex()])
    z = tmp_path / "Pax-0.8.41.zip"
    z.write_bytes(b"PK" + b"y" * 7000)
    parts = sr.split_zip(z, tmp_path / "parts", 3000)
    payload = sr.build_payload(z, "0.8.41", "0.8.0", None, [], None, parts,
                               [f"https://cdn.jsdelivr.net/gh/{NEW}@releases/parts/0.8.41/"])
    man = tmp_path / "pax-update.json"
    man.write_text(json.dumps(pax_signing.sign_document(payload, SEED)))
    out = tmp_path / "site"
    assert sm.main(["--out", str(out), "--manifest", str(man), "--parts-dir", str(tmp_path / "parts")]) == 0
    assert (out / "updates" / "pax-update.json").read_bytes() == man.read_bytes()
    got = sorted(x.name for x in (out / "updates" / "parts" / "0.8.41").iterdir())
    assert got == sorted(p["name"] for p in parts)
    # a changed part is refused
    bad = tmp_path / "parts" / parts[0]["name"]
    bad.write_bytes(b"Z" + bad.read_bytes()[1:])
    with pytest.raises(SystemExit):
        sm.main(["--out", str(tmp_path / "site2"), "--manifest", str(man), "--parts-dir", str(tmp_path / "parts")])
    # a manifest not signed by a pinned key is refused
    man.write_text(json.dumps(pax_signing.sign_document(payload, b"\x09" * 32)))
    with pytest.raises(SystemExit):
        sm.main(["--out", str(tmp_path / "site3"), "--manifest", str(man), "--parts-dir", str(tmp_path / "parts")])
