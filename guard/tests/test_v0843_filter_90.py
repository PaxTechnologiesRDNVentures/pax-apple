# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.43: confirmed list additions in the bundled lists, and blog-host country aliases."""
import gzip
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for p in ("guard", "common"):
    sys.path.insert(0, str(REPO / p))
import filter_lists as fl  # noqa: E402
import pax_restricted as pr  # noqa: E402

CONFIRMED = REPO / "lists" / "verified" / "pax-block-confirmed.txt.gz"


def confirmed_names():
    text = gzip.decompress(CONFIRMED.read_bytes()).decode()
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]


def _store(tmp_path):
    return fl.FilterStore(tmp_path, bundled_dir=REPO / "guard" / "filters", plugin_dirs=[],
                          compile_in_subprocess=False, log=lambda m: None).load()


def test_blog_alias():
    assert pr.blog_alias("someblog.blogspot.de") == "someblog.blogspot.com"
    assert pr.blog_alias("someblog.blogspot.com.br") == "someblog.blogspot.com"
    assert pr.blog_alias("someblog.blogspot.co.uk") == "someblog.blogspot.com"
    assert pr.blog_alias("someblog.blogspot.com") is None
    assert pr.blog_alias("blogspot.de") is None
    assert pr.blog_alias("example.de") is None


def _bundled_entries():
    parts = sorted((REPO / "guard" / "filters").glob("pax-block.txt.gz.part-*"))
    text = gzip.decompress(b"".join(p.read_bytes() for p in parts)).decode()
    return [l for l in text.splitlines() if l and not l.startswith("#")]


def test_alias_follows_the_com_entry(tmp_path):
    fs = _store(tmp_path)
    coms = [n for n in _bundled_entries() if n.endswith(".blogspot.com") and n.count(".") == 2][:20]
    assert coms
    for n in coms:
        stem = n[: -len(".blogspot.com")]
        for cc in ("blogspot.fr", "blogspot.com.br", "blogspot.co.uk"):
            assert fs.restricted_by(f"{stem}.{cc}"), (n, cc)


def test_alias_never_blocks_an_open_blog(tmp_path):
    fs = _store(tmp_path)
    assert not fs.restricted_by("pax-test-open-blog-0843.blogspot.de")
    assert not fs.restricted_by("blogspot.de")


def test_bundled_lists_block_confirmed_names(tmp_path):
    fs = _store(tmp_path)
    names = confirmed_names()
    assert len(names) >= 1000
    for n in names[::50]:
        assert fs.restricted_by(n), n
        assert fs.restricted_by("www." + n), n


def test_bundled_version_stays_below_published_packs():
    man = json.loads((REPO / "guard" / "filters" / "filters.json").read_text())
    assert fl.version_key(man["version"]) < fl.version_key("2026.1201.0")
    assert fl.version_key(man["version"]) > fl.version_key("2026.1017.2")


def test_anywhere_rule(tmp_path):
    d = pr.data()["anywhere_rule"]
    rule = pr.anywhere_rule()
    word = d["patterns"][1]
    assert rule.match(f"best{word}site9.com")
    assert rule.match(f"cdn.top{word}hub.net")
    for allow in d["allow_words"]:
        assert not rule.match(f"{allow}osc.example.pl"), allow
    for ok in ("example.com", "bbc.co.uk", "nantes.fr"):
        assert not rule.match(ok)
    fs = _store(tmp_path)
    assert fs.restricted_by(f"best{word}site9.com") == "name-rule"
    assert pr.RestrictedCheck().reason(f"best{word}site9.com") == "name-rule"
