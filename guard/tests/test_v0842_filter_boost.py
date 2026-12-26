# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.42: the bundled lists and FilterStore carry the reviewed additions and the mirror rule."""
import gzip
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for p in ("guard", "common"):
    sys.path.insert(0, str(REPO / p))
import filter_lists as fl  # noqa: E402
import pax_restricted as pr  # noqa: E402

REVIEWED = REPO / "lists" / "verified" / "pax-block-reviewed.txt.gz"


def reviewed_names():
    text = gzip.decompress(REVIEWED.read_bytes()).decode()
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]


def test_bundled_lists_block_reviewed_names_and_mirror_names(tmp_path):
    store = fl.FilterStore(tmp_path, bundled_dir=REPO / "guard" / "filters", plugin_dirs=[],
                           compile_in_subprocess=False, log=lambda m: None)
    fs = store.load()
    names = reviewed_names()
    assert len(names) >= 20
    for n in names:
        assert fs.restricted_by(n), n
        assert fs.restricted_by("www." + n), n
    fam = pr.data()["mirror_rule"]["families"][0]
    assert fs.restricted_by(f"{fam['stem']}{fam['words'][0]}7.site") == "name-rule"


def test_bundled_version_stays_below_published_packs():
    # A pack built after 2026-10-17 must still be newer than the bundled lists.
    man = fl.version_key(__import__("json").loads((REPO / "guard" / "filters" / "filters.json").read_text())["version"])
    assert man < fl.version_key("2026.1201.0")
