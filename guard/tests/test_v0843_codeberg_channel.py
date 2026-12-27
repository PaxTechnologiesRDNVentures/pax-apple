# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.43: the Codeberg mirror is an update channel (after www.paxpeace.com, before
the repo's previous home) for app updates and filter packs, checked exactly like
the others: a Codeberg copy not signed by a pinned key, or older than one already
seen, is never installed."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import pax_update as pu  # noqa: E402
import filter_lists as fl  # noqa: E402
from test_v0841_channels import _publish_to  # noqa: E402
from test_v08_update import setup  # noqa: E402

CB_APP = "https://codeberg.org/paxpeace/pax-apple/releases/download/latest/pax-update.json"
CB_PACK = "https://codeberg.org/paxpeace/pax-apple/releases/download/filter-pack/"


def test_codeberg_sits_after_the_website_and_before_the_old_home():
    i = pu.MANIFEST_URLS.index(CB_APP)
    assert pu.MANIFEST_URLS[i - 1] == "https://www.paxpeace.com/updates/pax-update.json"
    assert pu.MANIFEST_URLS[i + 1].startswith("https://github.com/paxtechnologies/")
    j = fl.PACK_BASES.index(CB_PACK)
    assert fl.PACK_BASES[j - 2:j] == ["https://www.paxpeace.com/filter-packs/",
                                      "https://api.paxpeace.com/filter-packs/"]   # the server loop's channel
    assert "paxtechnologies/" in fl.PACK_BASES[j + 1]


def test_codeberg_used_when_github_and_the_website_are_down(tmp_path):
    up, s, *_ = setup(tmp_path)
    up.urls = list(pu.MANIFEST_URLS)
    _publish_to(s, CB_APP, version="0.8.2")
    assert up.fetch_manifest()["version"] == "0.8.2"


def test_codeberg_signed_by_another_key_is_skipped(tmp_path):
    up, s, notes, logs, *_ = setup(tmp_path)
    up.urls = list(pu.MANIFEST_URLS)
    _publish_to(s, CB_APP, version="0.8.9", seed=b"\x09" * 32)
    _publish_to(s, pu.MANIFEST_URLS[-1], version="0.8.2")
    assert up.fetch_manifest()["version"] == "0.8.2"


def test_an_older_codeberg_manifest_is_refused(tmp_path):
    up, s, *_ = setup(tmp_path)
    up.urls = list(pu.MANIFEST_URLS)
    _publish_to(s, CB_APP, version="0.8.1")
    st = up.state()
    st["highest_seen"] = "0.8.5"
    up._save(st)
    out = up.check(force=True)
    assert "PAX-UPDATE-003" in (out.get("last_error") or "")
    assert out["state"] != "trial"
