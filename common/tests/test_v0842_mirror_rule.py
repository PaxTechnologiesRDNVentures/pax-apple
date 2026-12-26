# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.42: the site-family mirror rule (names kept encoded in pax_restricted)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pax_restricted as pr  # noqa: E402

RULE = pr.mirror_rule()
FAM = pr.data()["mirror_rule"]["families"][0]
STEM, WORDS = FAM["stem"], FAM["words"]


def test_stem_plus_word_and_word_plus_stem_match_with_digits():
    w = WORDS[0]
    for name in (f"{STEM}{w}.com", f"{STEM}{w}12.site", f"a.{w}{STEM}.live", f"www.{STEM}{w}9.co.uk"):
        assert RULE.match(name), name


def test_narrow():
    w = WORDS[0]
    for name in (f"{STEM}.com", f"{STEM}{w}x.com", f"{STEM}{w}1234.com", f"{w}.com", f"{STEM}{w}.example.com",
                 "example.com", "xn--abc.com", ""):
        assert not RULE.match(name), name


def test_exclusions_never_match():
    for name in pr.data()["mirror_rule"]["exclude"]:
        assert not RULE.match(name) and not RULE.match("a." + name)


def test_restricted_check_uses_the_mirror_rule():
    assert pr.RestrictedCheck().reason(f"{STEM}{WORDS[0]}.com") == "name-rule"
