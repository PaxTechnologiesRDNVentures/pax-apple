# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.44: outside-source candidates that would block a known-good or everyday UK
site are dropped before the gates (27 Dec 2026: a source added nease.net and the
known-good gate refused the whole pack). The gate itself is unchanged, and the
tightening-only floors still put back anything a shipped list blocks. Gate 1 logs
the names of failing tests. No network."""
import subprocess
import sys
from pathlib import Path

LOOP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LOOP))
import loop_util as lu  # noqa: E402
import build  # noqa: E402
import decider as dec  # noqa: E402
import pack  # noqa: E402
import run as loop  # noqa: E402
import nightly  # noqa: E402


def sources(tmp_path, lists):
    src = tmp_path / "src"
    for sid, (_u, _l, local) in build.SOURCES.items():
        (src / local).parent.mkdir(parents=True, exist_ok=True)
        (src / local).write_text("\n".join(lists.get(sid, ["filler.example"])) + "\n")
    return src


def test_protected_names_are_the_gate_lists():
    names = loop.protected_names()
    assert "nease.net" in names and "bbc.co.uk" in names
    assert names == set(lu.gate_names("known-good.txt")) | set(lu.gate_names("everyday-uk.txt"))


def test_an_entry_blocking_a_known_good_site_or_its_parent_is_a_hit():
    hits = build.protected_hits({"nease.net", "net", "sub.nease.net", "other.example", "co.uk"},
                                {"nease.net", "www.bbc.co.uk"})
    # the name itself and its parents block it; a subdomain entry does not
    assert hits == {"nease.net", "net", "co.uk"}


def test_source_and_loop_candidates_that_hit_known_good_are_dropped_and_logged(tmp_path, capsys):
    src = sources(tmp_path, {"list_b": ["nease.net", "keep.example"],
                             "hagezi_doh_vpn": ["vpn.example", "nease.net"]})
    final, bypass, stats = build.build_block(src, extra_block=["nease.net", "added.example"],
                                             extra_bypass=["nease.net", "proxy.example"],
                                             protect={"nease.net"})
    assert "nease.net" not in final and "nease.net" not in bypass
    assert {"keep.example", "added.example"} <= set(final) and {"vpn.example", "proxy.example"} <= set(bypass)
    assert stats["protected_dropped"] == {"sources": ["nease.net"], "loop_block": ["nease.net"],
                                          "bypass_source": ["nease.net"], "loop_bypass": ["nease.net"]}
    assert "would block a known-good site: nease.net" in capsys.readouterr().err


def test_without_protect_nothing_changes(tmp_path):
    src = sources(tmp_path, {"list_b": ["nease.net"]})
    final, _b, stats = build.build_block(src)
    assert "nease.net" in final and "protected_dropped" not in stats


def test_hand_picked_lists_are_never_dropped(tmp_path, monkeypatch):
    # A hand-picked entry that hits a known-good name is not silently dropped: the
    # known-good gate still refuses the pack, so a person looks at it.
    src = sources(tmp_path, {})
    real = build.read_local_list
    monkeypatch.setattr(build, "read_local_list",
                        lambda n: ["nease.net"] if n == "pax-always.txt" else real(n))
    final, _b, _s = build.build_block(src, protect={"nease.net"})
    assert "nease.net" in final


def test_a_shipped_entry_is_put_back_and_the_gate_still_refuses(tmp_path):
    # Tightening only: dropping a candidate can never remove what a floor blocks.
    src = sources(tmp_path, {"list_b": ["nease.net"] + [f"n{i}.example" for i in range(5)]})
    final, bypass, _s = build.build_block(src, protect={"nease.net"})
    new = {"pax-block": lu.gz_bytes(final, build.BLOCK_HEADER), "pax-bypass": lu.gz_bytes(bypass, build.BYPASS_HEADER)}
    floor = {"pax-block": lu.gz_bytes(["nease.net"], build.BLOCK_HEADER)}
    out, put_back = pack.tighten_only(new, [floor])
    assert put_back["pax-block"] == 1
    d = dec.Decider(dec.make_filters_dir(tmp_path / "f", out, "2099.0101.0000"))
    try:
        fails, kg = loop.gate_known_good(d)
    finally:
        d.close()
    assert kg["known_good_blocked"] == 1 and fails == ["1 known-good sites would be blocked"]


def test_the_gate_is_unchanged():
    import inspect
    src = inspect.getsource(loop.gate_known_good)
    assert 'gate_names("known-good.txt")' in src and 'gate_names("everyday-uk.txt")' in src
    assert "if kg:" in src and "if uk:" in src


def test_nrd_names_hitting_known_good_are_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(loop.build, "build_nrd", lambda days, raw, today: (["nease.net", "fresh.example"], {}))
    monkeypatch.setattr(loop, "protected_names", lambda: {"nease.net"})
    src = sources(tmp_path, {})
    state = loop.State(tmp_path / "state")
    lists, stats = loop.build_lists(src, state, set(), {}, tmp_path / "work")
    assert stats["protected_dropped"]["nrd"] == ["nease.net"]


# ------------------------------------------------------- gate 1 logging
def test_failed_tests_are_read_from_the_short_summary():
    out = ("....F.\n=== short test summary info ===\n"
           "FAILED tests/test_a.py::test_one - AssertionError: assert 2 < 1\n"
           "ERROR tests/test_b.py::test_two - OSError\n1 failed, 1 error, 4 passed in 1.0s\n")
    assert nightly.failed_tests(out) == ["FAILED tests/test_a.py::test_one - AssertionError: assert 2 < 1",
                                         "ERROR tests/test_b.py::test_two - OSError"]


def test_gate_1_logs_and_reports_the_failing_tests(tmp_path, monkeypatch, capsys):
    suite = tmp_path / "guard"
    suite.mkdir()
    (suite / "test_x.py").write_text("def test_ok():\n    pass\n\ndef test_bad():\n    assert 1 == 2\n")
    for s in ("common", "lists"):
        (tmp_path / s).mkdir()
    ok, why = nightly.run_tests(sys.executable, tmp_path)
    log = capsys.readouterr().out
    assert not ok and "test_x.py::test_bad" in why and "1 failed" in why
    assert "gate 1: guard: FAILED test_x.py::test_bad" in log
