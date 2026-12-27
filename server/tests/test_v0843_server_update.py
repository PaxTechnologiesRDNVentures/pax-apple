# SPDX-License-Identifier: GPL-3.0-only
"""v0.8.43: the server self-updater (server/scripts/pax-server-update.py, installed at
/opt/pax/pax-server-update.py) also reads the Codeberg mirror, for the signed
manifest and for the tag clone. Codeberg is checked exactly like every other source:
a manifest must verify with the pinned key, and a tag must name the same commit in
every repo that answers. Tests never touch the network: urlopen is faked and the
"repos" are local bare git repos."""
from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "guard"
sys.path.insert(0, str(GUARD))
import ed25519  # noqa: E402
import pax_signing  # noqa: E402

SEED = b"\x07" * 32
NEW = "https://github.com/PaxTechnologiesRDNVentures/pax-apple"
OLD = "https://github.com/paxtechnologies/pax-apple"
CB = "https://codeberg.org/paxpeace/pax-apple"


def _load():
    spec = importlib.util.spec_from_file_location("pax_server_update", ROOT / "server/scripts/pax-server-update.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def up(tmp_path, monkeypatch):
    mod = _load()
    cur = tmp_path / "current"
    cur.mkdir()
    (cur / "src").symlink_to(ROOT)
    monkeypatch.setattr(mod, "CUR", str(cur))
    monkeypatch.setattr(pax_signing, "PUBLIC_KEYS_HEX", [ed25519.public_key(SEED).hex()])
    return mod


def _doc(version, seed=SEED, tamper=False):
    payload = {"schema": "pax.update.v1", "version": version, "minimum_version": "0.8.0",
               "url": f"{NEW}/releases/download/v{version}/Pax-{version}.zip", "mirrors": [],
               "sha256": "a" * 64, "size": 10, "published_at": "2026-12-27T00:00:00+00:00"}
    doc = pax_signing.sign_document(payload, seed)
    if tamper:
        doc = json.loads(json.dumps(doc).replace(f'"{version}"', '"9.9.9"', 1))
    return doc


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_web(monkeypatch, mod, served: dict):
    asked = []

    def urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else req
        asked.append(url)
        if url not in served:
            raise OSError(f"404 {url}")
        return _Resp(json.dumps(served[url]).encode())

    monkeypatch.setattr(mod.urllib.request, "urlopen", urlopen)
    return asked


# ----------------------------------------------------------------- channel lists
def test_codeberg_manifest_after_the_website_and_before_the_old_home(up):
    assert up.MANIFESTS == [
        f"{NEW}/releases/latest/download/pax-update.json",
        "https://cdn.jsdelivr.net/gh/PaxTechnologiesRDNVentures/pax-apple@releases/pax-update.json",
        "https://www.paxpeace.com/updates/pax-update.json",
        f"{CB}/releases/download/latest/pax-update.json",
        f"{OLD}/releases/latest/download/pax-update.json",
        "https://cdn.jsdelivr.net/gh/paxtechnologies/pax-apple@releases/pax-update.json",
    ]
    assert all(u.startswith("https://") for u in up.MANIFESTS)


def test_codeberg_repo_between_the_new_and_old_github_homes(up):
    assert up.REPOS == [f"{NEW}.git", f"{CB}.git", f"{OLD}.git"]


def test_same_codeberg_url_as_the_mac(up):
    sys.path.insert(0, str(GUARD))
    import pax_update as pu
    import filter_lists as fl
    assert f"{CB}/releases/download/latest/pax-update.json" in pu.MANIFEST_URLS
    assert pu.MANIFEST_URLS.index(f"{CB}/releases/download/latest/pax-update.json") == 3
    assert f"{CB}/releases/download/filter-pack/" in fl.PACK_BASES
    swift = (ROOT / "mac-app/Sources/PaxCore/Updates.swift").read_text()
    assert f"{CB}/releases/download/latest/pax-update.json" in swift


# ---------------------------------------------------------------- the manifest
def test_falls_through_to_codeberg_when_github_and_the_website_are_down(up, monkeypatch):
    asked = _fake_web(monkeypatch, up, {up.MANIFESTS[3]: _doc("0.8.43"), up.MANIFESTS[4]: _doc("0.8.44")})
    assert up.fetch_manifest()["version"] == "0.8.43"
    assert asked == up.MANIFESTS[:4]


def test_a_tampered_or_foreign_signed_channel_is_skipped_for_codeberg(up, monkeypatch):
    _fake_web(monkeypatch, up, {
        up.MANIFESTS[0]: _doc("0.8.43", tamper=True),
        up.MANIFESTS[2]: _doc("0.8.50", seed=b"\x09" * 32),
        up.MANIFESTS[3]: _doc("0.8.43"),
    })
    assert up.fetch_manifest()["version"] == "0.8.43"


def test_codeberg_signed_by_another_key_is_refused(up, monkeypatch):
    _fake_web(monkeypatch, up, {u: _doc("0.8.43", seed=b"\x09" * 32) for u in up.MANIFESTS})
    with pytest.raises(RuntimeError, match="no valid signed manifest"):
        up.fetch_manifest()


def test_github_still_wins_when_it_answers(up, monkeypatch):
    _fake_web(monkeypatch, up, {up.MANIFESTS[0]: _doc("0.8.43"), up.MANIFESTS[3]: _doc("0.8.44")})
    assert up.fetch_manifest()["version"] == "0.8.43"


# ------------------------------------------------------------------- tag sources
def _git(*a, cwd=None):
    subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t", "HOME": "/tmp", "PATH": "/usr/bin:/bin:/usr/local/bin"})


def _bare_repo(tmp_path, name, content, tag="v0.8.43", annotated=False):
    work = tmp_path / f"{name}-work"
    work.mkdir()
    _git("init", "-q", "-b", "main", cwd=work)
    (work / "f.txt").write_text(content)
    _git("add", ".", cwd=work)
    _git("commit", "-q", "-m", "c", cwd=work)
    _git(*(["tag", "-a", "-m", "t", tag] if annotated else ["tag", tag]), cwd=work)
    bare = tmp_path / f"{name}.git"
    _git("clone", "-q", "--bare", str(work), str(bare))
    head = subprocess.run(["git", "-C", str(work), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return str(bare), head


def test_tag_cloned_from_codeberg_when_github_is_gone(up, tmp_path, monkeypatch):
    cb, head = _bare_repo(tmp_path, "cb", "same", annotated=True)
    monkeypatch.setattr(up, "REPOS", [str(tmp_path / "gone-new.git"), cb, str(tmp_path / "gone-old.git")])
    assert up.pick_repo("v0.8.43") == (cb, head)      # annotated tag -> the commit, not the tag object


def test_codeberg_and_github_must_agree_on_the_tag(up, tmp_path, monkeypatch):
    gh, _ = _bare_repo(tmp_path, "gh", "real")
    cb, _ = _bare_repo(tmp_path, "cb", "different")
    monkeypatch.setattr(up, "REPOS", [gh, cb])
    with pytest.raises(RuntimeError, match="different commits"):
        up.pick_repo("v0.8.43")


def test_github_first_when_both_have_the_same_commit(up, tmp_path, monkeypatch):
    gh, head = _bare_repo(tmp_path, "gh", "same")
    cb = str(tmp_path / "cb.git")
    _git("clone", "-q", "--bare", gh, cb)
    monkeypatch.setattr(up, "REPOS", [gh, cb])
    assert up.pick_repo("v0.8.43") == (gh, head)


def test_no_source_with_the_tag_installs_nothing(up, tmp_path, monkeypatch):
    cb, _ = _bare_repo(tmp_path, "cb", "x", tag="v0.8.42")
    monkeypatch.setattr(up, "REPOS", [cb])
    with pytest.raises(RuntimeError, match="no source has tag"):
        up.pick_repo("v0.8.43")


def test_git_never_waits_for_a_password(up):
    assert up.GIT_ENV["GIT_TERMINAL_PROMPT"] == "0"


def test_main_refuses_a_clone_that_is_not_the_listed_commit(up, tmp_path, monkeypatch):
    """The clone is re-checked against the commit ls-remote named (and its __version__)."""
    cb, head = _bare_repo(tmp_path, "cb", "x")
    monkeypatch.setattr(up, "REPOS", [cb])
    monkeypatch.setattr(up, "REL", str(tmp_path / "releases"))
    monkeypatch.setattr(up, "STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(up, "running_version", lambda: "0.8.42")
    monkeypatch.setattr(up, "fetch_manifest", lambda: {"version": "0.8.43"})
    monkeypatch.setattr(up, "pick_repo", lambda tag: (cb, "0" * 40))
    with pytest.raises(RuntimeError, match="not the commit"):
        up.main()


def test_main_refuses_a_tag_without_the_expected_server_version(up, tmp_path, monkeypatch):
    cb, head = _bare_repo(tmp_path, "cb", "x")
    monkeypatch.setattr(up, "REPOS", [cb])
    monkeypatch.setattr(up, "REL", str(tmp_path / "releases"))
    monkeypatch.setattr(up, "STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(up, "running_version", lambda: "0.8.42")
    monkeypatch.setattr(up, "fetch_manifest", lambda: {"version": "0.8.43"})
    with pytest.raises((RuntimeError, FileNotFoundError)):
        up.main()
