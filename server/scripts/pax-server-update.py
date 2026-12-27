#!/usr/bin/env python3
"""Pax server self-update (runs as root from pax-server-update.timer).

1. Fetch the signed pax-update.json for the latest release and verify it with the
   key pinned in the release that is running now (never the new one).
2. If its version is newer than the running one, clone that tag into
   /opt/pax/releases/<v>, build a venv, and check the code's __version__.
3. Back up the database, switch /opt/pax/current, restart pax-server, and wait
   for /v1/health to report the new version.
4. If anything fails: switch back, restore the database backup, restart, and
   mark that version as failed so it isn't retried until a newer one appears.
The server key and database live in /etc/pax and /var/lib/pax and are never
touched by an update, so accounts and escrowed passwords survive.

v0.8.41: the signed manifest is read from an ordered list of channels (the repo's
new home, its jsDelivr mirror, www.paxpeace.com, then the repo's previous home),
each verified the same way with the pinned key; the release tag is cloned from the
first repo that has it. If more than one repo answers for that tag and they point
at different commits, nothing is installed.

v0.8.43: the Codeberg mirror (codeberg.org/paxpeace/pax-apple: same code and tags,
its releases carry the same signed pax-update.json) is a third source, for both the
manifest and the tag clone. It is checked exactly like the others: the manifest must
verify with the pinned key, the tag must name the same commit in every repo that
answers, and the clone must be that commit carrying the expected __version__.
This file is not updated by a release: a new copy is installed by hand at
/opt/pax/pax-server-update.py (fetch copy: www.paxpeace.com/server/).
"""
import json, os, re, shutil, subprocess, sys, time, urllib.request

BASE = "/opt/pax"
CUR = f"{BASE}/current"
REL = f"{BASE}/releases"
DB = "/var/lib/pax/pax.sqlite3"
BACKUPS = "/var/lib/pax/backups"
STATE = "/var/lib/pax/update-state.json"
REPOS = [
    "https://github.com/PaxTechnologiesRDNVentures/pax-apple.git",
    "https://codeberg.org/paxpeace/pax-apple.git",
    "https://github.com/paxtechnologies/pax-apple.git",
]
MANIFESTS = [
    "https://github.com/PaxTechnologiesRDNVentures/pax-apple/releases/latest/download/pax-update.json",
    "https://cdn.jsdelivr.net/gh/PaxTechnologiesRDNVentures/pax-apple@releases/pax-update.json",
    "https://www.paxpeace.com/updates/pax-update.json",
    "https://codeberg.org/paxpeace/pax-apple/releases/download/latest/pax-update.json",
    "https://github.com/paxtechnologies/pax-apple/releases/latest/download/pax-update.json",
    "https://cdn.jsdelivr.net/gh/paxtechnologies/pax-apple@releases/pax-update.json",
]


# A repo that is gone (suspended, deleted) must not leave git waiting for a password.
GIT_ENV = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/true")


def log(msg):
    print(msg, flush=True)


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def running_version():
    src = open(f"{CUR}/src/server/pax_server/__init__.py").read()
    return re.search(r'__version__\s*=\s*"([^"]+)"', src).group(1)


def fetch_manifest():
    sys.path.insert(0, f"{CUR}/src/guard")
    import pax_signing  # pinned key from the running, trusted release
    last = None
    for url in MANIFESTS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "pax-server-update"})
            with urllib.request.urlopen(req, timeout=30) as r:
                doc = json.loads(r.read())
            return pax_signing.verify_document(doc)
        except Exception as e:  # noqa: BLE001
            last = e
    raise RuntimeError(f"no valid signed manifest: {last}")


def tag_commit(repo, tag):
    """The commit a tag names in one repo, or None if the repo or the tag isn't there."""
    try:
        out = subprocess.run(["git", "ls-remote", "--tags", repo, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
                             capture_output=True, text=True, timeout=60, env=GIT_ENV)
    except Exception:  # noqa: BLE001
        return None
    if out.returncode != 0:
        return None
    refs = dict(reversed(line.split("\t", 1)) for line in out.stdout.splitlines() if "\t" in line)
    return refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}")


def pick_repo(tag):
    """(repo, commit): the first repo in REPOS that has the tag. Refuses when two repos
    that answer name different commits for it."""
    found = [(r, c) for r in REPOS for c in [tag_commit(r, tag)] if c]
    if not found:
        raise RuntimeError(f"no source has tag {tag}")
    if len({c for _, c in found}) > 1:
        raise RuntimeError(f"tag {tag} points at different commits in different sources; not installing")
    return found[0]


def health(expect, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen("http://127.0.0.1:8080/v1/health", timeout=5) as r:
                d = json.loads(r.read())
            if d.get("ok") and d.get("version") == expect:
                return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(2)
    return False


def sh(*cmd):
    subprocess.run(cmd, check=True, env=GIT_ENV)


def switch(target):
    tmp = f"{BASE}/current.new"
    if os.path.lexists(tmp):
        os.remove(tmp)
    os.symlink(target, tmp)
    os.replace(tmp, CUR)


def load_state():
    try:
        return json.load(open(STATE))
    except Exception:  # noqa: BLE001
        return {}


def save_state(s):
    json.dump(s, open(STATE, "w"))


def main():
    have = running_version()
    payload = fetch_manifest()
    want = payload["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", want) or vtuple(want) <= vtuple(have):
        return 0
    state = load_state()
    if state.get("failed") == want:
        log(f"skip {want}: failed before")
        return 0
    log(f"updating {have} -> {want}")
    dest = f"{REL}/{want}"
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest)
    repo, commit = pick_repo(f"v{want}")
    log(f"source {repo} at {commit[:12]}")
    sh("git", "clone", "-q", "--depth", "1", "--branch", f"v{want}", repo, f"{dest}/src")
    head = subprocess.run(["git", "-C", f"{dest}/src", "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()
    if head != commit:
        raise RuntimeError("the cloned tag is not the commit the source listed")
    got = open(f"{dest}/src/server/pax_server/__init__.py").read()
    if f'__version__ = "{want}"' not in got:
        raise RuntimeError("tag does not carry the expected server version")
    sh("python3", "-m", "venv", f"{dest}/venv")
    sh(f"{dest}/venv/bin/pip", "install", "-q", "-r", f"{dest}/src/server/requirements.txt")

    prev = os.path.realpath(CUR)
    os.makedirs(BACKUPS, exist_ok=True)
    backup = f"{BACKUPS}/pre-{want}.sqlite3"
    if os.path.exists(DB):
        sh("sqlite3", DB, f".backup {backup}")
        shutil.chown(backup, "pax", "pax")
    switch(dest)
    sh("systemctl", "restart", "pax-server")
    if health(want):
        log(f"now on {want}")
        state.pop("failed", None)
        save_state(state)
        keep = sorted(os.listdir(REL), key=vtuple)[-3:]
        for d in os.listdir(REL):
            if d not in keep and os.path.realpath(f"{REL}/{d}") != os.path.realpath(CUR):
                shutil.rmtree(f"{REL}/{d}", ignore_errors=True)
        for f in sorted(os.listdir(BACKUPS))[:-5]:
            os.remove(f"{BACKUPS}/{f}")
        return 0

    log(f"{want} failed health check; rolling back to {prev}")
    subprocess.run(["systemctl", "stop", "pax-server"])
    switch(prev)
    if os.path.exists(backup):
        for ext in ("-wal", "-shm"):
            if os.path.exists(DB + ext):
                os.remove(DB + ext)
        shutil.copy2(backup, DB)
        shutil.chown(DB, "pax", "pax")
    subprocess.run(["systemctl", "start", "pax-server"])
    state["failed"] = want
    save_state(state)
    return 1


if __name__ == "__main__":
    sys.exit(main())
