#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Pax's nightly filter loop on Pax's own server (v0.8.43).

The loop used to run on GitHub Actions (.github/workflows/filter-loop.yml). It now
runs on the api server (pax-api) from the release the server is running
(/opt/pax/current/src, which pax-server-update only ever installs from a signed
tag), as the unprivileged user `paxloop`, every night at 03:00 UTC
(lists/loop/server/pax-filter-loop.timer). docs/FILTER_PACKS.md, "Where the loop runs".

  nightly.py run            gates, sign, publish (the service's ExecStart)
  nightly.py stage-in-use   copy the lists this server uses now (root, ExecStartPre)
  nightly.py import-key     put the filter key into the root-only credential file
  nightly.py check-key      does the credential match a pinned filter key? (prints the public half only)
  nightly.py status         the last run's report

One night, in order. Any step fails: nothing is published, the reason is logged
(journal + /var/lib/pax-loop/last-run.json), and the service exits non-zero.
  0. the filter key (systemd credential `pax-filter-key`) must match a key pinned
     in guard/pax_signing.py, before hours of work are spent;
  1. gate 1: the guard, common and lists test suites;
  2. lists/loop/run.py run: build and gates 2-5 (floors and max-drop, the 57 UK
     sites and known-good, Tranco top 10k, fresh held-out benchmark), judged
     against the newest signed pack on any channel and with the lists this server
     uses now and the bundled lists as floors (tightening only: nothing they
     block is ever dropped);
  3. sign (in this process only: the key never reaches run.py or the network);
  4. publish to /var/www/filter-packs (list files first, manifest last, each by
     rename), read back and verified; Caddy serves it at
     https://api.paxpeace.com/filter-packs/, and www.paxpeace.com/filter-packs/
     redirects there.
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import loop_util as lu  # noqa: E402  (puts guard/, common/ and lists/ on the path)
import filter_lists as fl  # noqa: E402
import pack  # noqa: E402
import pax_signing  # noqa: E402

ROOT = Path("/var/lib/pax-loop")
PUBLISH = Path("/var/www/filter-packs")
IN_USE_SRC = Path("/var/lib/pax/dns/lists/current")
CREDSTORE = Path("/etc/credstore/pax-filter-key")
CREDENTIAL = "pax-filter-key"
PUBLIC_BASES = ["https://api.paxpeace.com/filter-packs/", fl.WEBSITE_FILTER_PACKS]
TEST_SUITES = ("guard", "common", "lists")
EXIT_REFUSED = 3


def log(msg: str) -> None:
    print(f"pax-filter-loop: {msg}", flush=True)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def code_version() -> str:
    for line in (REPO / "server" / "pax_server" / "__init__.py").read_text().splitlines():
        if line.startswith("__version__"):
            return "v" + line.split("=", 1)[1].strip().strip("'\"")
    return "unknown"


# ------------------------------------------------------------------ key
def key_path(arg: str | None) -> Path:
    if arg:
        return Path(arg)
    cdir = os.environ.get("CREDENTIALS_DIRECTORY")
    return Path(cdir) / CREDENTIAL if cdir else CREDSTORE


def key_status(text: str) -> tuple[bool, str]:
    """(matches a pinned filter key, public half in hex). Never returns the secret."""
    try:
        pub = pack.public_key_hex(text)
    except (SystemExit, ValueError) as exc:
        return False, f"unreadable key ({exc})"
    return pub in pax_signing.FILTER_PUBLIC_KEYS_HEX, pub


# -------------------------------------------------------------- publish
def publish(out: Path, pubdir: Path) -> str:
    """Copy a signed pack into the served directory: list files first, the manifest
    last, each written to a temporary name and renamed, so a reader sees the old
    pack or the new one, never half of one. Returns the version."""
    doc = json.loads((out / fl.PACK_MANIFEST).read_text())
    payload = pack.verify(doc, out)
    version = payload["version"]
    pubdir.mkdir(parents=True, exist_ok=True)
    cur = pubdir / fl.PACK_MANIFEST
    if cur.exists():
        try:
            cur_v = pack.verify(json.loads(cur.read_text()))["version"]
        except Exception:  # noqa: BLE001 - an unreadable manifest is replaced
            cur_v = None
        if cur_v and fl.version_key(version) <= fl.version_key(cur_v):
            raise RuntimeError(f"pack {version} is not newer than the published {cur_v}")

    def put(name: str, data: bytes) -> None:
        tmp = pubdir / f".{name}.tmp"
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, pubdir / name)

    for item in payload["lists"].values():
        dst = pubdir / item["object"]
        if not (dst.exists() and lu.sha256(dst.read_bytes()) == item["sha256"]):
            put(item["object"], (out / item["object"]).read_bytes())
    put(fl.PACK_MANIFEST, (out / fl.PACK_MANIFEST).read_bytes())
    pack.verify(json.loads(cur.read_text()), pubdir)        # read back what is served
    # Old list files no recent pack points at (keep.txt: this pack and the two before).
    keep = {i["object"] for i in payload["lists"].values()}
    if (out / "keep.txt").exists():
        keep |= {l.strip() for l in (out / "keep.txt").read_text().splitlines() if l.strip()}
    for p in pubdir.iterdir():
        if fl._OBJECT.match(p.name) and p.name not in keep:
            p.unlink()
    return version


def check_public(version: str, fetch=lu.fetch) -> dict:
    """What the public channels serve now (a warning only: the pack is published
    on disk either way; a channel that lags is caught up by the next fetch)."""
    seen = {}
    for base in PUBLIC_BASES:
        try:
            payload, _ = pack.fetch_published(fetch=fetch, base=base)
            seen[base] = (payload or {}).get("version")
        except Exception as exc:  # noqa: BLE001
            seen[base] = f"error: {type(exc).__name__}"
        if seen[base] != version:
            log(f"warning: {base} serves {seen[base]}, expected {version}")
    return seen


# ------------------------------------------------------------------ run
def failed_tests(output: str) -> list[str]:
    """v0.8.44: the failing tests' ids (and one-line reasons) from pytest's -rfE
    short summary ("FAILED tests/x.py::test_y - AssertionError: ..."; "ERROR ...")."""
    return [l.strip() for l in output.splitlines() if l.startswith(("FAILED ", "ERROR "))]


def run_tests(python: str, repo: Path, timeout: int = 3600) -> tuple[bool, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.pop("PAX_FILTER_SIGNING_KEY", None)
    for suite in TEST_SUITES:
        p = subprocess.run([python, "-m", "pytest", "-q", "-rfE", "-p", "no:cacheprovider"], cwd=repo / suite,
                           env=env, capture_output=True, text=True, timeout=timeout)
        out = p.stdout + p.stderr
        tail = out.strip().splitlines()[-1:] or [""]
        log(f"gate 1: {suite} tests: {tail[0]}")
        if p.returncode != 0:
            failed = failed_tests(out)
            for f in failed:
                log(f"gate 1: {suite}: {f[:400]}")
            names = ", ".join(f.split()[1] for f in failed if len(f.split()) > 1)
            return False, (f"gate 1: the {suite} tests failed ({tail[0][:200]})"
                           + (f": {names[:1500]}" if names else ""))
    return True, ""


def loop_args(a, out: Path) -> list[str]:
    cmd = [a.python, str(HERE / "run.py"), "run", "--work", str(a.root / "work"), "--state", str(a.root / "state"),
           "--out", str(out), "--code", code_version(), "--qps", "8",
           "--verify-max", str(a.verify_max), "--dns-max", str(a.dns_max),
           "--floor-dir", str(a.in_use), "--require-floor",
           "--pack-base", a.publish.resolve().as_uri() + "/"]
    for b in fl.PACK_BASES:
        cmd += ["--pack-base", b]
    return cmd


def cmd_run(a) -> int:
    import fcntl
    a.root.mkdir(parents=True, exist_ok=True)
    lock = open(a.root / ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("another run is in progress")
        return 1
    rep = {"started_at": now(), "code": code_version(), "published": False, "failures": []}

    def finish(code: int) -> int:
        rep["finished_at"] = now()
        rep["exit"] = code
        (a.root / "runs").mkdir(exist_ok=True)
        text = json.dumps(rep, indent=1, sort_keys=True) + "\n"
        (a.root / "runs" / f"{rep['started_at'][:10]}.json").write_text(text)
        tmp = a.root / ".last-run.json.tmp"
        tmp.write_text(text)
        os.replace(tmp, a.root / "last-run.json")
        if code:
            log("NOTHING PUBLISHED: " + "; ".join(rep["failures"]))
        return code

    # 0. the key, before anything else
    kp = key_path(a.key_file)
    try:
        key = kp.read_text()
    except OSError:
        rep["failures"].append(f"the filter key credential is missing ({kp}); see lists/loop/server/INSTALL.md")
        return finish(1)
    ok, pub = key_status(key)
    if not ok:
        rep["failures"].append(f"the filter key does not match a pinned filter key (public half {pub[:16]})")
        return finish(1)
    log(f"filter key ok (public half {pub[:8]}...{pub[-4:]})")

    # 1. unit tests
    if not a.skip_tests:
        ok, why = run_tests(a.python, REPO)
        if not ok:
            rep["failures"].append(why)
            return finish(EXIT_REFUSED)

    # 2. build + gates 2-5 (no key in its environment)
    out = a.root / "out"
    shutil.rmtree(out, ignore_errors=True)
    env = {k: v for k, v in os.environ.items() if k not in ("PAX_FILTER_SIGNING_KEY", "CREDENTIALS_DIRECTORY")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run(loop_args(a, out), env=env, timeout=a.timeout)
    try:
        result = json.loads((out / "result.json").read_text())
    except (OSError, ValueError):
        result = {}
    rep.update(version=result.get("version"), last_version=result.get("last_version"),
               loop_failures=result.get("failures"), put_back=(result.get("build") or {}).get("put_back"))
    if p.returncode != 0 or not result.get("ok"):
        rep["failures"] += result.get("failures") or [f"run.py exited {p.returncode}"]
        return finish(EXIT_REFUSED if p.returncode == EXIT_REFUSED else 1)
    if a.dry_run:
        log(f"dry run: pack {result.get('version')} passed every gate; not signed, not published")
        return finish(0)

    # 3. sign, here only
    try:
        doc = pack.sign(out, key)
    except BaseException as exc:  # noqa: BLE001 - SystemExit from an empty key too
        rep["failures"].append(f"signing failed: {type(exc).__name__}")
        return finish(1)
    finally:
        key = None  # noqa: F841
    log(f"signed {doc['payload']['version']} (key {doc['key_id']})")

    # 4. publish
    try:
        v = publish(out, a.publish)
        subprocess.run([a.python, str(HERE / "run.py"), "published", "--state", str(a.root / "state"),
                        "--out", str(out)], env=env, check=True, timeout=600)
    except Exception as exc:  # noqa: BLE001
        rep["failures"].append(f"publishing failed: {type(exc).__name__}: {str(exc)[:200]}")
        return finish(1)
    rep["published"] = True
    log(f"published filter pack {v} to {a.publish}")
    if not a.no_public_check:
        time.sleep(2)
        rep["public"] = check_public(v)
    return finish(0)


def cmd_stage_in_use(a) -> int:
    """Root, before the run: a copy of the lists this server uses now, owned by the
    loop's user (the loop can't read pax-server's state directory itself)."""
    dst, tmp = Path(a.dst), Path(str(a.dst) + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    if not (Path(a.src) / "manifest.json").exists():
        log(f"no lists in use at {a.src}; the run will refuse to build without them")
        shutil.rmtree(dst, ignore_errors=True)
        return 0
    shutil.copytree(a.src, tmp)
    if a.owner:
        for p in [tmp, *tmp.rglob("*")]:
            shutil.chown(p, a.owner, a.owner)
    shutil.rmtree(dst, ignore_errors=True)
    os.replace(tmp, dst)
    log(f"lists in use copied from {a.src}")
    return 0


def cmd_import_key(a) -> int:
    """Type or paste the filter key (hex or base64 of the 32-byte seed) at the
    prompt; it is checked against the pinned keys and stored as hex, root-only."""
    if os.geteuid() != 0 and not a.dest:
        raise SystemExit("run as root")
    text = sys.stdin.readline() if not sys.stdin.isatty() else getpass.getpass("filter key (hidden): ")
    text = "".join(text.split())
    try:
        seed = pax_signing.seed_from_text(text)
    except ValueError as exc:
        raise SystemExit(f"not a filter key: {exc}") from None
    ok, pub = key_status(seed.hex())
    if not ok:
        raise SystemExit(f"this key's public half {pub} is not a pinned filter key: nothing written")
    dest = Path(a.dest) if a.dest else CREDSTORE
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(dest.parent, 0o700)
    fd = os.open(str(dest) + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
    with os.fdopen(fd, "w") as f:
        f.write(seed.hex() + "\n")
    os.replace(str(dest) + ".tmp", dest)
    print(f"saved to {dest} (mode 0400); public half {pub} matches the pinned filter key")
    return 0


def cmd_check_key(a) -> int:
    kp = key_path(a.key_file)
    try:
        ok, pub = key_status(kp.read_text())
    except OSError:
        print(f"no key at {kp}")
        return 1
    print(f"{kp}: public half {pub}: {'matches a pinned filter key' if ok else 'NOT a pinned filter key'}")
    return 0 if ok else 1


def cmd_status(a) -> int:
    try:
        print((a.root / "last-run.json").read_text(), end="")
    except OSError:
        print("no run yet")
        return 1
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--root", type=Path, default=ROOT)
    r.add_argument("--publish", type=Path, default=PUBLISH)
    r.add_argument("--in-use", type=Path, default=ROOT / "in-use")
    r.add_argument("--key-file", default=None, help="default: $CREDENTIALS_DIRECTORY/pax-filter-key")
    r.add_argument("--python", default=sys.executable)
    r.add_argument("--verify-max", type=int, default=1500)
    r.add_argument("--dns-max", type=int, default=6000)
    r.add_argument("--timeout", type=int, default=3 * 3600 - 900)
    r.add_argument("--skip-tests", action="store_true", help="for a manual dry run only")
    r.add_argument("--dry-run", action="store_true", help="gates only: never sign or publish")
    r.add_argument("--no-public-check", action="store_true")
    s = sub.add_parser("stage-in-use")
    s.add_argument("--src", default=str(IN_USE_SRC))
    s.add_argument("--dst", default=str(ROOT / "in-use"))
    s.add_argument("--owner", default="paxloop")
    k = sub.add_parser("import-key")
    k.add_argument("--dest", default=None)
    c = sub.add_parser("check-key")
    c.add_argument("--key-file", default=None)
    st = sub.add_parser("status")
    st.add_argument("--root", type=Path, default=ROOT)
    a = ap.parse_args(argv)
    if a.cmd == "run" and (a.verify_max > 5000 or a.dns_max > 40000):
        raise SystemExit("--verify-max above 5,000 or --dns-max above 40,000 is not allowed")
    return {"run": cmd_run, "stage-in-use": cmd_stage_in_use, "import-key": cmd_import_key,
            "check-key": cmd_check_key, "status": cmd_status}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
