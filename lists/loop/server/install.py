#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Install Pax's filter loop (a pack every 2 weeks) on the api server (v0.8.43). Run as root:

    python3 /opt/pax/current/src/lists/loop/server/install.py

(no shell punctuation, so it can be typed into the Hetzner web console). Safe to run
again. It: adds the user `paxloop` (no login, no sudo); makes /var/lib/pax-loop,
/var/www/filter-packs and /etc/credstore (root only); builds /opt/pax-loop/venv with
pytest; installs pax-filter-loop.service and .timer; adds /filter-packs/ to the
api.paxpeace.com site in /etc/caddy/Caddyfile (validated before Caddy reloads, put
back if the check fails); enables the timer. It never touches the filter key: that
is `nightly.py import-key` (lists/loop/server/INSTALL.md).

    install.py --check     say what is installed, change nothing
    install.py --run-now   also start one run in the background after installing
    install.py --dry-run   only a gates-only run now, as the service would (never signs or publishes)
"""
from __future__ import annotations

import argparse
import os
import pwd
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
UNITS = ("pax-filter-loop.service", "pax-filter-loop.timer")
CADDYFILE = Path("/etc/caddy/Caddyfile")
SITE = "api.paxpeace.com {"
MARK = "handle /filter-packs/*"
USER = "paxloop"
VENV = Path("/opt/pax-loop/venv")


def sh(*cmd, check=True):
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(list(cmd), check=check)


def add_to_caddyfile(text: str, snippet: str) -> str:
    """The Caddyfile with the /filter-packs/ handler inside the api.paxpeace.com
    block (before its catch-all `handle {`). Unchanged if it is there already."""
    if MARK in text:
        return text
    lines = text.splitlines(keepends=True)
    start = next((i for i, l in enumerate(lines) if l.strip() == SITE), None)
    if start is None:
        raise SystemExit(f"no '{SITE}' block in the Caddyfile: add caddy-filter-packs.snippet by hand")
    depth, at = 0, None
    for i in range(start, len(lines)):
        s = lines[i].strip()
        if i > start and depth == 1 and s == "handle {":
            at = i
            break
        depth += s.count("{") - s.count("}")
        if depth == 0:
            at = i                      # no catch-all: before the closing brace
            break
    if at is None:
        raise SystemExit("could not find where the api.paxpeace.com block ends")
    indent = lines[at][: len(lines[at]) - len(lines[at].lstrip())]
    # the snippet is written at 8 spaces: re-indent it to the block's, keeping its nesting
    body = "".join(indent + l[8:] + "\n" if l.startswith("        ") else l + "\n" for l in snippet.splitlines())
    return "".join(lines[:at]) + body + "".join(lines[at:])


def check() -> int:
    ok = True
    for u in UNITS:
        p = Path("/etc/systemd/system") / u
        print(f"{p}: {'installed' if p.exists() else 'missing'}")
        ok &= p.exists()
    try:
        pwd.getpwnam(USER)
        print(f"user {USER}: present")
    except KeyError:
        print(f"user {USER}: missing")
        ok = False
    print(f"{VENV}: {'present' if (VENV / 'bin' / 'python').exists() else 'missing'}")
    print(f"Caddyfile /filter-packs/: {'present' if CADDYFILE.exists() and MARK in CADDYFILE.read_text() else 'missing'}")
    key = Path("/etc/credstore/pax-filter-key")
    print(f"{key}: {'present' if key.exists() else 'missing (nightly.py import-key)'}")
    return 0 if ok else 1


def dry_run_cmd(src: Path) -> list[str]:
    nightly = str(src / "lists" / "loop" / "nightly.py")
    return ["systemd-run", "--wait", "--collect", "--pipe", "--uid", USER, "--gid", USER,
            "--property", "LoadCredential=pax-filter-key:/etc/credstore/pax-filter-key",
            "--property", "Environment=PYTHONDONTWRITEBYTECODE=1",
            str(VENV / "bin" / "python"), nightly, "run", "--dry-run"]


def dry_run(src: Path) -> int:
    sh("/usr/bin/python3", str(src / "lists" / "loop" / "nightly.py"), "stage-in-use")
    return sh(*dry_run_cmd(src), check=False).returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--run-now", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-caddy", action="store_true", help="leave the Caddyfile alone")
    a = ap.parse_args(argv)
    if a.check:
        return check()
    if os.geteuid() != 0:
        raise SystemExit("run as root")
    src = HERE.parents[2]
    if not (src / "lists" / "loop" / "nightly.py").exists():
        raise SystemExit(f"{src} is not a Pax checkout with the nightly loop")
    if a.dry_run:
        return dry_run(src)

    try:
        pwd.getpwnam(USER)
    except KeyError:
        sh("useradd", "--system", "--no-create-home", "--home-dir", "/var/lib/pax-loop",
           "--shell", "/usr/sbin/nologin", USER)
    for d, owner, mode in ((Path("/var/lib/pax-loop"), USER, 0o750), (Path("/var/www/filter-packs"), USER, 0o755),
                           (Path("/etc/credstore"), "root", 0o700)):
        d.mkdir(parents=True, exist_ok=True)
        shutil.chown(d, owner, owner)
        os.chmod(d, mode)
    os.chmod("/var/www", 0o755)

    if not (VENV / "bin" / "python").exists():
        sh("python3", "-m", "venv", str(VENV))
    sh(str(VENV / "bin" / "pip"), "install", "-q", "-r", str(src / "guard" / "requirements-dev.txt"))

    for u in UNITS:
        shutil.copyfile(HERE / u, Path("/etc/systemd/system") / u)
    # 27 Dec 2026: the 2-week schedule was first set on pax-api by hand, as drop-ins. The
    # units above carry it now, so the hand drop-ins go (same schedule, one place).
    for u, conf in (("pax-filter-loop.timer", "override.conf"), ("pax-filter-loop.service", "fortnightly.conf")):
        d = Path("/etc/systemd/system") / (u + ".d")
        if (d / conf).exists():
            (d / conf).unlink()
            if not any(d.iterdir()):
                d.rmdir()

    if not a.no_caddy and CADDYFILE.exists():
        old = CADDYFILE.read_text()
        new = add_to_caddyfile(old, (HERE / "caddy-filter-packs.snippet").read_text())
        if new != old:
            backup = CADDYFILE.with_suffix(".before-filter-packs")
            backup.write_text(old)
            CADDYFILE.write_text(new)
            v = sh("caddy", "validate", "--config", str(CADDYFILE), "--adapter", "caddyfile", check=False)
            if v.returncode != 0:
                CADDYFILE.write_text(old)
                raise SystemExit("the new Caddyfile did not validate: put back as it was, nothing reloaded")
            sh("systemctl", "reload", "caddy")
        else:
            print("Caddyfile already serves /filter-packs/")

    sh("systemctl", "daemon-reload")
    sh("systemctl", "enable", "--now", "pax-filter-loop.timer")
    if not Path("/etc/credstore/pax-filter-key").exists():
        print("\nNEXT: the filter key is not installed yet. Run\n"
              "  python3 /opt/pax/current/src/lists/loop/nightly.py import-key\n"
              "and type the key (hex) at the prompt.")
    if a.run_now:
        sh("systemctl", "start", "--no-block", "pax-filter-loop.service")
    print("\ninstalled. Logs: journalctl -u pax-filter-loop    Last run: "
          "python3 /opt/pax/current/src/lists/loop/nightly.py status")
    return 0


if __name__ == "__main__":
    sys.exit(main())
