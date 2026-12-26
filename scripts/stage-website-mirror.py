#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Lay out a release's signed update files for the www.paxpeace.com copy (v0.8.41).

pax-guard (guard/pax_update.py MANIFEST_URLS, guard/filter_lists.py PACK_BASES) also
reads https://www.paxpeace.com/updates/ and /filter-packs/. That site is Cloudflare
Pages (25 MiB per file), so only the signed manifests and the <20 MB parts and
pack files go there, never the whole zip or the DMG. Nothing is re-signed: the
files are copied as published and checked against the pinned keys first, so the
copy can only be the same signed release, or refused.

  stage-website-mirror.py --out SITE_DIR \\
      [--manifest pax-update.json --parts-dir PARTS] [--filter-pack-dir DIR]

writes SITE_DIR/updates/pax-update.json, SITE_DIR/updates/parts/<version>/<part>...
and SITE_DIR/filter-packs/filter-pack.json + its list files. Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "guard"))
import pax_signing  # noqa: E402

SITE_FILE_LIMIT = 20 * 1000 * 1000     # same bound as guard/pax_update.py MAX_PART (Pages allows 25 MiB)
WEBSITE_PART_BASE = "https://www.paxpeace.com/updates/parts/{version}/"


def _check_file(path: Path, size: int | None, sha256: str) -> bytes:
    data = path.read_bytes()
    if (size is not None and len(data) != size) or hashlib.sha256(data).hexdigest() != sha256:
        raise SystemExit(f"{path.name} doesn't match its signed SHA-256")
    if len(data) >= SITE_FILE_LIMIT:
        raise SystemExit(f"{path.name} is {len(data)} bytes: over the website's per-file limit")
    return data


def stage_update(manifest: Path, parts_dir: Path, out: Path) -> str:
    doc = json.loads(manifest.read_text())
    payload = pax_signing.verify_document(doc)          # app update keys
    version = payload["version"]
    parts = payload.get("parts") or {}
    files = parts.get("files") or []
    if not files:
        raise SystemExit("the manifest has no parts list: the website can't carry the whole zip")
    if WEBSITE_PART_BASE.format(version=version) not in parts.get("base_urls", []):
        print("note: this manifest's parts list doesn't name www.paxpeace.com; the copy is used only "
              "for the manifest itself", file=sys.stderr)
    dest = out / "updates" / "parts" / version
    dest.mkdir(parents=True, exist_ok=True)
    whole, n = hashlib.sha256(), 0
    for f in files:
        data = _check_file(parts_dir / f["name"], f["size"], f["sha256"])
        whole.update(data)
        n += len(data)
        (dest / f["name"]).write_bytes(data)
    if n != payload["size"] or whole.hexdigest() != payload["sha256"]:
        raise SystemExit("the parts don't join into the signed zip")
    shutil.copyfile(manifest, out / "updates" / "pax-update.json")
    return version


def stage_filter_pack(src: Path, out: Path) -> str:
    doc = json.loads((src / "filter-pack.json").read_text())
    payload = pax_signing.verify_document(doc, pax_signing.filter_keys(), context=pax_signing.FILTER_CONTEXT)
    dest = out / "filter-packs"
    dest.mkdir(parents=True, exist_ok=True)
    for lid, item in sorted((payload.get("lists") or {}).items()):
        name = item.get("object") or item.get("file")
        if not isinstance(name, str) or "/" in name or name.startswith("."):
            raise SystemExit(f"{lid}: bad file name")
        size = item.get("bytes")
        data = _check_file(src / name, size if isinstance(size, int) else None, item["sha256"])
        (dest / name).write_bytes(data)
    shutil.copyfile(src / "filter-pack.json", dest / "filter-pack.json")
    return str(payload.get("version"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--parts-dir", type=Path)
    ap.add_argument("--filter-pack-dir", type=Path)
    a = ap.parse_args(argv)
    if not (a.manifest or a.filter_pack_dir) or bool(a.manifest) != bool(a.parts_dir):
        ap.error("give --manifest with --parts-dir, and/or --filter-pack-dir")
    try:
        if a.manifest:
            print(f"updates: {stage_update(a.manifest, a.parts_dir, a.out)}")
        if a.filter_pack_dir:
            print(f"filter-packs: {stage_filter_pack(a.filter_pack_dir, a.out)}")
    except pax_signing.SignatureError as exc:
        raise SystemExit(f"REJECTED: {exc}") from None
    return 0


if __name__ == "__main__":
    sys.exit(main())
