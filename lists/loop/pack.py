# SPDX-License-Identifier: GPL-3.0-only
"""Filter packs: assemble, sign and check them.

A pack is filter-pack.json (a signed pax.filterpack.v1 document, see
guard/pax_signing.py) plus one file per changed block list, named by its
content ("pax-block-<first 16 hex of SHA-256>.txt.gz"), so a mirror that lags
behind never serves a file that disagrees with the manifest next to it.
Only block lists travel in a pack; pax-guard and the server ignore anything else."""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path

import loop_util as lu

import filter_lists as fl
import pax_signing

PACK_LISTS = ("pax-block", "pax-bypass", "pax-nrd")


def bundled_manifest() -> dict:
    return json.loads((lu.GUARD / "filters" / "filters.json").read_text())


def object_name(file: str, digest: str) -> str:
    stem = file.split(".")[0]
    return f"{stem}-{digest[:16]}{file[len(stem):]}"


def assemble(out: Path, lists: dict, version: str, meta: dict | None = None) -> dict:
    """Write the objects and payload.json (unsigned) into `out`. Returns the payload."""
    out.mkdir(parents=True, exist_ok=True)
    bundled = bundled_manifest()["lists"]
    items = {}
    for lid in PACK_LISTS:
        data = lists.get(lid)
        if data is None:
            continue
        rule = bundled[lid]
        digest = lu.sha256(data)
        obj = object_name(rule["file"], digest)
        (out / obj).write_bytes(data)
        item = {k: rule[k] for k in ("file", "kind", "format", "min_entries", "max_drop") if k in rule}
        if "restricted" in rule:
            item["restricted"] = rule["restricted"]
        if rule.get("optional"):
            item["optional"] = True
        item.update(object=obj, sha256=digest, bytes=len(data), entries=fl.count_entries(rule, data))
        items[lid] = item
    payload = {"schema": fl.PACK_SCHEMA, "version": version,
               "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
               "lists": items}
    if meta:
        payload.update(meta)
    (out / "payload.json").write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n")
    return payload


def filter_seed(key_text: str) -> bytes:
    """The filter key's seed, from the PAX_FILTER_SIGNING_KEY secret (base64 or hex)."""
    if not key_text.strip():
        raise SystemExit("PAX_FILTER_SIGNING_KEY is empty: refusing to publish an unsigned pack")
    return pax_signing.seed_from_text(key_text)


def public_key_hex(key_text: str) -> str:
    import ed25519
    return ed25519.public_key(filter_seed(key_text)).hex()


def sign(out: Path, key_text: str) -> dict:
    """Sign payload.json into filter-pack.json with the filter key, then check it
    against the public key pinned in this checkout (a wrong secret fails here,
    before publishing)."""
    seed = filter_seed(key_text)
    payload = json.loads((out / "payload.json").read_text())
    doc = pax_signing.sign_document(payload, seed, context=pax_signing.FILTER_CONTEXT)
    verify(doc, out)
    (out / fl.PACK_MANIFEST).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    return doc


def verify(doc: dict, objects_dir: Path | None = None, fetch=None, base: str = "") -> dict:
    """The payload of a correctly signed pack whose files all match; else raises."""
    payload = pax_signing.verify_document(doc, pax_signing.filter_keys(), context=pax_signing.FILTER_CONTEXT)
    if payload.get("schema") != fl.PACK_SCHEMA:
        raise ValueError("not a filter pack")
    for lid, item in payload["lists"].items():
        if objects_dir is not None:
            data = (objects_dir / item["object"]).read_bytes()
        elif fetch is not None:
            data = fetch(base + item["object"])
        else:
            continue
        if lu.sha256(data) != item["sha256"]:
            raise ValueError(f"{lid}: file does not match the signed manifest")
    return payload


def fetch_published(fetch=lu.fetch, base: str = fl.PACK_BASES[0]):
    """(payload, {lid: bytes}) of the pack published now, or (None, {}) if none was
    ever published. Anything else wrong raises (the run stops: never guess)."""
    import urllib.error
    try:
        doc = json.loads(fetch(base + fl.PACK_MANIFEST))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, {}
        raise
    payload = verify(doc)
    files = {}
    for lid, item in payload["lists"].items():
        data = fetch(base + item["object"])
        if lu.sha256(data) != item["sha256"]:
            raise ValueError(f"published {lid} does not match its manifest")
        files[lid] = data
    return payload, files


def env_key() -> str:
    """The filter key's seed (Actions secret PAX_FILTER_SIGNING_KEY; never the app update key)."""
    return os.environ.get("PAX_FILTER_SIGNING_KEY", "")


# ------------------------------------------------ v0.8.43: server-side loop
# The loop moved from GitHub Actions to Pax's own server (docs/FILTER_PACKS.md,
# "Where the loop runs"). With GitHub gone, the first channel answers 404, which
# used to read as "no pack was ever published": the night would then have been
# judged against the older bundled lists. Now every channel is asked, a local
# directory (file://) included, and the newest correctly signed pack wins.

def _missing(exc: Exception) -> bool:
    import urllib.error
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in (404, 410)
    if isinstance(exc, urllib.error.URLError):
        return isinstance(exc.reason, FileNotFoundError) or "No such file" in str(exc.reason)
    return isinstance(exc, FileNotFoundError)


def fetch_last(bases: list[str] | None = None, fetch=lu.fetch, log=lu.log):
    """(payload, {lid: bytes}, base) of the newest correctly signed pack on any
    channel, or (None, {}, None) when every channel that answered says it has none.
    A channel that can't be reached, or serves something that doesn't verify, is
    skipped; if no channel answered at all, this raises (never guess)."""
    best = (None, {}, None)
    reached, errors = 0, []
    for base in bases or fl.PACK_BASES:
        try:
            payload, files = fetch_published(fetch=fetch, base=base)
        except Exception as exc:  # noqa: BLE001 - one channel down or wrong: ask the next
            # A channel serving a bad signature, a bad file or a web page instead of
            # a pack is skipped (it can't loosen anything: the floors still apply).
            if _missing(exc):
                reached += 1
                continue
            errors.append(f"{base}: {type(exc).__name__}")
            continue
        reached += 1
        if payload is None:
            continue
        if best[0] is None or fl.version_key(payload.get("version")) > fl.version_key(best[0].get("version")):
            best = (payload, files, base)
    if errors:
        log("filter-pack channels not reached: " + "; ".join(errors))
    if not reached:
        raise RuntimeError("no filter-pack channel could be reached: " + "; ".join(errors))
    return best


def read_in_use(d: Path) -> tuple[dict | None, dict]:
    """The lists a Pax server is using now (a copy of <doh state>/lists/current:
    manifest.json + files). Only files whose SHA-256 matches the manifest count.
    These are a floor only: the night's pack may never have fewer entries."""
    try:
        man = json.loads((Path(d) / "manifest.json").read_text())
    except (OSError, ValueError):
        return None, {}
    files = {}
    for lid in PACK_LISTS:
        item = (man.get("lists") or {}).get(lid)
        if not item:
            continue
        try:
            data = (Path(d) / item["file"]).read_bytes()
        except (OSError, KeyError):
            continue
        if lu.sha256(data) == item.get("sha256"):
            files[lid] = data
    return man, files


def domains(lid: str, data: bytes) -> set:
    rule = bundled_manifest()["lists"][lid]
    return set(fl.parse_domains(fl.decode_text(data, rule["file"]), rule.get("format", "domains")))


def tighten_only(new_lists: dict, floors: list[dict]) -> tuple[dict, dict]:
    """Tightening only (Ruben's standing rule): every entry in any floor (the last
    published pack, the lists a server uses now, the bundled lists) stays in the
    night's lists. Returns (lists, {lid: entries put back})."""
    out, put_back = dict(new_lists), {}
    for lid in PACK_LISTS:
        if lid not in new_lists:
            continue
        have = domains(lid, new_lists[lid])
        need = set()
        for f in floors:
            if f.get(lid):
                need |= domains(lid, f[lid])
        missing = need - have
        put_back[lid] = len(missing)
        if missing:
            rule = bundled_manifest()["lists"][lid]
            text = fl.decode_text(new_lists[lid], rule["file"])
            header = "".join(l + "\n" for l in text.splitlines() if l.startswith("#"))
            out[lid] = lu.gz_bytes(sorted(have | missing), header)
    return out, put_back


def superset_failures(new_lists: dict, floors: list[dict]) -> list[str]:
    """The last check before a pack is assembled: nothing a floor blocks is missing."""
    fails = []
    for lid in PACK_LISTS:
        floor = set()
        for f in floors:
            if f.get(lid):
                floor |= domains(lid, f[lid])
        if not floor:
            continue
        if lid not in new_lists:
            fails.append(f"{lid}: missing from the pack while a floor has it")
            continue
        gone = floor - domains(lid, new_lists[lid])
        if gone:
            fails.append(f"{lid}: {len(gone)} entries would be removed (tightening only)")
    return fails
