# SPDX-License-Identifier: GPL-3.0-only
"""Pax's restricted-content rules (v0.8.1): one place every part of Pax asks
"is this a site Pax always blocks?". Standard library only.

Used by pax-guard (exception requests and the DNS forwarder), the escrow
server (iPhone/iPad exception requests), pax-dns and make_profile.py. pax-guard
ships a copy next to its own modules (build-dmg.sh, pax-guard-install.sh); the
others import it from common/ in the repo.

Pax is a recovery tool and the repo is meant to read calmly, so the words and
names these rules match are not kept in plain text. They live in `_DATA`
below: gzip-compressed JSON, base64-encoded, decoded at load time. To change
them:

    python3 common/pax_restricted.py --dump > /tmp/restricted.json   # edit it
    python3 common/pax_restricted.py --encode /tmp/restricted.json    # prints the new _DATA

(keep the decoded copy out of the repo). What the data holds:
  keywords / keyword_allow_words  the new-registration name rule (a keyword at a
                                  label edge; allow words are skipped)
  tlds                            single-label (whole top-level domain) entries
  hand_list                       Pax's hand-kept restricted sites (suffix match),
                                  also part of the pax-block build
  ios_fallback_sites              the iPhone web-filter fallback (make_profile.py)
  samples                         a few restricted sites for tests and hardware checks
  sources                         upstream list addresses whose names would read badly
  lookup_rule                     (v0.8.18) the name rule applied to every lookup:
                                  words, allow_words, exclude (LookupRule)
  bypass_rule                     (v0.8.18) web proxies by name: contains, labels,
                                  exclude (BypassNameRule; not restricted)
  homepage                        (v0.8.19) the homepage check the filter workflow
                                  uses on new candidates and new Tranco hits
                                  (lists/loop/homepage.py)
  sources.heldout_* / verify_* /  (v0.8.19) the filter workflow's held-out test
  reference_doh                   sources, verification sources and reference resolver

"Restricted" here means: blocked for everyone, and never released by an
exception. Media converters (pax-dns/lists/media-converters.txt) are treated the
same way; callers pass them in as extra sets and rules.

Exception requests are also checked against CleanBrowsing Family itself
(`upstream_blocked`): a site it blocks can't be excepted either. CleanBrowsing
answers a blocked name with NXDOMAIN (checked in the v1 DNS test), so
NXDOMAIN, 0.0.0.0 / :: and known block-page addresses count as blocked, and a
lookup that fails counts as blocked too (fail closed).
"""
from __future__ import annotations

import base64
import gzip
import json
import random
import re
import struct
import sys
import urllib.request
from functools import lru_cache
from pathlib import Path
from typing import Callable, Iterable, Optional

RESTRICTED_CODE = "PAX-DNS-010"
RESTRICTED_MESSAGE = "This site is in a category Pax always blocks, so it can't be allowed."
CLEANBROWSING_FAMILY_DOH = "https://doh.cleanbrowsing.org/doh/family-filter/"

# v0.8.39 (Ruben, 30 Nov 2026): the ONE named exception a user may ask for among the
# sites Pax always blocks. ChatGPT and OpenAI stay blocked by default (its agent mode is
# a browser inside a browser that Pax can't filter); a user may allow them on their Mac,
# only after their full turn-off wait with their trusted person told first, and blocking
# them again is instant. Exactly these registrable domains and their subdomains; never
# any other remote AI browser or always-blocked site. Every part of Pax asks
# chatgpt_covers(); nothing else may widen it.
CHATGPT_EXCEPTION_ID = "chatgpt_openai"
CHATGPT_EXCEPTION_TITLE = "ChatGPT and OpenAI"
CHATGPT_EXCEPTION_DOMAINS = ("chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com")
# The ChatGPT desktop app (Mac App Store and openai.com download share this bundle ID).
# ChatGPT Atlas (a browser) is NOT covered: it stays quarantined like any other browser.
CHATGPT_EXCEPTION_APP_BUNDLE_IDS = ("com.openai.chat",)


def chatgpt_covers(name: str) -> bool:
    """True when `name` is one of CHATGPT_EXCEPTION_DOMAINS or a subdomain of one."""
    n = (name or "").strip().strip(".").lower()
    if not n:
        return False
    return any(n == d or n.endswith("." + d) for d in CHATGPT_EXCEPTION_DOMAINS)


# Block-page addresses some filtering resolvers answer with (none seen from
# CleanBrowsing Family, which answers NXDOMAIN).
BLOCK_PAGE_IPS = frozenset({"0.0.0.0", "::", "146.112.61.104", "146.112.61.105", "146.112.61.106",
                            "146.112.61.107", "146.112.61.108", "146.112.61.110"})

_DATA = """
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
vaRcyFNOxgso8kn/wOKxSIB09nfVmPFaBhsAAA==
"""


class RestrictedSite(Exception):
    """An exception request for a site Pax always blocks."""

    code = RESTRICTED_CODE

    def __init__(self, domain: str = "", reason: str = ""):
        super().__init__(RESTRICTED_MESSAGE)
        self.message = RESTRICTED_MESSAGE
        self.domain = domain
        self.reason = reason        # internal only (logs), never shown


# ------------------------------------------------------------------ the data
def decode_blob(blob: str) -> dict:
    return json.loads(gzip.decompress(base64.b64decode("".join(blob.split()))).decode("utf-8"))


def encode_blob(data: dict) -> str:
    raw = gzip.compress(json.dumps(data, sort_keys=True, separators=(",", ":")).encode(), 9, mtime=0)
    b64 = base64.b64encode(raw).decode()
    return "\n".join(b64[i:i + 76] for i in range(0, len(b64), 76))


@lru_cache(maxsize=1)
def data() -> dict:
    return decode_blob(_DATA)


def keywords() -> list[str]:
    return list(data()["keywords"])


def keyword_allow_words() -> list[str]:
    return list(data()["keyword_allow_words"])


def restricted_tlds() -> frozenset:
    return frozenset(data()["tlds"])


def hand_list() -> list[str]:
    return list(data()["hand_list"])


def ios_fallback_sites() -> list[str]:
    return list(data()["ios_fallback_sites"])


def samples() -> list[str]:
    return list(data()["samples"])


def source(key: str) -> str:
    return data()["sources"][key]


def homepage_patterns() -> dict:
    """v0.8.19: the homepage check's patterns (lists/loop/homepage.py)."""
    return dict(data()["homepage"])


# ------------------------------------------------------------------ the rules
def suffixes(name: str) -> list[str]:
    """www.a.example.com -> [www.a.example.com, a.example.com, example.com, com]."""
    labels = name.strip(".").lower().split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


class EdgeRule:
    """A word at a label edge: the start or end of a label, or next to "-" or a
    digit. `exact` words match a whole label only. `labels="first"` looks at the
    first label (the new-registration rule); `labels="all"` at every label but
    the last (the media-converter rule)."""

    def __init__(self, words: Iterable[str], allow_words: Iterable[str] = (),
                 exact: Iterable[str] = (), labels: str = "first"):
        words = [w for w in (x.strip().lower() for x in words) if w]
        kw = "|".join(map(re.escape, words)) or "(?!)"
        self._re = re.compile(rf"(?:^|[-0-9])(?:{kw})|(?:{kw})(?:$|[-0-9])")
        allow = sorted((w.strip().lower() for w in allow_words if w.strip()), key=len, reverse=True)
        self._allow = re.compile("|".join(map(re.escape, allow))) if allow else None
        self._exact = frozenset(w.strip().lower() for w in exact if w.strip())
        self.labels = labels

    def label_hit(self, label: str) -> bool:
        if label.startswith("xn--"):
            return False
        if label in self._exact:
            return True
        if self._allow:
            label = self._allow.sub("~", label)
        return bool(self._re.search(label))

    def match(self, name: str) -> bool:
        labels = name.strip(".").lower().split(".")
        if self.labels == "first":
            return self.label_hit(labels[0])
        return any(self.label_hit(lab) for lab in labels[:-1])


def name_rule() -> EdgeRule:
    """The new-registration keyword rule (first label, allow words skipped)."""
    return EdgeRule(keywords(), keyword_allow_words(), labels="first")


# Second-level labels under which the site's own name sits one label further
# left (example.co.uk, example.com.br). A small table instead of the full
# public suffix list: it only decides which label the name rules read.
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "go", "gob",
                           "nic", "ltd", "plc", "sch", "mil", "info", "biz", "nom", "gen", "firm",
                           "web", "ind", "in"})


# 2026-12-27: a blog host's country aliases (name.blogspot.de, name.blogspot.com.br)
# serve the same blog as name.blogspot.com, so a list entry for the .com name covers them.
_BLOG_ALIAS = re.compile(r"^(.+)\.blogspot\.(?:com?\.)?[a-z]{2}$")


def blog_alias(name: str) -> Optional[str]:
    """The canonical name of a blog-host country alias, or None:
    a.blogspot.de -> a.blogspot.com; a.blogspot.com -> None."""
    name = name.strip(".").lower()
    if name.endswith(".blogspot.com"):
        return None
    m = _BLOG_ALIAS.match(name)
    return f"{m.group(1)}.blogspot.com" if m else None


def registrable_label(name: str) -> Optional[str]:
    """The label a site is registered under: www.example.co.uk -> "example".
    None for a single-label name."""
    labels = name.strip(".").lower().split(".")
    if len(labels) < 2 or not all(labels):
        return None
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return labels[-3]
    return labels[-2]


def _excluded(name: str, exclude: frozenset) -> bool:
    return any(s in exclude for s in suffixes(name))


class LookupRule:
    """v0.8.18: the restricted-content name rule applied to every lookup (not
    only new registrations). It reads the registrable label only (so a
    subdomain such as a CDN hash or a telemetry host is never judged by its
    own labels), counts a word only at the start or end of the label or next
    to "-" (not next to a digit, which random hashes hit), skips the allow
    words, and never matches a name in or under `exclude`. Tuned on the
    Tranco and Umbrella top 1M (2026-10-17): see docs/FILTER_LISTS.md."""

    def __init__(self, words: Iterable[str], allow_words: Iterable[str] = (), exclude: Iterable[str] = ()):
        words = [w for w in (x.strip().lower() for x in words) if w]
        kw = "|".join(map(re.escape, words)) or "(?!)"
        self._re = re.compile(rf"(?:^|-)(?:{kw})|(?:{kw})(?:$|-)")
        allow = sorted((w.strip().lower() for w in allow_words if w.strip()), key=len, reverse=True)
        self._allow = re.compile("|".join(map(re.escape, allow))) if allow else None
        self._exclude = frozenset(e.strip(".").lower() for e in exclude if e.strip("."))

    def label_hit(self, label: Optional[str]) -> bool:
        if not label or label.startswith("xn--"):
            return False
        if self._allow:
            label = self._allow.sub("~", label)
        return bool(self._re.search(label))

    def match(self, name: str) -> bool:
        name = name.strip(".").lower()
        if not name or _excluded(name, self._exclude):
            return False
        return self.label_hit(registrable_label(name))


class BypassNameRule:
    """v0.8.18: web proxies and proxy-list sites by name. A hit is a
    registrable label that contains one of `contains` or equals one of
    `labels`; names in or under `exclude` never match. Not restricted: an
    exception can free a hit, like the rest of the bypass category."""

    def __init__(self, contains: Iterable[str] = (), labels: Iterable[str] = (), exclude: Iterable[str] = ()):
        self._contains = tuple(w.strip().lower() for w in contains if w.strip())
        self._labels = frozenset(w.strip().lower() for w in labels if w.strip())
        self._exclude = frozenset(e.strip(".").lower() for e in exclude if e.strip("."))

    def match(self, name: str) -> bool:
        name = name.strip(".").lower()
        if not name or _excluded(name, self._exclude):
            return False
        label = registrable_label(name)
        if not label or label.startswith("xn--"):
            return False
        return label in self._labels or any(w in label for w in self._contains)


class MirrorRule:
    """2026-12-26: one site family's mirror names. Each family has a short stem
    and the words its mirrors pair it with; a hit is a registrable label that is
    stem + word or word + stem, optionally followed by up to three digits (the
    mirrors number themselves). Narrow on purpose: a bare stem, or a stem with
    any other word, never matches. Names in or under `exclude` never match.
    Checked on the Tranco top 1M (no new hit in the top 10k): docs/FILTER_LISTS.md."""

    def __init__(self, families: Iterable = (), exclude: Iterable[str] = ()):
        alts = []
        for fam in families:
            stem = str(fam.get("stem", "")).strip().lower()
            words = sorted({w.strip().lower() for w in fam.get("words", ()) if w.strip()}, key=len, reverse=True)
            if not stem or not words:
                continue
            kw = "|".join(map(re.escape, words))
            st = re.escape(stem)
            alts.append(rf"{st}(?:{kw})|(?:{kw}){st}")
        self._re = re.compile(rf"^(?:{'|'.join(alts)})[0-9]{{0,3}}$") if alts else None
        self._exclude = frozenset(e.strip(".").lower() for e in exclude if e.strip("."))

    def match(self, name: str) -> bool:
        name = name.strip(".").lower()
        if self._re is None or not name or _excluded(name, self._exclude):
            return False
        label = registrable_label(name)
        if not label or label.startswith("xn--"):
            return False
        return bool(self._re.match(label))


class AnywhereRule:
    """2026-12-27: a few unambiguous restricted words matched anywhere in the
    registrable label (not only at an edge like LookupRule), with allow words
    for everyday words and names that contain them. The words are kept in the
    encoded data. Checked on the Tranco top 1M: docs/FILTER_LISTS.md."""

    def __init__(self, patterns: Iterable[str] = (), allow_words: Iterable[str] = (), exclude: Iterable[str] = ()):
        pats = [x.strip().lower() for x in patterns if x.strip()]
        self._re = re.compile("|".join(f"(?:{x})" for x in pats)) if pats else None
        allow = sorted((w.strip().lower() for w in allow_words if w.strip()), key=len, reverse=True)
        self._allow = re.compile("|".join(map(re.escape, allow))) if allow else None
        self._exclude = frozenset(e.strip(".").lower() for e in exclude if e.strip("."))

    def match(self, name: str) -> bool:
        name = name.strip(".").lower()
        if self._re is None or not name or _excluded(name, self._exclude):
            return False
        label = registrable_label(name)
        if not label or label.startswith("xn--"):
            return False
        if self._allow:
            label = self._allow.sub("~", label)
        return bool(self._re.search(label))


def lookup_rule() -> LookupRule:
    d = data().get("lookup_rule") or {}
    return LookupRule(d.get("words", ()), d.get("allow_words", ()), d.get("exclude", ()))


def anywhere_rule() -> AnywhereRule:
    d = data().get("anywhere_rule") or {}
    return AnywhereRule(d.get("patterns", ()), d.get("allow_words", ()), d.get("exclude", ()))


def mirror_rule() -> MirrorRule:
    d = data().get("mirror_rule") or {}
    return MirrorRule(d.get("families", ()), d.get("exclude", ()))


def bypass_name_rule() -> BypassNameRule:
    d = data().get("bypass_rule") or {}
    return BypassNameRule(d.get("contains", ()), d.get("labels", ()), d.get("exclude", ()))


def parse_rule_file(text: str) -> EdgeRule:
    """A media-converter rule file: one word per line, "=word" for a whole label."""
    words, exact = [], []
    for line in text.splitlines():
        s = line.strip().lower()
        if not s or s.startswith("#"):
            continue
        (exact if s.startswith("=") else words).append(s.lstrip("="))
    return EdgeRule(words, exact=exact, labels="all")


def parse_domain_file(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        s = line.split("#", 1)[0].strip().lower().rstrip(".")
        if s and "." in s and " " not in s:
            out.append(s)
    return out


# ----------------------------------------------------------------- checking
class RestrictedCheck:
    """Static checks (no network): the single-label TLDs, the hand list, the
    name rule on the site and every parent, plus whatever extra sets and rules
    the caller has (pax-guard's restricted lists, the media converters).

    `sets`: objects with `match(name)` returning a truthy hit, or containers
    of names (suffix-checked). `rules`: objects with `match(name) -> bool`."""

    def __init__(self, sets: Iterable = (), rules: Iterable = (), use_builtin: bool = True):
        self.sets = list(sets)
        self.rules = list(rules)
        self.use_builtin = use_builtin
        self._hand = frozenset(hand_list()) if use_builtin else frozenset()
        self._tlds = restricted_tlds() if use_builtin else frozenset()
        self._name_rule = name_rule() if use_builtin else None
        self._lookup_rule = lookup_rule() if use_builtin else None
        self._mirror_rule = mirror_rule() if use_builtin else None
        self._anywhere_rule = anywhere_rule() if use_builtin else None

    def reason(self, name: str) -> Optional[str]:
        name = name.strip(".").lower()
        if not name:
            return None
        sfx = suffixes(name)
        if sfx[-1] in self._tlds:
            return "tld"
        for s in sfx:
            if s in self._hand:
                return "hand-list"
            if self._name_rule is not None and "." in s and self._name_rule.match(s):
                return "name-rule"
        if self._lookup_rule is not None and self._lookup_rule.match(name):
            return "name-rule"
        if self._mirror_rule is not None and self._mirror_rule.match(name):
            return "name-rule"
        if self._anywhere_rule is not None and self._anywhere_rule.match(name):
            return "name-rule"
        for st in self.sets:
            m = getattr(st, "match", None)
            if m is not None:
                if m(name):
                    return "list"
            elif any(s in st for s in sfx):
                return "list"
        for r in self.rules:
            if r.match(name):
                return "rule"
        return None

    def __call__(self, name: str) -> bool:
        return self.reason(name) is not None


# ------------------------------------------------------- the upstream check
QTYPE_A, QTYPE_AAAA = 1, 28
RCODE_NOERROR, RCODE_NXDOMAIN = 0, 3


def build_query(name: str, qtype: int = QTYPE_A, qid: Optional[int] = None) -> bytes:
    qid = random.getrandbits(16) if qid is None else qid
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for lab in name.strip(".").split("."):
        b = lab.encode("idna") if lab else b""
        q += bytes([len(b)]) + b
    return q + b"\x00" + struct.pack("!HH", qtype, 1)


def _skip_name(msg: bytes, pos: int) -> int:
    while True:
        n = msg[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + n


def answer_addresses(msg: bytes) -> tuple[int, list[str]]:
    """(rcode, [A/AAAA addresses]) of a DNS response."""
    import socket
    if len(msg) < 12:
        raise ValueError("short answer")
    _id, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        pos = _skip_name(msg, pos) + 4
    out = []
    for _ in range(an):
        pos = _skip_name(msg, pos)
        rtype, _rc, _ttl, rdlen = struct.unpack("!HHIH", msg[pos:pos + 10])
        pos += 10
        rdata = msg[pos:pos + rdlen]
        pos += rdlen
        if rtype == QTYPE_A and rdlen == 4:
            out.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == QTYPE_AAAA and rdlen == 16:
            out.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return flags & 0xF, out


def doh_lookup(url: str = CLEANBROWSING_FAMILY_DOH, timeout: float = 5.0) -> Callable[[bytes], bytes]:
    """A `lookup(wire) -> wire` that POSTs RFC 8484 DNS messages to `url`."""
    def lookup(wire: bytes) -> bytes:
        req = urllib.request.Request(url, data=wire, method="POST", headers={
            "Content-Type": "application/dns-message", "Accept": "application/dns-message",
            "User-Agent": "pax/0.8.43"})
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https URL)
            return r.read()
    return lookup


def upstream_blocked(name: str, lookup: Callable[[bytes], bytes]) -> tuple[bool, str]:
    """(blocked, why) for `name` according to the filtering resolver behind
    `lookup`. Fail closed: any error, SERVFAIL or REFUSED counts as blocked."""
    try:
        rcode, addrs = answer_addresses(lookup(build_query(name, QTYPE_A)))
    except Exception as exc:  # noqa: BLE001 - fail closed
        return True, f"lookup failed ({type(exc).__name__})"
    if rcode == RCODE_NXDOMAIN:
        return True, "nxdomain"
    if rcode != RCODE_NOERROR:
        return True, f"rcode {rcode}"
    if any(a in BLOCK_PAGE_IPS for a in addrs):
        return True, "block address"
    return False, "open"


def fake_lookup(blocked: Iterable[str] = (), failing: Iterable[str] = (),
                address: str = "93.184.216.34") -> Callable[[bytes], bytes]:
    """For tests: a `lookup(wire)` that answers NXDOMAIN (the way CleanBrowsing
    blocks) for names in or under `blocked`, raises OSError for names in or
    under `failing`, and otherwise answers one A record."""
    import socket
    blocked, failing = set(blocked), set(failing)

    def lookup(wire: bytes) -> bytes:
        labels, pos = [], 12
        while wire[pos]:
            n = wire[pos]
            labels.append(wire[pos + 1:pos + 1 + n].decode())
            pos += 1 + n
        qend = pos + 5
        name = ".".join(labels).lower()
        sfx = set(suffixes(name))
        if sfx & failing:
            raise OSError("upstream unreachable")
        qid = wire[:2]
        if sfx & blocked:
            return qid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + wire[12:qend]
        rr = b"\xc0\x0c" + struct.pack("!HHIH", QTYPE_A, 1, 60, 4) + socket.inet_aton(address)
        return qid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + wire[12:qend] + rr
    return lookup


def check_exception(name: str, static: Optional[RestrictedCheck] = None,
                    lookup: Optional[Callable[[bytes], bytes]] = None) -> None:
    """Raise RestrictedSite unless an exception for `name` may be requested:
    not restricted by the static checks, and not blocked by the upstream filter
    (when `lookup` is given; a failed lookup refuses)."""
    static = static if static is not None else RestrictedCheck()
    why = static.reason(name)
    if why:
        raise RestrictedSite(name, why)
    if lookup is not None:
        blocked, why = upstream_blocked(name, lookup)
        if blocked:
            raise RestrictedSite(name, f"upstream: {why}")


def _main(argv: list[str]) -> int:
    if argv[:1] == ["--dump"]:
        print(json.dumps(data(), indent=1, sort_keys=True))
        return 0
    if len(argv) == 2 and argv[0] == "--encode":
        print(encode_blob(json.loads(Path(argv[1]).read_text())))
        return 0
    if argv[:1] == ["--sample"]:
        print("\n".join(samples()[:1] + ["restricted-check.paxpeace.com"]))
        return 0
    if len(argv) == 2 and argv[0] == "--source":
        print(source(argv[1]))
        return 0
    print("usage: pax_restricted.py --dump | --encode FILE | --sample | --source KEY", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
