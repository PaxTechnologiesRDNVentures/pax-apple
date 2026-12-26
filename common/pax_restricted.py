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
H4sIAAAAAAACA80Zy3LjuPFXWLpEyq4kW5ZnPFNJXJtKbjltUpXD2FGBJEjCAgEGD4n0YP893Q2Q
ojzZLSeVpOID1Y1Hd6PfgL8u8qFj1h6Ml3zx+eui0Moxoezi85fFmeed0f2w+H5RGc5HmH6tcHyE
13NECuumiTmCJBKcwCIRLGox0rZFo7W84uRVLnVxBDRBiVvCQEjcB2OXhTB2PZAgbi6wQMEaUfJ2
gPNPsOgA3PMTN5MQPpeiGDGmtBpa8Qqknr9f8L6QvuSoLFqwKXQ7yr05KVwiWc6lnVbA7PGalvZ2
1IvgdvH8E4jCVHkg3cE2w8tSuERZtLU3Cd4XsE5xudGmBrTkJ8HAeGZc24lenDaK40HPzLmOlWmG
maIRJ64r7Y0+q0TACVXykXitr1DFz7XRXpU2DeTCFY13PKHnRtgOVtsG91ZDwdxcysTh4ejVxmlU
MYw6ICi5m2hUn+5fteKwABGmrBz1WXEnRTWuqw1INgqmW17LcUYrOeDGhILmalHNsHJDVo8abXkp
2GxOOOuYE8WVpoWmWeuMKBwv10XDi+OmY33HWRHZgo0bkKJjNQUQK+Xi86LTRoW+70PDMZ6CstU5
tEJWgdtCGxcK1tbCyGB5nz0uT+B7OrT6JHhwPuc4HVBFoQSRVB2s02agL/jIKjz5m/1dRV+O3/0N
wWXoGtFmQDModEuwtBMOA/u/K1AopOhCJWS7ChjbJMHPykjILSH39GVx5Fr4wA24YBFXlzMCkdgu
5PrIu/DCTlm4fXh6+i4yjGv2MzhP69npyd9/+ngH39sdg9V3N+wBvxxFeth93D35DzfFPSAfdrew
d89zhurQoeQWRAoNMyXoigfIL6CPjPQlIZAywOxjGN0vSM6OvEQv120LygcHAn0qJ5hE/YHnKMcN
gVmC4bBRsa3OheQZpoNgC8M6HITgiiO5HyJAOQRBtJQJKXtklTYUrTVwPfociAZnWAFmCgzipvDS
eROO2viWgQbLofZwqHDijSgkD7C9zEaHkEKB/kEBnsms4Uy6Jjw95U47DT/gEVYoHV58KYKV2mU1
g32oyrwA697v7h4A+XSLxnso9/tQ6hYqS7ZUrOXZ6nEpLHyBY2YZsOZ9JzAMaZFFRn/8w9MTRhiA
mM2YOcKhpvUwAZrJrNYK1JPhNBgy/mRL9MLEcEVKc5CgsjjwTwQJLRuynK+yiXzjaz7KYgEKrAIz
oUJKpqJcodYlK8sB3KNioNgM3CLDupNhLgiYPvtMV9kW/EXCep45nalaqD6wjkEm2T1mS5975TxI
kYiEVLuyqJ5lUkuwHvIrUCxXgRUFZGKXTUOziJrHyB3LZkMx1O7o+zDbsJutoe/+w2UNmDApa5Rj
pkc0ypheliA2hX6YihqGg1DgU8w6UGHhIXByjrCFLEN1PgzaU3ZJNXn1JVs/P6IvL4dAiW4GZ0vU
C1AyUJwDVseQQ/UCPOCETTOwKVFLoixRFr56zB6tN1XAzxI8BwbifIgdEPiMkC6F0hAiBQhOq80q
YG+QLdsBBTarDJJdLYeOyjZU8s8LwpI44Bxd0wV0rt9+eVr86vnR40/2HKjfieRhxfoxgtD9jCA6
UAJjfD8u03Hp6Hjm6XTZkqlh9BYbVbCi02WTCeQQJUepM+psDCUZkPg3LXfsy99+9/zdTNA4G2Gc
+zV2g5Cf0vSSleihLXNoS+PYaqK4uyL5C9tWM+rfcEZyjgGpH//yw/r+Zr9b33769GF9u7+5Wd/e
f/y4hnFs9qBzoEP8fFH7f6pm/0Ih+5+VsAV0mULbQ8WkzFlxPJD/UJcKOm18nrqgnlQ3tlC96vsR
bKDkuak/hNSAik0Y+BuSSRhOPCTYdkwdc6bqhHNcN1Fx/US/+fvVDCLO8HE257y+8HoRr68jBcUq
KcZlrXYNN5Lb8QBginYUEm88d/sNsMSJdXSh1KiqhMXm+U1bedWaohd5k7Opi8VWscPRUVRwVYb9
QcKxX3hhForXSIG1+1FeuiTNFiMIRWYkZdgrXDzs2HYe+XCGgn0AG+rzAUGyYCvKEs7M+0ggN6Ks
eYQ7JmqVhjW0vxEUFgIXRYe2vUXnSBcbK05xAagt7RJSEinqDRgt7KC7sXTpspEn1KUE8N6NG7lJ
zJjRSRZvIwCdUSKu0lQuEiAmvjZt7+gOB0BLBQjYS2p5AOAGjTVKgTzlyHukj9ckkLsdRUk06eI5
joo0mUSZKXqKD/T/Pp0QvQXSDros+QzisfeOfRTdAbU++m66Y7+xF4MOSkdKOUu/cBmJwOAulmTX
Yk+azN9obWbaufEnPb/Vy2SbmZ2vzZ10N7fRt6YZ3WgyTlLttd9NBkz2h8ZTR2VenGq0EVRfOnvU
pGElHT1iFu+j3QWN3e7MAWYufHGOmbskt22E03BHTzI0eBtHQGBXHsF5PLUirkMvEEUCPN4P6aVA
JseP4mPilbpOkcDGX+XmsRH76wgMV9FziUavRBw7jTJNwQZeFCWCLwiphGIJ8e41Qp0+w7Yu+eLs
ySJqzh9TmkvCCR1vyX3627x0ERsgieORB9eix49Z6Jci4xISMURSSMRKMqsiV4l0nkRnWW+eSwGG
etmU0ZOw0tMs1NEUfpZMWIBh6EGlFcZoMwXgTAd9Y4tSTUWNkKgOQMAhj5epiNGjToWhIahgfgVh
OV7y+mYxUwY06dG/YgywrqOwrknOPh5LFQ0dgB5NgHHUAj7pUDRoT+eTnuJb46Mc/nboJWXcVDJC
oIo6+rUxzKBCpW3ppa3yEmnWXNP7CadMMAYQnisVJvRwHpMH/UahWl7TCCmRyipeUQkgF8Y+jm6d
Ln5BCcf4ZhS/KLfSiOiqEoUgd4+3AwQ6kqaTLBLoJCWGzsSnlxgb8cnP6rTZxgNT2xbdhceI8zG9
2DMnWo6hEqAJoOctkhKur0QCGpv4Unh5L0RIUOqGE0icxvcocCB0IQuGlP+pFumZXjp5i71ux/rN
5YVpc7qlg3pTILOviyI/YMN2KHUDixvnOvt5uwVsAxd2pujOAS0sNi44uqVmex3vMlt0mLS/0fic
uJhPr0vsad5SobCVJdzMDuzgjZxxNey8qYWDs0OWNKnLxwNt/yxUpZXgzrEtcgIG3G5bhuffor50
bVjXDGuctDMW+btZ0K0Hr0DgGS+8cNs/ATzxYHAqzI5QlojfWsmN692MU/FuTk74XtMxro5AMWJR
KyAJI1Jwz38VB8qGkVla8F5OkcAW7LCejoc8hdqehSwL6Na3SH2NLWh6jphzyidRtLDlN4K8VS7N
48qNkttEDvnsxg3FRI/8ZFxzmb6mV1qx8W5dsA6LKN9UBqzExmOU+qykZmV0yY1jZlO/UtYouXy3
isCxoC0AG/CoipfJJkQHMMpGkDsOpx2FWQVrIfW/O2IomQ+zkAE/EtVwIIu8PwIaBgf+a3wHBzq/
x91XLhqRH1AZMybx3y//ll5BJcJwfNwblQt5yslUgBKf5LmxHmNtfv7pHwBQB4f1GQAA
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


def lookup_rule() -> LookupRule:
    d = data().get("lookup_rule") or {}
    return LookupRule(d.get("words", ()), d.get("allow_words", ()), d.get("exclude", ()))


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
            "User-Agent": "pax/0.8.42"})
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
