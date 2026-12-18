"""Independent leak check: does any raw identifying value from the dictionary appear in an outbound body?

Deliberately a different method from the scanner (word n-grams over a lower-cased word split, plus e-mail and digit
extraction), so a bug in the scanner's matching cannot hide its own leak. A value counts when it has 5+ letters/digits
(shorter values are not distinctive enough to search for), is not product vocabulary, and is not a short (<8) run of
only common words, product words, places and numbers ("Unit 5", "Level 2"). One-word values equal to a suburb are
counted apart (the text cannot tell a town from a customer named after it). Every exclusion is counted in
``excluded``. Company names are also checked without their legal suffix ("Acme Electrical" for "Acme Electrical Pty
Ltd").
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import duckdb

from ..nexus.tokens import TYPED_TOKEN_RE, digits, norm_phone
from .dictionary import COMMON, NAME_KINDS, core_name

_W = re.compile(r"[0-9a-z]+")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}")
_DIGITRUN = re.compile(r"\+?\(?\d[\d\s().\-]{6,22}\d")


def _ws(s: str) -> tuple[str, ...]:
    return tuple(_W.findall(s.casefold()))


@dataclass
class LeakReport:
    bodies: int = 0
    values_checked: int = 0
    leaks: Counter[str] = field(default_factory=Counter)  # kind -> count
    examples: list[tuple[str, str, int]] = field(default_factory=list)  # (kind, masked preview, body index) - never raw
    excluded: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.leaks.values())


class LeakChecker:
    def __init__(self, dict_db: Path) -> None:
        con = duckdb.connect(str(dict_db), read_only=True)
        try:
            rows = con.execute("SELECT kind, raw FROM ident").fetchall()
            readable = {
                r[0]
                for r in con.execute(
                    "SELECT sq FROM readable WHERE what IN ('item_code','item_desc','item_word')"
                ).fetchall()
            }
            places = {r[0] for r in con.execute("SELECT sq FROM readable WHERE what = 'place'").fetchall()}
        finally:
            con.close()
        self.grams: dict[tuple[str, ...], str] = {}
        self.emails: dict[str, str] = {}
        self.numbers: dict[str, str] = {}
        self.max_n = 1
        ex: Counter[str] = Counter()
        for kind, raw in rows:
            if kind == "EMAIL":
                self.emails[raw.lower()] = kind
                continue
            if kind in ("PHONE", "ABN"):
                d = norm_phone(raw) if kind == "PHONE" else digits(raw)
                if len(d) >= 8:
                    self.numbers[d] = kind
                continue
            variants = {raw}
            if kind in NAME_KINDS:
                c = core_name(raw)
                if c and len(_ws(c)) >= 2:
                    variants.add(c)
            for v in variants:
                w = _ws(v)
                if not w or sum(len(x) for x in w) < 5:
                    ex["short"] += 1
                    continue
                if len(w) == 1 and (w[0] in COMMON or w[0] in readable):
                    ex["common_or_product_word"] += 1
                    continue
                if len(w) == 1 and w[0] in places:
                    ex["one_word_equal_to_a_suburb"] += (
                        1  # e.g. a customer named after its town: text cannot tell them apart
                    )
                    continue
                if len("".join(w)) < 8 and all(x.isdigit() or x in COMMON or x in readable or x in places for x in w):
                    ex["short_generic_words_only"] += (
                        1  # "Unit 5", "Level 2": not identifying alone; the scanner keeps them too
                    )
                    continue
                if "".join(w) in readable:
                    ex["equals_product"] += 1
                    continue
                self.grams[w] = kind
                self.max_n = max(self.max_n, min(len(w), 12))
        self.excluded = dict(ex)
        self.n_values = len(self.grams) + len(self.emails) + len(self.numbers)

    def scan(self, text: str) -> list[tuple[str, str]]:
        """(kind, preview) of raw dictionary values found in ``text``; preview shows only the first letter."""
        found: list[tuple[str, str]] = []
        clean = TYPED_TOKEN_RE.sub(" zqxtokenzqx ", text)  # a token breaks word runs (its neighbours are not one value)
        for m in _EMAIL.finditer(clean):
            if m.group(0).lower() in self.emails:
                found.append(("EMAIL", _preview(m.group(0))))
        for m in _DIGITRUN.finditer(clean):
            for d in {norm_phone(m.group(0)), digits(m.group(0))}:
                if d in self.numbers:
                    found.append((self.numbers[d], _preview(m.group(0))))
                    break
        w = _ws(clean)
        i = 0
        while i < len(w):
            hit = None
            for n in range(min(self.max_n, len(w) - i), 0, -1):
                k = self.grams.get(w[i : i + n])
                if k:
                    hit = (n, k)
                    break
            if hit:
                found.append((hit[1], _preview(" ".join(w[i : i + hit[0]]))))
                i += hit[0]
            else:
                i += 1
        return found

    def raw_hits(self, text: str) -> list[tuple[str, str]]:
        """(kind, matched words) - for local diagnostics only; never print the second item."""
        clean = TYPED_TOKEN_RE.sub(" zqxtokenzqx ", text)
        w = _ws(clean)
        out: list[tuple[str, str]] = []
        i = 0
        while i < len(w):
            hit = None
            for n in range(min(self.max_n, len(w) - i), 0, -1):
                k = self.grams.get(w[i : i + n])
                if k:
                    hit = (n, k)
                    break
            if hit:
                out.append((hit[1], " ".join(w[i : i + hit[0]])))
                i += hit[0]
            else:
                i += 1
        return out

    def check(self, bodies: list[str]) -> LeakReport:
        rep = LeakReport(bodies=len(bodies), values_checked=self.n_values, excluded=self.excluded)
        for bi, b in enumerate(bodies):
            for kind, prev in self.scan(b):
                rep.leaks[kind] += 1
                if len(rep.examples) < 50:
                    rep.examples.append((kind, prev, bi))
        return rep


def _preview(s: str) -> str:
    s = s.strip()
    return (s[:1] + "*" * max(0, min(len(s), 12) - 1)) if s else ""


def flatten(body: Any) -> str:
    """All strings (and keys) of a JSON body, one per line."""
    out: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, dict):
            for k, x in v.items():
                out.append(str(k))
                walk(x)

    walk(body)
    return "\n".join(out)
