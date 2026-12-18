"""The identifying-value dictionary: every name, contact, address, e-mail, phone, ABN and staff name in Ostendo.

Built from the Ostendo TEST clone (a CSV pack ``<dir>/csv/OSTENDO.<TABLE>.csv.gz`` or rows read over the Ostendo REST
API, see ``ostendo_fetch``) into a DuckDB file::

    ident(kind, raw, sq, src)        one row per distinct (kind, squashed value); raw is the first spelling seen
    readable(sq, what)               product data and places that must stay readable (item codes, item description
                                     words, suburbs) - used to keep the scan from masking product text
    meta(key, value)                 version, built_at, source, counts

``Dictionary.load`` turns the file into the in-memory matchers the scanner uses:

* exact + normalised: sealbox's ``ProtectedIndex`` (case, spacing and punctuation insensitive, word aligned), with
  company "core" variants ("Acme Electrical" for "Acme Electrical Pty Ltd") mapped to the same token;
* single-word names (5-9 letters) as whole words, unless the word is product vocabulary or a common word;
* fuzzy: one edit (typo, missing/extra/changed letter) on multi-word names of 10+ letters (deletion neighbourhood).

The DuckDB file holds raw values: it lives in the VM private folder next to the keys and never leaves the machine.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import os
import re
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import duckdb

from ..nexus.textscan import ProtectedIndex
from ..nexus.tokens import TypedTokenizer, clean_text, digits, norm_phone, squash

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

NAME_KINDS = ("CUSTOMER_NAME", "SUPPLIER_NAME", "PERSON_NAME", "STAFF_NAME", "SITE_NAME")
KINDS = (*NAME_KINDS, "EMAIL", "PHONE", "ADDRESS", "ABN", "ID")

# table -> [(column, kind)]. "ADDR" = an address line: a street line (digit / PO Box / street word) becomes ADDRESS,
# a named line ("Acme Warehouse", "Rear of Building") becomes SITE_NAME, a bare suburb/state/postcode line is skipped.
# "EMAILS" = one or more e-mails separated by ; or ,. "COMPANY" = a customer or supplier name (decided by lookup).
FIELDS: dict[str, list[tuple[str, str]]] = {
    "CUSTOMERMASTER": [
        ("CUSTOMER", "CUSTOMER_NAME"),
        ("CUSTOMERINVOICENAME", "CUSTOMER_NAME"),
        ("BILLINGCUSTOMER", "CUSTOMER_NAME"),
        ("CUSTOMERADDRESS1", "ADDR"),
        ("CUSTOMERADDRESS2", "ADDR"),
        ("CUSTOMERADDRESS3", "ADDR"),
        ("DELIVERYADDRESS1", "ADDR"),
        ("DELIVERYADDRESS2", "ADDR"),
        ("DELIVERYADDRESS3", "ADDR"),
        ("PRIMARYCONTACT", "PERSON_NAME"),
        ("CUSTOMERPHONE", "PHONE"),
        ("CUSTOMERFAX", "PHONE"),
        ("CUSTOMERMOBILE", "PHONE"),
        ("CUSTOMEREMAIL", "EMAILS"),
        ("INVOICEEMAIL", "EMAILS"),
        ("INVOICEEMAILCC", "EMAILS"),
        ("INVOICEEMAILBCC", "EMAILS"),
        ("STATEMENTEMAIL", "EMAILS"),
        ("STATEMENTEMAILCC", "EMAILS"),
        ("STATEMENTEMAILBCC", "EMAILS"),
        ("DELIVERYEMAIL", "EMAILS"),
        ("DELIVERYCCEMAIL", "EMAILS"),
        ("DELIVERYBCCEMAIL", "EMAILS"),
        ("MOBILITYEMAILADDRESS", "EMAILS"),
        ("SALESPERSON", "STAFF_NAME"),
        ("COMPANYOFFICIALNUMBER", "ABN"),
        ("MEMBERSHIPNUMBER", "ID"),
        ("DEFAULTPAYER", "PERSON_NAME"),
    ],
    "CONTACTMASTER": [
        ("CONTACTNAME", "PERSON_NAME"),
        ("FIRST+LAST", "PERSON_NAME"),
        ("COMPANYLINKEDTO", "COMPANY"),
        ("CONTACTPHONE", "PHONE"),
        ("CONTACTFAX", "PHONE"),
        ("CONTACTMOBILE", "PHONE"),
        ("CONTACTEMAIL", "EMAILS"),
    ],
    "SUPPLIERMASTER": [
        ("SUPPLIER", "SUPPLIER_NAME"),
        ("SUPPLIERPURCHASENAME", "SUPPLIER_NAME"),
        ("BILLINGSUPPLIER", "SUPPLIER_NAME"),
        ("SUPPLIERADDRESS1", "ADDR"),
        ("SUPPLIERADDRESS2", "ADDR"),
        ("SUPPLIERADDRESS3", "ADDR"),
        ("PHYSICALADDRESS1", "ADDR"),
        ("PHYSICALADDRESS2", "ADDR"),
        ("PHYSICALADDRESS3", "ADDR"),
        ("PRIMARYCONTACT", "PERSON_NAME"),
        ("SUPPLIERPHONE", "PHONE"),
        ("SUPPLIERFAX", "PHONE"),
        ("SUPPLIERMOBILE", "PHONE"),
        ("SUPPLIEREMAIL", "EMAILS"),
        ("PURCHASEEMAIL", "EMAILS"),
        ("BUYER", "STAFF_NAME"),
        ("COMPANYOFFICIALNUMBER", "ABN"),
    ],
    "SALESHEADER": [
        ("ORDERADDRESS1", "ADDR"),
        ("ORDERADDRESS2", "ADDR"),
        ("ORDERADDRESS3", "ADDR"),
        ("ORDERCONTACT", "PERSON_NAME"),
        ("ORDERPHONE", "PHONE"),
        ("ORDERFAX", "PHONE"),
        ("ORDERMOBILE", "PHONE"),
        ("ORDEREMAIL", "EMAILS"),
        ("BILLINGADDRESS1", "ADDR"),
        ("BILLINGADDRESS2", "ADDR"),
        ("BILLINGADDRESS3", "ADDR"),
        ("BILLINGPHONE", "PHONE"),
        ("BILLINGFAX", "PHONE"),
        ("BILLINGEMAIL", "EMAILS"),
        ("SALESPERSON", "STAFF_NAME"),
        ("SITENAME", "SITE_NAME"),
        ("CUSTOMERINVOICENAME", "CUSTOMER_NAME"),
        ("CUSTOMERORDERNAME", "CUSTOMER_NAME"),
    ],
    "SALESINVOICEHEADER": [
        ("BILLINGADDRESS1", "ADDR"),
        ("BILLINGADDRESS2", "ADDR"),
        ("BILLINGADDRESS3", "ADDR"),
        ("BILLINGPHONE", "PHONE"),
        ("BILLINGFAX", "PHONE"),
        ("BILLINGEMAIL", "EMAILS"),
        ("SENDTOBILLINGADDRESS1", "ADDR"),
        ("SENDTOBILLINGADDRESS2", "ADDR"),
        ("SENDTOBILLINGADDRESS3", "ADDR"),
        ("SENDTOBILLINGPHONE", "PHONE"),
        ("SENDTOBILLINGEMAIL", "EMAILS"),
        ("SENDTOCUSTOMERINVOICENAME", "CUSTOMER_NAME"),
        ("SALESPERSON", "STAFF_NAME"),
        ("CUSTOMERINVOICENAME", "CUSTOMER_NAME"),
        ("PROJECTNAME", "SITE_NAME"),
    ],
    "PURCHASEHEADER": [
        ("ORDERADDRESS1", "ADDR"),
        ("ORDERADDRESS2", "ADDR"),
        ("ORDERADDRESS3", "ADDR"),
        ("ORDERCONTACT", "PERSON_NAME"),
        ("ORDERPHONE", "PHONE"),
        ("ORDERFAX", "PHONE"),
        ("ORDEREMAIL", "EMAILS"),
        ("DELIVERYNAME", "SITE_NAME"),
        ("DELIVERYADDRESS1", "ADDR"),
        ("DELIVERYADDRESS2", "ADDR"),
        ("DELIVERYADDRESS3", "ADDR"),
        ("DELIVERYPHONE", "PHONE"),
        ("DELIVERYFAX", "PHONE"),
        ("DELIVERYEMAIL", "EMAILS"),
        ("BUYER", "STAFF_NAME"),
        ("APPROVALUSERNAME", "STAFF_NAME"),
        ("SUPPLIERPURCHASENAME", "SUPPLIER_NAME"),
    ],
}
PLACE_COLS = {
    "CUSTOMERMASTER": ("CUSTOMERCITY", "DELIVERYCITY", "CUSTOMERSTATE", "DELIVERYSTATE"),
    "SUPPLIERMASTER": ("SUPPLIERCITY", "PHYSICALCITY", "SUPPLIERSTATE", "PHYSICALSTATE"),
    "SALESHEADER": ("ORDERCITY", "BILLINGCITY", "ORDERSTATE", "BILLINGSTATE"),
    "PURCHASEHEADER": ("ORDERCITY", "DELIVERYCITY"),
}
ITEM_COLS = ("ITEMCODE", "ITEMDESCRIPTION")
SALESLINE_COLS = ("LINECODE", "LINEDESCRIPTION")

CORP_RE = re.compile(
    r"\b(pty|ltd|limited|proprietary|inc|llc|co|company|corp|corporation|the|t/a|atf|trust|trustee|trading\s+as)\b\.?",
    re.I,
)
STREET_WORD_RE = re.compile(
    r"\b(street|st|road|rd|avenue|ave|drive|dr|court|ct|place|pl|crescent|cres|lane|ln|parade|pde|highway|hwy|"
    r"boulevard|blvd|way|close|cl|terrace|tce|circuit|cct|grove|square|esplanade|esp|box|bag|unit|level|shop|lot|suite)\b",
    re.I,
)
STATES = {"nsw", "vic", "qld", "wa", "sa", "tas", "act", "nt", "australia", "au", "new zealand", "nz"}
# Common words that are never treated as a single-word name on their own (a business called "Electrical" still has its
# full name masked; the bare word stays readable). Product vocabulary from ITEMMASTER is added at build time.
COMMON = set(
    """about above after again against all also always among another answer any around away back because been before
    being below best better between both bring build business call came carry cause change check child city close
    colour color come could country cover cross current customer customers daily delivery dispatch does done down
    during each early earth east electric electrical energy enough even ever every example family father field final
    first follow food form found friday from front full general given going good great green group hand happen hard
    have head hear help here high home house important invoice large last later learn leave left less light lighting
    line little live local long look made main make many mark matter mean might money month monday more morning most
    mother move much must name near need never next night north note nothing number office often order orders other
    over paper part pass people place plain plant please point power present price product products quote ready
    really record right river road room round said same saturday school second sales section service services should
    show side since small solar solutions south special stand start state still stock stop story study sunday supply
    support system systems table take team test than thank thanks that their them then there these they thing think
    this those though thought three through thursday time today together tomorrow total trade trading true tuesday
    under unit until upon very wait want warehouse watch water week wednesday well west what when where which while
    white whole will with within without word work world would write year years young yours admin accounts manager
    office purchasing receiver contact regards kind cheers attention attn hello dear email phone mobile mail""".split()
)


def _clean(v: Any) -> str:
    s = clean_text(str(v or "")).strip()
    return re.sub(r"\s+", " ", s)


def core_name(raw: str) -> str:
    """A company name without its legal suffixes ("Acme Electrical Pty Ltd" -> "Acme Electrical")."""
    return re.sub(r"\s+", " ", CORP_RE.sub(" ", raw.replace("&", " & "))).strip(" ,.-&")


def words(s: str) -> list[str]:
    return [w for w in re.split(r"[^0-9a-z]+", clean_text(s).casefold()) if w]


def is_street_line(s: str) -> bool:
    return bool(re.search(r"\d", s)) or bool(STREET_WORD_RE.search(s))


@dataclass
class Entry:
    kind: str
    raw: str
    src: str


def entries_from_row(table: str, row: dict[str, Any], companies: dict[str, str], places: set[str]) -> Iterator[Entry]:
    for col, kind in FIELDS.get(table, []):
        if col == "FIRST+LAST":
            raw = _clean(f"{row.get('CONTACTFIRSTNAME') or ''} {row.get('CONTACTLASTNAME') or ''}")
        else:
            raw = _clean(row.get(col))
        if not raw or not any(ch.isalnum() for ch in raw):
            continue
        src = f"{table}.{col}"
        if kind == "EMAILS":
            for e in re.split(r"[;,\s]+", raw):
                if "@" in e and "." in e.split("@")[-1]:
                    yield Entry("EMAIL", e.strip().strip("<>").lower(), src)
        elif kind == "PHONE":
            if len(norm_phone(raw)) >= 8:
                yield Entry("PHONE", raw, src)
        elif kind == "ABN":
            if len(digits(raw)) >= 9:
                yield Entry("ABN", raw, src)
        elif kind == "ADDR":
            rest = [w for w in words(raw) if w not in STATES and not (w.isdigit() and len(w) == 4)]
            if not rest or "".join(rest) in places:
                continue  # a bare suburb / state / postcode line stays readable
            if is_street_line(raw):
                yield Entry("ADDRESS", raw, src)
            elif len(words(raw)) >= 2:
                yield Entry("SITE_NAME", raw, src)
        elif kind == "COMPANY":
            yield Entry(companies.get(squash(raw), "CUSTOMER_NAME"), raw, src)
        else:
            yield Entry(kind, raw, src)


def read_pack_table(pack: Path, table: str) -> Iterator[dict[str, Any]]:
    """Rows of OSTENDO.<table>.csv.gz from a pack folder (or its csv/ subfolder)."""
    for p in (
        pack / "csv" / f"OSTENDO.{table}.csv.gz",
        pack / f"OSTENDO.{table}.csv.gz",
        pack / "csv" / f"{table}.csv",
    ):
        if p.exists():
            opener = gzip.open if p.suffix == ".gz" else open
            with opener(p, "rt", encoding="utf-8-sig", newline="") as fh:
                yield from csv.DictReader(fh)
            return


def build_dictionary(
    out: Path,
    rows: Mapping[str, Iterable[dict[str, Any]]] | None = None,
    pack: Path | None = None,
    source: str = "",
) -> dict[str, Any]:
    """Build the dictionary DuckDB file at ``out`` (written to ``out.tmp``, then swapped in). Returns stats only."""
    if rows is None and pack is None:
        raise ValueError("give rows or a pack folder")

    def table_rows(t: str) -> Iterable[dict[str, Any]]:
        if rows is not None:
            return list(rows.get(t, []))
        assert pack is not None
        return read_pack_table(pack, t)

    t0 = time.time()
    cache: dict[str, list[dict[str, Any]]] = {}

    def get(t: str) -> list[dict[str, Any]]:
        if t not in cache:
            cache[t] = list(table_rows(t))
        return cache[t]

    places: set[str] = set()
    for t, cols in PLACE_COLS.items():
        for r in get(t):
            for c in cols:
                v = _clean(r.get(c))
                if v:
                    places.add(squash(v))
    companies: dict[str, str] = {}
    for r in get("SUPPLIERMASTER"):
        if r.get("SUPPLIER"):
            companies[squash(_clean(r["SUPPLIER"]))] = "SUPPLIER_NAME"
    for r in get("CUSTOMERMASTER"):
        if r.get("CUSTOMER"):
            companies[squash(_clean(r["CUSTOMER"]))] = "CUSTOMER_NAME"

    readable: dict[str, str] = {}
    item_words: dict[str, int] = {}
    for t, cols in (("ITEMMASTER", ITEM_COLS), ("SALESLINES", SALESLINE_COLS)):
        for r in table_rows(t):
            code, desc = _clean(r.get(cols[0])), _clean(r.get(cols[1]))
            if code:
                readable.setdefault(squash(code), "item_code")
            if desc and t == "ITEMMASTER":
                readable.setdefault(squash(desc), "item_desc")
                for w in set(words(desc)):
                    if w.isalpha():
                        item_words[w] = item_words.get(w, 0) + 1
    for w in item_words:
        readable.setdefault(w, "item_word")
    for p in places:
        readable.setdefault(p, "place")

    seen: dict[tuple[str, str], Entry] = {}
    skipped_product = 0
    for t in FIELDS:
        for r in get(t):
            for e in entries_from_row(t, r, companies, places):
                sq = e.raw.lower() if e.kind == "EMAIL" else squash(e.raw)
                if not sq:
                    continue
                if e.kind in NAME_KINDS and readable.get(sq) in ("item_code", "item_desc"):
                    skipped_product += 1
                    continue
                seen.setdefault((e.kind, sq), e)
        cache.pop(t, None)

    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    if tmp.exists():
        tmp.unlink()
    h = hashlib.sha256()
    for k, sq in sorted(seen):
        h.update(f"{k}\x00{sq}\n".encode())
    version = h.hexdigest()[:16]
    con = duckdb.connect(str(tmp))
    try:
        con.execute("CREATE TABLE ident(kind VARCHAR, raw VARCHAR, sq VARCHAR, src VARCHAR)")
        _bulk(con, "ident", [(k, e.raw, sq, e.src) for (k, sq), e in seen.items()])
        con.execute("CREATE TABLE readable(sq VARCHAR, what VARCHAR)")
        _bulk(con, "readable", list(readable.items()))
        counts = dict(con.execute("SELECT kind, count(*) FROM ident GROUP BY kind ORDER BY kind").fetchall())
        meta = {
            "version": version,
            "built_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "source": source or (str(pack) if pack else "rows"),
            "values": str(len(seen)),
            "skipped_product_names": str(skipped_product),
            "build_seconds": f"{time.time() - t0:.1f}",
        }
        con.execute("CREATE TABLE meta(key VARCHAR, value VARCHAR)")
        con.executemany("INSERT INTO meta VALUES (?,?)", list(meta.items()))
        con.execute("CHECKPOINT")
    finally:
        con.close()
    if out.exists():
        prev = out.with_name(out.name + ".prev")
        if prev.exists():
            prev.unlink()
        out.replace(prev)
    tmp.replace(out)
    return {**meta, "by_kind": counts}


def _bulk(con: Any, table: str, rows: list[tuple[str, ...]]) -> None:
    """Fast insert: parameter binding is ~0.3 ms a row in DuckDB (minutes for the whole dictionary on the VM), so the
    rows go through a private temporary CSV next to the database (all columns text), which is then deleted."""
    if not rows:
        return
    db = con.execute("SELECT path FROM duckdb_databases() WHERE database_name = current_database()").fetchone()
    folder = Path(db[0]).parent if db and db[0] else Path(tempfile.gettempdir())
    fd, name = tempfile.mkstemp(prefix=f".{table}-", suffix=".csv", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh, lineterminator="\n").writerows(rows)
        width = len(rows[0])
        cols = "{" + ",".join(f"'c{i}': 'VARCHAR'" for i in range(width)) + "}"
        con.execute(
            f"INSERT INTO {table} SELECT * FROM read_csv(?, header=false, columns={cols}, quote='\"', escape='\"', "
            "delim=',', new_line='\\n', strict_mode=true, all_varchar=true)",
            [name],
        )
    finally:
        os.unlink(name)


def _deletes(s: str) -> set[str]:
    return {s[:i] + s[i + 1 :] for i in range(len(s))}


@dataclass
class Dictionary:
    """In-memory matchers over the dictionary file. Holds raw values; never serialised anywhere else."""

    tok: TypedTokenizer
    version: str = "empty"
    index: ProtectedIndex = field(default_factory=ProtectedIndex)
    canonical: dict[str, str] = field(default_factory=dict)  # token -> first raw spelling (owner-side reverse)
    single: dict[str, tuple[str, str]] = field(default_factory=dict)  # lower word -> (token, kind)
    short_multi: dict[tuple[str, ...], tuple[str, str]] = field(default_factory=dict)  # lower words -> (token, kind)
    fuzzy: dict[str, list[int]] = field(default_factory=dict)  # deletion variant -> fuzzy entry ids
    fuzzy_entries: list[tuple[str, str, str]] = field(default_factory=list)  # (sq, token, kind)
    readable: dict[str, str] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None, tok: TypedTokenizer, fuzzy: bool = True) -> Dictionary:
        d = cls(tok=tok)
        if path is None:
            return d
        con = duckdb.connect(str(path), read_only=True)
        try:
            meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
            rows = con.execute("SELECT kind, raw, sq FROM ident").fetchall()
            d.readable = dict(con.execute("SELECT sq, what FROM readable").fetchall())
        finally:
            con.close()
        d.version = meta.get("version", "unknown")
        for kind, raw, sq in rows:
            d.add(kind, raw, sq, fuzzy=fuzzy)
        d.stats = {
            "version": d.version,
            "built_at": meta.get("built_at"),
            "values": len(rows),
            "single_words": len(d.single),
            "short_multi": len(d.short_multi),
            "fuzzy_names": len(d.fuzzy_entries),
        }
        return d

    def token_for(self, kind: str, raw: str) -> str:
        t = self.tok.token(kind, raw)
        assert t is not None
        return t

    def add(self, kind: str, raw: str, sq: str | None = None, fuzzy: bool = True) -> str | None:
        sq = sq if sq is not None else (raw.lower() if kind == "EMAIL" else squash(raw))
        t = self.tok.token(kind, raw)
        if t is None:
            return None
        self.canonical.setdefault(t, raw)
        self.index.add(kind, raw, t)
        if kind in ("EMAIL", "PHONE", "ABN"):
            return t
        self._add_short(raw, t, kind)
        if kind not in NAME_KINDS:
            return t
        variants = {raw}
        if kind in ("CUSTOMER_NAME", "SUPPLIER_NAME", "SITE_NAME"):
            c = core_name(raw)
            if c and c != raw and (len(words(c)) >= 2 or len(squash(c)) >= 10):
                variants.add(c)
                self.index.add(kind, c, t)
        if kind in ("CUSTOMER_NAME", "SUPPLIER_NAME"):
            ws = words(core_name(raw) or raw)
            # short names: the first 2..n-1 words of a 3+ word name ("Acme Wholesale" for "Acme Wholesale Supplies"),
            # when they carry a distinctive word (not only product/common words) and are long enough to be specific
            for k in range(2, len(ws)):
                pre = ws[:k]
                psq = "".join(pre)
                if len(psq) >= 10 and any(w not in COMMON and w not in self.readable and not w.isdigit() for w in pre):
                    p = " ".join(pre)
                    variants.add(p)
                    self.index.add(kind, p, t)
        for v in variants:
            ws = words(v)
            vsq = squash(v)
            if v is not raw:
                self._add_short(v, t, kind)
            if fuzzy and len(ws) >= 2 and 10 <= len(vsq) <= 48:
                eid = len(self.fuzzy_entries)
                self.fuzzy_entries.append((vsq, t, kind))
                for dk in (vsq, *_deletes(vsq)):
                    self.fuzzy.setdefault(dk, []).append(eid)
        return t

    def _add_short(self, v: str, t: str, kind: str) -> None:
        """Values too short for the free-text index (5-9 letters as one word, 5-7 over several words) are matched as
        whole words: one word -> ``single``, several -> ``short_multi``. Never a value made only of product vocabulary,
        places or common words (those stay readable)."""
        ws = tuple(words(v))
        vsq = "".join(ws)
        if not ws or not any(ch.isalpha() for ch in vsq):
            return
        if len(ws) == 1:
            if 5 <= len(vsq) <= 9 and vsq not in COMMON and self.readable.get(vsq) is None:
                self.single.setdefault(vsq, (t, kind))
        elif (
            5 <= len(vsq) < 8 and len(ws) <= 4 and not all(w in COMMON or w in self.readable or w.isdigit() for w in ws)
        ):
            self.short_multi.setdefault(ws, (t, kind))

    def fuzzy_lookup(self, sq: str) -> tuple[str, str] | None:
        """(token, kind) of the one dictionary name within one edit of ``sq`` (None if none or ambiguous)."""
        if len(sq) < 9:
            return None
        hits: set[int] = set()
        for k in (sq, *_deletes(sq)):
            hits.update(self.fuzzy.get(k, ()))
        best: set[tuple[str, str]] = set()
        for eid in hits:
            vsq, t, kind = self.fuzzy_entries[eid]
            if vsq == sq or _within_one(vsq, sq):
                best.add((t, kind))
        return next(iter(best)) if len(best) == 1 else None


def _within_one(a: str, b: str) -> bool:
    """Levenshtein distance <= 1, or one adjacent transposition."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if la > lb:
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1 :]


def dictionary_stats(path: Path) -> dict[str, Any]:
    """Counts only (no values), for health checks and reports."""
    con = duckdb.connect(str(path), read_only=True)
    try:
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
        meta["by_kind"] = dict(con.execute("SELECT kind, count(*) FROM ident GROUP BY kind ORDER BY kind").fetchall())
        return meta
    finally:
        con.close()


def rows_from_csv_text(text: str) -> list[dict[str, Any]]:
    return list(csv.DictReader(io.StringIO(text)))
