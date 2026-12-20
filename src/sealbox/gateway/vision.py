"""Sealbox vision: seal the identifying text in a picture before a cloud OCR reader sees it.

The app reads the picture on its own machine first (Windows OCR on the VM, tesseract/RapidOCR on a dev machine) and
sends the gateway only the words it read, each with its box. The gateway, which holds the dictionary, finds every
identifying value in those words, OCR noise included, and answers with a paint plan: one box per hit and the short
placeholder tag ("[C1]", "[P2]", "[A1]", ...) to draw in its place. The app paints the boxes, reads the painted picture
again on its own machine and asks the gateway to check those words too; only a picture whose re-read holds no
identifying value is marked verified (by its SHA-256), and only that exact picture may go out on the OCR route.
The cloud reader transcribes the tags like any other text; the gateway turns them back into the real values
before the answer reaches the app. Nothing about the values leaves the machine: the plan carries boxes and tags,
never text.

Matching, in order, over the page text (lines joined with newlines, so context names such as "Attn:" still work):

1. the gateway ``Masker`` (dictionary exact / normalised / company core and short names / single words / one-edit fuzzy,
   e-mails, phones, street lines, PO boxes, ABNs, bank details, context names);
2. OCR-folded fuzzy names: 0/o, 1/l/i/|, 5/s, rn/m and vv/w are folded on both sides, then up to one edit (two for
   names of 14+ letters) against the multi-word dictionary names and single-word names (exact after folding);
3. loose numbers: runs of digit-like words (O->0, l/I->1, S->5, B->8 inside mostly-digit words) that make an Australian
   phone number, a known phone/ABN, a checksum-valid ABN, or any 8+ digit run after a phone label (Ph, Tel, Mob, Fax);
4. loose e-mails: any word with an @ (or the (c) sign OCR makes of it) between letters.

Placeholder tags are not secrets: they name a hit in this picture only and map, inside the gateway, to the sealbox token
and the value. A seal expires after ``ttl_s`` and is used once.
"""

from __future__ import annotations

import difflib
import hashlib
import io
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from ..nexus.tokens import TYPED_TOKEN_RE, abn_valid, squash
from .dictionary import COMMON, Dictionary, words
from .scanner import Masker, MaskResult

LETTER = {
    "CUSTOMER_NAME": "C",
    "SUPPLIER_NAME": "S",
    "PERSON_NAME": "P",
    "STAFF_NAME": "P",
    "SITE_NAME": "L",
    "ADDRESS": "A",
    "EMAIL": "E",
    "PHONE": "T",
    "ABN": "B",
    "BANK": "K",
    "ID": "I",
    "WITHHELD": "I",
}
TAG_RE = re.compile(r"[\[\(\{<]\s*([A-Z])\s*[-_ ]?\s*([0-9OIli|!]{1,2})\s*[\]\)\}>]")
TAG_HALF_RE = re.compile(r"(?<![A-Za-z0-9])(?:\[([A-Z])([0-9OIl|]{1,2})(?![A-Za-z0-9])|([A-Z])([0-9OIl|]{1,2})\])")
LOOKS_LIKE_TAG = re.compile(r"^[\[\(\{<|lI1]?[A-Z][0-9OIli|!]{1,2}[\]\)\}>|lI1Ji]?$")
_FOLD = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("|", "l"), ("!", "l"), ("5", "s"), ("$", "s")]
_DIGITISH = str.maketrans(
    {
        "O": "0",
        "o": "0",
        "D": "0",
        "Q": "0",
        "l": "1",
        "I": "1",
        "|": "1",
        "i": "1",
        "S": "5",
        "s": "5",
        "B": "8",
        "Z": "2",
        "z": "2",
        "G": "6",
        "b": "6",
    }
)
PHONE_LABEL = re.compile(r"(?i)(?<![a-z])(?:ph|phone|tel|telephone|mob|mobile|cell|fax|p|t|m|f|w|direct|dd)\s*[:.#]")
PHONE_DIGITS = [
    re.compile(r"0[2-478]\d{8}"),
    re.compile(r"61[2-478]\d{8}"),
    re.compile(r"1[38]00\d{6}"),
]
EMAILISH = re.compile(r"[A-Za-z0-9]\s*[@©®]\s*[A-Za-z0-9]|[A-Za-z0-9]\((?:at|a)\)[A-Za-z0-9]", re.I)
MONEY = re.compile(r"^[$€£]|\d[.,]\d{2}$|%$")


def fold(s: str) -> str:
    s = s.lower()
    for a, b in _FOLD:
        s = s.replace(a, b)
    return "".join(ch for ch in s if ch.isalnum())


def lev(a: str, b: str, cap: int) -> int:
    """Levenshtein distance, stopping early above ``cap``."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        lo = cap + 1
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            lo = min(lo, cur[j])
        if lo > cap:
            return cap + 1
        prev = cur
    return prev[-1]


@dataclass
class Word:
    t: str
    x: float
    y: float
    w: float
    h: float
    line: Any = None
    c: float | None = None


@dataclass
class SealHit:
    words: list[int]  # word indexes (page order)
    token: str
    kind: str
    raw: str  # what the tag turns back into: the dictionary spelling, or the text read here for a pattern hit
    source: str


@dataclass
class Seal:
    seal_id: str
    created: float
    labels: dict[str, tuple[str, str, str]]  # tag -> (token, kind, raw)
    plan: list[dict[str, Any]]
    image_sha: str | None = None
    used: bool = False
    rounds: int = 0


def parse_words(items: Any, max_words: int = 6000) -> list[Word]:
    if not isinstance(items, list) or len(items) > max_words:
        raise ValueError(f"words must be a list (at most {max_words})")
    out: list[Word] = []
    for it in items:
        if not isinstance(it, dict):
            raise ValueError("each word is an object")
        t = str(it.get("t", ""))[:200]
        x, y, w, h = (float(it.get(k, 0) or 0) for k in ("x", "y", "w", "h"))
        if not all(0 <= v <= 1.5 for v in (x, y, w, h)):
            raise ValueError("word boxes are fractions of the picture")
        c = it.get("c")
        out.append(Word(t, x, y, w, h, it.get("l"), float(c) if isinstance(c, (int, float)) else None))
    return out


def group_lines(ws: list[Word]) -> list[list[int]]:
    """Word indexes by line, top to bottom, left to right. Uses the reader's own line ids when it gives them."""
    idx = [i for i, w in enumerate(ws) if w.t.strip()]
    if idx and all(ws[i].line is not None for i in idx):
        by: dict[Any, list[int]] = {}
        for i in idx:
            by.setdefault(ws[i].line, []).append(i)
        lines = list(by.values())
    else:
        lines = []
        for i in sorted(idx, key=lambda i: (ws[i].y + ws[i].h / 2, ws[i].x)):
            cy = ws[i].y + ws[i].h / 2
            for ln in lines:
                ref = ws[ln[-1]]
                if abs((ref.y + ref.h / 2) - cy) < 0.5 * max(ref.h, ws[i].h):
                    ln.append(i)
                    break
            else:
                lines.append([i])
    for ln in lines:
        ln.sort(key=lambda i: ws[i].x)
    lines.sort(key=lambda ln: min(ws[i].y for i in ln))
    return lines


class OcrSealer:
    def __init__(self, dictionary: Dictionary, masker: Masker | None = None) -> None:
        self.d = dictionary
        self.masker = masker or Masker(dictionary)
        self._fz: dict[str, list[int]] | None = None
        self._fz_entries: list[tuple[str, str, str]] = []
        self._single_fold: dict[str, tuple[str, str]] = {}
        self._known_digits: dict[str, str] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ folded indexes (built on first use)
    def _ensure(self) -> None:
        if self._fz is not None:
            return
        with self._lock:
            if self._fz is not None:
                return
            fz: dict[str, list[int]] = {}
            ents: list[tuple[str, str, str]] = []
            for vsq, t, kind in self.d.fuzzy_entries:
                f = fold(vsq)
                if len(f) < 9:
                    continue
                eid = len(ents)
                ents.append((f, t, kind))
                for k in (f, *{f[:i] + f[i + 1 :] for i in range(len(f))}):
                    fz.setdefault(k, []).append(eid)
            self._single_fold = {fold(w): v for w, v in self.d.single.items()}
            self._known_digits = dict(self.d.index.digit_map)
            self._fz_entries = ents
            self._fz = fz

    def _fuzzy_fold(self, f: str) -> tuple[str, str] | None:
        assert self._fz is not None
        if len(f) < 9:
            return None
        cap = 2 if len(f) >= 14 else 1
        cands: set[int] = set()
        for k in (f, *{f[:i] + f[i + 1 :] for i in range(len(f))}):
            cands.update(self._fz.get(k, ()))
        best: dict[tuple[str, str], int] = {}
        for eid in cands:
            vf, t, kind = self._fz_entries[eid]
            dist = lev(vf, f, cap)
            if dist <= cap:
                best[(t, kind)] = min(dist, best.get((t, kind), 99))
        if not best:
            return None
        lo = min(best.values())
        top = [k for k, v in best.items() if v == lo]
        return top[0] if len(top) == 1 else None

    # ------------------------------------------------------------------ scan
    def scan(self, ws: list[Word]) -> list[SealHit]:
        self._ensure()
        lines = group_lines(ws)
        text_parts: list[str] = []
        spans: dict[int, tuple[int, int]] = {}
        pos = 0
        for ln in lines:
            for k, i in enumerate(ln):
                if k:
                    text_parts.append(" ")
                    pos += 1
                t = ws[i].t
                spans[i] = (pos, pos + len(t))
                text_parts.append(t)
                pos += len(t)
            text_parts.append("\n")
            pos += 1
        text = "".join(text_parts)
        hits: list[SealHit] = []
        taken: set[int] = set()

        def take(idx: list[int], token: str, kind: str, raw: str, source: str) -> None:
            # product data stays readable: a word that is a known item code is never covered (not even inside a hit)
            idx = [i for i in idx if i not in taken and (kind == "EMAIL" or not self._is_code(ws[i].t))]
            if not idx:
                return
            taken.update(idx)
            hits.append(SealHit(sorted(idx), token, kind, raw, source))

        # 1. the gateway's own text scan
        res = MaskResult(None)
        masked = self.masker.mask_text(text, "ocr", res)
        if masked != text:
            for a, b, tok in _token_origins(text, masked, res.reverse, self.d.canonical):
                hint = max(len(self.d.canonical.get(tok, "")), len(res.reverse.get(tok, "")), 12)
                if b - a > 2 * hint + 12:  # the walk lost its place: keep the token's own length, never a runaway span
                    b = a + hint
                idx = [i for i, (s, e) in spans.items() if s < b and a < e]
                kind = (TYPED_TOKEN_RE.fullmatch(tok) or [None, "X"])[1] or "X"
                if kind == "PHONE" and len(re.sub(r"\D", "", text[a:b])) <= 6 and not _labelled(text, a):
                    continue  # "13 12 34"-style numbers are mostly order or job numbers unless a phone label says so
                raw = self.d.canonical.get(tok) or res.reverse.get(tok) or text[a:b]
                take(idx, tok, kind, raw, "scan")

        # 2. OCR-folded fuzzy names, 3. loose numbers, 4. loose e-mails: per line, on words not taken yet
        for ln in lines:
            self._names(ws, ln, taken, take)
            self._numbers(ws, ln, taken, take)
            for i in ln:
                if i not in taken and EMAILISH.search(ws[i].t):
                    raw = ws[i].t.strip()
                    take([i], self.d.token_for("EMAIL", raw.lower()), "EMAIL", raw, "ocr_email")
        hits.sort(key=lambda h: h.words[0])
        return hits

    def _is_code(self, t: str) -> bool:
        sq = squash(t)
        return len(sq) >= 4 and any(ch.isdigit() for ch in sq) and self.d.readable.get(sq) == "item_code"

    def _names(self, ws: list[Word], ln: list[int], taken: set[int], take: Any) -> None:
        n = len(ln)
        k = 0
        while k < n:
            done = False
            for m in range(min(6, n - k), 0, -1):
                grp = ln[k : k + m]
                if any(i in taken for i in grp):
                    continue
                phrase = " ".join(ws[i].t for i in grp)
                ww = words(phrase)
                if not ww or not any(ch.isalpha() for ch in phrase) or sum(ch.isdigit() for ch in phrase) > 3:
                    continue
                if all(w in self.d.readable or w in COMMON or len(w) < 3 for w in ww):
                    continue
                f = fold(phrase)
                hit = self._fuzzy_fold(f) if m >= 2 else None
                if hit is None and m == 1 and 5 <= len(f) <= 9:
                    hit = self._single_fold.get(f)
                    if hit and (squash(phrase) in self.d.readable or squash(phrase) in COMMON):
                        hit = None
                if hit:
                    take(grp, hit[0], hit[1], self.d.canonical.get(hit[0], phrase), "ocr_fuzzy")
                    k += m
                    done = True
                    break
            if not done:
                k += 1

    def _numbers(self, ws: list[Word], ln: list[int], taken: set[int], take: Any) -> None:
        run: list[int] = []
        state = {"labelled": False}

        def flush() -> None:
            if not run:
                return
            digs: list[tuple[str, int]] = []
            for i in run:
                for ch in ws[i].t.translate(_DIGITISH):
                    if ch.isdigit():
                        digs.append((ch, i))
            s = "".join(c for c, _ in digs)
            found: list[tuple[int, int, str]] = []
            for rx in PHONE_DIGITS:
                for m in rx.finditer(s):
                    found.append((m.start(), m.end(), "PHONE"))
            for key in self._known_digits:
                if len(key) >= 8:
                    p = s.find(key)
                    if p >= 0:
                        found.append((p, p + len(key), "KNOWN"))
            for m in re.finditer(r"(?=(\d{11}))", s):
                if abn_valid(m.group(1)):
                    found.append((m.start(), m.start() + 11, "ABN"))
            if state["labelled"] and len(s) >= 8 and not found:
                found.append((0, len(s), "PHONE"))
            for a, b, kind in sorted(found, key=lambda f: (f[0], -(f[1] - f[0]))):
                if (a > 0 and digs[a - 1][1] == digs[a][1]) or (b < len(digs) and digs[b][1] == digs[b - 1][1]):
                    continue  # inside a longer number (a PO, a code): not a phone of its own
                idx = sorted({digs[j][1] for j in range(a, b)})
                raw = " ".join(ws[i].t for i in idx)
                if kind == "KNOWN":
                    tok = self._known_digits[s[a:b]]
                    kind = "ABN" if tok.startswith("[ABN") else "PHONE"
                else:
                    tok = self.d.token_for(kind, s[a:b])
                take(idx, tok, kind, raw, "ocr_number")
            run.clear()

        prev = ""
        for i in ln:
            t = ws[i].t.strip()
            lab = re.match(r"(?i)^(?:ph|phone|tel|telephone|mob|mobile|cell|fax|p|t|m|f|direct|dd)\s*[:.#]\s*", t)
            core = re.sub(r"[\s()+\-./:]", "", t[lab.end() :] if lab else t)
            dig = sum(ch.isdigit() for ch in core)
            ok = i not in taken and bool(core) and not MONEY.search(t)
            ok = (
                ok
                and all(ch.isdigit() or ch in "OoDQlI|iSsBZzGb" for ch in core)
                and dig >= max(1, int(0.6 * len(core)))
                and sum(not ch.isdigit() for ch in core) <= 1
            )
            if ok:
                if not run:
                    state["labelled"] = bool(lab) or (
                        bool(PHONE_LABEL.search(prev[-12:] + " ")) and bool(re.search(r"[:.#]\s*$", prev))
                    )
                run.append(i)
            else:
                flush()
            prev = t
        flush()

    # ------------------------------------------------------------------ plan / check
    def plan(
        self,
        ws: list[Word],
        pad: float = 0.15,
        existing: dict[str, tuple[str, str, str]] | None = None,
        skip_tags: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, tuple[str, str, str]], dict[str, int]]:
        """Paint plan for ``ws``. ``existing`` (a second round): the seal's tags so far - the same value keeps its tag
        and new ones continue the numbering; ``skip_tags``: words that are only a tag are left out (a painted re-read)."""
        if skip_tags:
            ws = [w if not LOOKS_LIKE_TAG.match(w.t.strip()) else Word("", w.x, w.y, w.w, w.h, w.line, w.c) for w in ws]
        hits = self.scan(ws)
        labels: dict[str, tuple[str, str, str]] = dict(existing or {})
        by_token: dict[str, str] = {v[0]: k for k, v in labels.items()}
        counter: dict[str, int] = {}
        for tag in labels:
            m = re.fullmatch(r"\[([A-Z])(\d+)\]", tag)
            if m:
                counter[m.group(1)] = max(counter.get(m.group(1), 0), int(m.group(2)))
        plan: list[dict[str, Any]] = []
        kinds: dict[str, int] = {}
        for h in hits:
            tag = by_token.get(h.token)
            if tag is None:
                letter = LETTER.get(h.kind, "X")
                counter[letter] = counter.get(letter, 0) + 1
                tag = f"[{letter}{counter[letter]}]"
                by_token[h.token] = tag
                labels[tag] = (h.token, h.kind, h.raw)
            kinds[h.kind] = kinds.get(h.kind, 0) + 1
            # one box per line segment; the tag goes in the first one
            segs: list[list[int]] = []
            for i in h.words:
                if (
                    segs
                    and abs((ws[segs[-1][-1]].y + ws[segs[-1][-1]].h / 2) - (ws[i].y + ws[i].h / 2)) < 0.5 * ws[i].h
                ):
                    segs[-1].append(i)
                else:
                    segs.append([i])
            for n, seg in enumerate(segs):
                x0 = min(ws[i].x for i in seg)
                y0 = min(ws[i].y for i in seg)
                x1 = max(ws[i].x + ws[i].w for i in seg)
                y1 = max(ws[i].y + ws[i].h for i in seg)
                p = pad * (y1 - y0)
                x0, y0, x1, y1 = max(0.0, x0 - p), max(0.0, y0 - p), min(1.0, x1 + p), min(1.0, y1 + p)
                plan.append(
                    {
                        "x": round(x0, 5),
                        "y": round(y0, 5),
                        "w": round(x1 - x0, 5),
                        "h": round(y1 - y0, 5),
                        "label": tag if n == 0 else "",
                    }
                )
        return plan, labels, kinds

    def leaks(self, ws: list[Word]) -> dict[str, int]:
        """Identifying values still readable in a painted picture's re-read (counts by kind, never values). Words that
        are only a placeholder tag are left out."""
        keep = [w for w in ws if not LOOKS_LIKE_TAG.match(w.t.strip())]
        out: dict[str, int] = {}
        for h in self.scan(keep):
            out[h.kind] = out.get(h.kind, 0) + 1
        return out


def _squash_end(orig: str, start: int, target: str) -> int | None:
    """Where ``orig`` from ``start`` has covered exactly the letters and digits of ``target`` (squashed), or None."""
    if not target:
        return None
    acc = ""
    i = start
    while i < len(orig) and len(acc) < len(target):
        acc += "".join(c for c in orig[i].casefold() if c.isalnum())
        i += 1
    return i if acc == target else None


def _token_origins(
    orig: str, masked: str, reverse: dict[str, str] | None = None, canonical: dict[str, str] | None = None
) -> list[tuple[int, int, str]]:
    """(start, end, token) in ``orig`` for each token the scan wrote into ``masked``.

    Walks the literal text between tokens (the scan leaves it as written): each token starts right after its preceding
    literal and ends where the caller's own spelling of it ends (``reverse``), else where the next literal starts.
    Falls back to a character alignment for a token the walk cannot place."""
    reverse = reverse or {}
    toks = list(TYPED_TOKEN_RE.finditer(masked))
    lits: list[str] = []
    p = 0
    for m in toks:
        lits.append(masked[p : m.start()])
        p = m.end()
    lits.append(masked[p:])
    out: list[tuple[int, int, str]] = []
    pos = 0
    for k, m in enumerate(toks):
        tok = m.group(0)
        lit, nxt = lits[k], lits[k + 1]
        at = orig.find(lit, pos) if lit else pos
        if at < 0:
            return out + [x for x in _token_origins_diff(orig, masked) if x[0] >= pos]
        start = at + len(lit)
        raw = reverse.get(tok, "")
        canon_end = _squash_end(orig, start, squash(canonical.get(tok, ""))) if canonical else None
        if canon_end is not None and (not nxt or orig.startswith(nxt, canon_end) or nxt.isspace() or nxt[:1].isspace()):
            end = canon_end
        elif raw and orig.startswith(raw, start):
            end = start + len(raw)
        elif nxt:
            end = orig.find(nxt, start + max(1, len(raw) - 3) if raw else start + 1)
            if end < 0:
                end = orig.find(nxt, start + 1)
            if end < 0:
                return out + [x for x in _token_origins_diff(orig, masked) if x[0] >= pos]
        else:
            end = len(orig)
        a, b = start, end
        while a < b and orig[a].isspace():
            a += 1
        while b > a and orig[b - 1].isspace():
            b -= 1
        if a < b:
            out.append((a, b, tok))
        pos = end
    return out


def _token_origins_diff(orig: str, masked: str) -> list[tuple[int, int, str]]:
    sm = difflib.SequenceMatcher(None, orig, masked, autojunk=False)
    m2o: dict[int, int] = {}
    for tag, i1, _i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for k in range(j2 - j1):
                m2o[j1 + k] = i1 + k
    out: list[tuple[int, int, str]] = []
    for m in TYPED_TOKEN_RE.finditer(masked):
        ts, te = m.span()
        a = 0
        for j in range(ts - 1, -1, -1):
            if j in m2o:
                a = m2o[j] + 1
                break
        b = len(orig)
        for j in range(te, len(masked)):
            if j in m2o:
                b = m2o[j]
                break
        while a < b and orig[a].isspace():
            a += 1
        while b > a and orig[b - 1].isspace():
            b -= 1
        if a < b:
            out.append((a, b, m.group(0)))
    return out


def _labelled(text: str, at: int) -> bool:
    """A phone label (Ph, Tel, Mob, Fax, ...) just before ``at`` on the same line."""
    line_start = text.rfind("\n", 0, at) + 1
    return bool(PHONE_LABEL.search(text[max(line_start, at - 14) : at]))


def _same_line_gap_ok(ws: list[Word], i: int, j: int) -> bool:
    return abs((ws[i].y + ws[i].h / 2) - (ws[j].y + ws[j].h / 2)) < 0.5 * max(ws[i].h, ws[j].h)


def unseal_text(text: str, labels: dict[str, tuple[str, str, str]]) -> tuple[str, int, list[str]]:
    """Placeholder tags in a cloud reader's answer -> the values they stand for. Tolerates the reader's own noise
    (``(C1)``, ``[Cl]``, ``[C 1]``, one bracket lost). Returns (text, tags restored, tags never seen)."""
    seen: set[str] = set()

    def norm_tag(letter: str, num: str) -> str:
        return f"[{letter}{num.translate(str.maketrans({'O': '0', 'I': '1', 'l': '1', '|': '1', 'i': '1', '!': '1'}))}]"

    def rep(m: re.Match[str]) -> str:
        g = [x for x in m.groups() if x is not None]
        tag = norm_tag(g[0], g[1])
        if tag in labels:
            seen.add(tag)
            return labels[tag][2]
        return m.group(0)

    out = TAG_RE.sub(rep, text)
    out = TAG_HALF_RE.sub(rep, out)
    return out, len(seen), sorted(set(labels) - seen)


class SealRegistry:
    """Seals waiting for their picture's check and their one cloud call. In memory only; nothing is written."""

    def __init__(self, ttl_s: float = 900.0, max_open: int = 200) -> None:
        self.ttl_s = ttl_s
        self.max_open = max_open
        self._seals: dict[str, Seal] = {}
        self._lock = threading.Lock()

    def _gc(self) -> None:
        now = time.time()
        for k in [k for k, s in self._seals.items() if now - s.created > self.ttl_s or s.used]:
            del self._seals[k]

    def open(self, labels: dict[str, tuple[str, str, str]], plan: list[dict[str, Any]]) -> Seal:
        with self._lock:
            self._gc()
            if len(self._seals) >= self.max_open:
                raise RuntimeError("too many open seals")
            s = Seal(secrets.token_hex(12), time.time(), labels, plan)
            self._seals[s.seal_id] = s
            return s

    def get(self, seal_id: str) -> Seal | None:
        with self._lock:
            self._gc()
            return self._seals.get(str(seal_id or ""))

    def verify(self, seal_id: str, image_sha: str) -> bool:
        with self._lock:
            s = self._seals.get(seal_id)
            if s is None or s.used or not re.fullmatch(r"[0-9a-f]{64}", image_sha or ""):
                return False
            s.image_sha = image_sha
            return True

    def take(self, seal_id: str) -> Seal | None:
        """The verified seal for one cloud call (then it is spent)."""
        with self._lock:
            self._gc()
            s = self._seals.get(str(seal_id or ""))
            if s is None or s.used or s.image_sha is None:
                return None
            s.used = True
            return s


def image_sha(data_url_or_b64: str) -> str:
    import base64

    s = data_url_or_b64
    if s.startswith("data:"):
        s = s.split(",", 1)[1]
    return hashlib.sha256(base64.b64decode(s)).hexdigest()


def paint_pil(image: bytes, plan: list[dict[str, Any]], quality: int = 92) -> bytes:
    """Reference painter (dev machines, tests, the bench). The VM paints with System.Drawing to the same rules: a white
    box over each hit, the tag in black, as large as fits the box."""
    from PIL import Image, ImageDraw, ImageFont

    img = Image.open(io.BytesIO(image)).convert("RGB")
    W, H = img.size
    dr = ImageDraw.Draw(img)
    for b in plan:
        x0, y0 = int(b["x"] * W), int(b["y"] * H)
        x1, y1 = int((b["x"] + b["w"]) * W + 0.999), int((b["y"] + b["h"]) * H + 0.999)
        dr.rectangle([x0, y0, x1, y1], fill=(255, 255, 255))
        tag = b.get("label") or ""
        if not tag:
            continue
        size = max(8, int((y1 - y0) * 0.8))
        while True:
            font = _font(ImageFont, size)
            left, t, r, bt = dr.textbbox((0, 0), tag, font=font)
            if r - left <= max(8, x1 - x0) or size <= 8:
                break
            size -= 1
        dr.text((x0 + 1, y0 + max(0, ((y1 - y0) - (bt - t)) // 2) - t), tag, fill=(0, 0, 0), font=font)
    out = io.BytesIO()
    img.save(out, "JPEG", quality=quality)
    return out.getvalue()


_FONTS: dict[int, Any] = {}


def _font(ImageFont: Any, size: int) -> Any:
    if size not in _FONTS:
        f = None
        for name in (
            "DejaVuSans-Bold.ttf",
            "Arial Bold.ttf",
            "arialbd.ttf",
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
        ):
            try:
                f = ImageFont.truetype(name, size)
                break
            except OSError:
                continue
        _FONTS[size] = f or ImageFont.load_default()
    return _FONTS[size]
