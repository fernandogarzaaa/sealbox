"""Free-text PII tokenization and the protected-value scan used by the NeXus egress check.

``ProtectedIndex`` holds every raw value of a tokenize-mode field (names, street lines, e-mails, phones, ABNs)
in forms that survive re-casing, re-spacing and punctuation tricks; ``TextTokenizer`` replaces, in free text:

1. e-mail addresses (standard and obfuscated: ``jane [at] acme dot com``) -> ``[EMAIL_xxxx@domain]``;
2. any known protected value (vault names, street lines, ...), matched case/space/punctuation-insensitively
   on word boundaries -> its own token;
3. Australian street lines (``12 Smith Street``, ``Unit 3/4 King Rd``, ``PO Box 77``) -> ``[ADDRESS_xxxx]``,
   leaving suburb, state and postcode in clear;
4. phone numbers (AU landline/mobile/13/1300/1800, +intl) and checksum-valid ABNs;
5. display names in ``From:/To:/Cc:`` headers (every address in the list), sign-off names, the name lines of a
   signature block ("Jane Citizen | Sales", "Jane Citizen"), receiver labels ("Attn:/ATT:/Receiver:/Contact: ..."),
   greetings ("Hi Jane,") and "my name is ..." phrases -> PERSON_NAME.

Everything else (company names, item codes, PO numbers, quantities, prices, dates, notes) stays as written.
"""

from __future__ import annotations

import html
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from .tokens import TYPED_TOKEN_RE, TypedTokenizer, abn_valid, clean_text, digits, norm, norm_phone, squash

HTML_TAG_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9]*(?:\s[^<>]{0,300})?/?>")
PREFIX = 8  # squashed-prefix length for the protected-value index
_TLDS = (
    r"(?:com|net|org|edu|gov|biz|info|io|co|ai|app|dev|me|tv|us|uk|au|nz|ph|sg|hk|cn|tw|jp|de|fr|it|es|nl|ca|in|"
    r"id|my|th|vn|kr|za|ie|eu|asia)"
)
_DOT = r"(?:\s*(?:\.|\(dot\)|\[dot\]|\{dot\}|\sdot\s)\s*)"
_AT = r"(?:\s*(?:@|\(at\)|\[at\]|\{at\}|\sat\s)\s*)"
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![\w-])")
OBF_EMAIL_RE = re.compile(
    rf"(?<![\w.+-])[A-Za-z0-9_%+-]+(?:{_DOT}[A-Za-z0-9_%+-]+)*{_AT}[A-Za-z0-9-]+(?:{_DOT}[A-Za-z0-9-]+)*{_DOT}"
    rf"{_TLDS}(?:{_DOT}{_TLDS})?(?![\w-])",
    re.I,
)
_SEP = r"[\s.\-]?"
PHONE_RES = [
    re.compile(rf"(?<![\w/])\(0[2-8]\){_SEP}\d{{4}}{_SEP}\d{{4}}(?![\w/])"),
    re.compile(rf"(?<![\w/(])(?:\+?\(?61\)?{_SEP}\(?0?\)?|\(0\)|0)[2-478]\)?(?:{_SEP}\d){{8}}(?![\w/])"),
    re.compile(rf"(?<![\w/])1[38]00{_SEP}\d{{3}}{_SEP}\d{{3}}(?![\w/])"),
    re.compile(rf"(?<![\w/])13{_SEP}\d{{2}}{_SEP}\d{{2}}(?![\w/])"),
    re.compile(r"(?<![\w/])\+\d{1,3}[\s.\-]?(?:\(?\d+\)?[\s.\-]?){2,6}\d(?![\w/])"),
]
DIGIT_RUN_RE = re.compile(r"(?<![\w/])\+?\(?\d[\d\s().\-]{6,22}\d(?![\w/])")
ABN_RE = re.compile(r"(?<![\w/])\d{2}\s?\d{3}\s?\d{3}\s?\d{3}(?![\w/])")
_SUFFIX = (
    r"(?i:Street|St|Road|Rd|Avenue|Ave|Av|Drive|Dr|Court|Ct|Place|Pl|Crescent|Cres|Cr|Lane|Ln|Parade|Pde|Highway|"
    r"Hwy|Boulevard|Blvd|Bvd|Way|Close|Cl|Terrace|Tce|Circuit|Cct|Grove|Gr|Square|Sq|Esplanade|Esp|Mews|Row|"
    r"Track|Trail|Walk|Rise|Loop|Link|Mall|Promenade|Alley|Ally|Strip|Freeway|Fwy|Motorway)"
)
STREET_RE = re.compile(
    r"(?<![\w/])(?:(?i:Unit|Shop|Suite|Level|Lvl|Lot|Factory|Warehouse|Building|Bldg)\s*\d+[A-Za-z]?\s*[,/]?\s*)?"
    r"\d{1,5}[A-Za-z]?(?:\s*[-/]\s*\d{1,5}[A-Za-z]?)?,?\s+"
    r"(?:[A-Z][A-Za-z'’.\-]*\s+){0,3}[A-Z][A-Za-z'’\-]*\s+" + _SUFFIX + r"\b\.?"
)
POBOX_RE = re.compile(r"(?<![\w/])(?i:(?:G\.?P\.?O\.?|P\.?O\.?)\s*Box|Locked\s+Bag|Private\s+Bag)\s*\d{1,6}(?!\w)")
HEADER_NAME_RE = re.compile(
    r"^(?P<h>(?:From|To|Cc|Bcc|Reply-To|Sender)\s*:\s*)\"?(?P<n>[^\"<>\n@:]{2,60}?)\"?\s*(?=<)", re.I | re.M
)
SIGNOFF_RE = re.compile(
    r"^[ \t]*(?:kind\s+regards|best\s+regards|warm\s+regards|regards|many\s+thanks|thanks|thank\s+you|cheers|"
    r"sincerely|best|rgds|ta)\b[ \t]*[,.!\-]*[ \t]*(?P<rest>[^\n]*)\n?(?:[ \t]*\n)*(?P<next>[^\n]*)",
    re.I | re.M,
)
# Every display name in a To/Cc list ("To: Orders <o@x.au>; Jane Citizen <jane@x.au>"), not only the first.
HEADER_LIST_RE = re.compile(r"^(?:From|To|Cc|Bcc|Reply-To|Sender)\s*:[^\n]*$", re.I | re.M)
LIST_NAME_RE = re.compile(r"(?:^|[;,])\s*['\"]?(?P<n>[^;,'\"<>\n@:]{2,60}?)['\"]?\s*(?=<)")
# Receiver / contact labels: "ATT: oriel Vantassel", "Attn. Jane Citizen", "Receiver: ...". Names may be written lower case.
# In a PDF laid out in columns the label can sit mid-line after a column gap ("Tel: 07 ...      Attn: JANE CITIZEN   Code: X").
LABEL_NAME_RE = re.compile(
    r"(?:^[ \t>*]*|[ \t]{2,})(?:attn|att|attention|receiver|recipient|contact(?:[ \t]+(?:name|person))?|site[ \t]+contact|"
    r"deliver[ \t]+attn|name)[ \t]*[.:\-\u2013][ \t]*(?P<n>[^\n<>@:\d|]{2,60}?)(?=[ \t]{2,}|[ \t]*$)",
    re.I | re.M,
)
GREETING_RE = re.compile(
    r"^[ \t]*(?i:hi|hello|dear|hey|morning|afternoon)[ \t]+(?P<n>[A-Z][a-z'\u2019\-]+(?:[ \t]+[A-Z][a-z'\u2019\-]+){0,2})"
    r"[ \t]*[,!.]?[ \t]*$",
    re.M,
)
# A signature name with a title: "Jane Citizen | Sales Assistant", "Jane Citizen - Supply Chain Coordinator".
TITLE_LINE_RE = re.compile(
    r"^[ \t]*(?P<n>[A-Z][A-Za-z'\u2019\-]+(?:[ \t]+[A-Z][A-Za-z'\u2019\-]+){1,2})[ \t]*[|\u2013\u2014][ \t]*[A-Za-z][^\n]{1,60}$",
    re.M,
)
SIG_LINES = 8  # non-empty lines after a sign-off that may hold the writer's name (logo/url lines come first sometimes)
INTRO_RE = re.compile(
    r"\b(?:(?i:my\s+name\s+is)\s+(?P<n>[A-Z][a-z'’\-]+(?:\s+[A-Z][a-z'’\-]+){0,2})|"
    r"(?i:this\s+is)\s+(?P<m>[A-Z][a-z'’\-]+(?:\s+[A-Z][a-z'’\-]+){0,2})\s+(?i:from|at|here))"
)
_NAME_WORD = re.compile(r"^(?:[A-Z][a-z'’\-]+(?:-[A-Z][a-z'’]+)*|[A-Z]\.?|Mc[A-Z][a-z]+|O'[A-Z][a-z]+)$")
_NOT_NAME = {
    "team", "sales", "accounts", "orders", "admin", "info", "office", "support", "purchasing", "warehouse",
    "dispatch", "the", "and", "for", "from", "pty", "ltd", "limited", "inc", "llc", "co", "group", "company",
    "services", "supplies", "trading", "plumbing", "electrical", "industries", "australia", "customer", "service",
    "regards", "thanks", "kind", "best", "please", "order", "po", "hi", "hello", "dear", "manager", "department",
    "you", "again", "all", "everyone", "much", "heaps", "in", "advance", "attached", "see", "below",
}  # fmt: skip


@dataclass
class Found:
    token: str
    kind: str
    source: str  # "known" | "pattern"
    raw: str = field(repr=False, default="")  # never released; kept for the owner-side map


class ProtectedIndex:
    """Raw values of tokenize-mode fields, matchable regardless of case, spacing and punctuation."""

    def __init__(self) -> None:
        # prefix -> [(squashed, token, kind, (lead, trail))]; lead/trail: the raw value's own punctuation before its first
        # and after its last letter/digit ("Co." -> ("", ".")), so a text match can cover exactly what detokenize restores.
        self.squashed: dict[str, list[tuple[str, str, str, tuple[str, str]]]] = {}
        self.digit_map: dict[str, str] = {}  # phone/ABN digits -> token
        self.email_map: dict[str, str] = {}  # lowercased e-mail -> token
        self.exact: dict[str, str] = {}  # squashed value -> token (any length; for pattern-found names)
        # short identifiers (membership numbers, withheld bank details): squashed value -> (token, kind)
        self.short: dict[str, tuple[str, str]] = {}
        self.short_lengths: set[int] = set()
        self.n_values = 0

    def add(self, kind: str, raw: str, tok: str) -> None:
        s = clean_text(raw).strip()
        if not s:
            return
        if kind == "EMAIL":
            self.email_map[s.lower()] = tok
            self.n_values += 1
            return
        if kind in ("PHONE", "ABN"):
            d = norm_phone(s) if kind == "PHONE" else digits(s)
            if len(d) >= 8:
                self.digit_map[d] = tok
                self.n_values += 1
            return
        if kind in ("ID", "WITHHELD"):
            sq = squash(s)
            if 10 > len(sq) >= 5 and any(ch.isdigit() for ch in sq):
                self.short[sq] = (tok, kind)
                self.short_lengths.add(len(sq))
                self.n_values += 1
                return
        if kind in ("PERSON_NAME", "CUSTOMER_NAME", "STAFF_NAME"):
            parts = norm(kind, s).replace(",", " ").split()
            if len(parts) >= 2:  # "Citizen, Jane" / "CITIZEN Jane"
                self._add_squashed(squash(" ".join(parts[-1:] + parts[:-1])), tok, kind, multiword=True)
        sq = squash(s)
        if sq:
            self.exact.setdefault(sq, tok)
        self._add_squashed(sq, tok, kind, multiword=len(norm(kind, s).split()) >= 2, affix=_affix(s))

    def _add_squashed(self, sq: str, tok: str, kind: str, multiword: bool, affix: tuple[str, str] = ("", "")) -> None:
        if len(sq) < PREFIX or (not multiword and len(sq) < 10):
            return  # too short/common to match safely inside free text (still tokenized as a field)
        self.exact.setdefault(sq, tok)
        bucket = self.squashed.setdefault(sq[:PREFIX], [])
        if all(b[0] != sq for b in bucket):
            bucket.append((sq, tok, kind, affix))
            self.n_values += 1

    def discard_clear(self, clear_values: set[str]) -> None:
        """Values that are public elsewhere (e.g. a sole trader whose business name is a person's name) are not
        treated as secrets by the scan."""
        sqs = {squash(v) for v in clear_values if v}
        for key in list(self.squashed):
            self.squashed[key] = [b for b in self.squashed[key] if b[0] not in sqs]
            if not self.squashed[key]:
                del self.squashed[key]

    def find_known(self, text: str) -> list[tuple[int, int, str, str]]:
        """(start, end, token, kind) spans of known protected values (word-boundary aligned, non-overlapping)."""
        chars: list[str] = []
        pos: list[int] = []
        for i, ch in enumerate(text):
            for c in ch.casefold():
                if c.isalnum():
                    chars.append(c)
                    pos.append(i)
        sq = "".join(chars)
        hits: list[tuple[int, int, str, str]] = []
        for i in range(len(sq)):
            for n in self.short_lengths:
                hitv = self.short.get(sq[i : i + n])
                if hitv is not None:
                    start, end = pos[i], pos[i + n - 1] + 1
                    if (start == 0 or not text[start - 1].isalnum()) and (end == len(text) or not text[end].isalnum()):
                        hits.append((start, end, hitv[0], hitv[1]))
            if i > len(sq) - PREFIX:
                continue
            bucket = self.squashed.get(sq[i : i + PREFIX])
            if not bucket:
                continue
            for cand, tok, kind, (lead, trail) in bucket:
                if not sq.startswith(cand, i):
                    continue
                start, end = pos[i], pos[i + len(cand) - 1] + 1
                if start > 0 and text[start - 1].isalnum():
                    continue
                if end < len(text) and text[end].isalnum():
                    continue
                # The span covers the raw value's own leading/trailing punctuation when the text has it right there
                # ("... Co." / "(Wholesale)"): detokenize restores the whole raw value, so leaving it outside the token
                # would double that character.
                if lead and text[max(0, start - len(lead)) : start] == lead:
                    start -= len(lead)
                if trail and text[end : end + len(trail)] == trail:
                    end += len(trail)
                hits.append((start, end, tok, kind))
        hits.sort(key=lambda h: (h[0], -(h[1] - h[0])))
        out: list[tuple[int, int, str, str]] = []
        for h in hits:
            if out and h[0] < out[-1][1]:
                continue
            out.append(h)
        return out


def _affix(raw: str) -> tuple[str, str]:
    """A raw value's punctuation before its first and after its last letter/digit ("(Wholesale)" -> ("(", ")"))."""
    idx = [i for i, ch in enumerate(raw) if ch.isalnum()]
    if not idx:
        return ("", "")
    return (raw[: idx[0]].strip(), raw[idx[-1] + 1 :].strip())


def _token_spans(text: str) -> list[tuple[int, int]]:
    return [m.span() for m in TYPED_TOKEN_RE.finditer(text)]


def _overlaps(a: int, b: int, spans: list[tuple[int, int]]) -> bool:
    return any(a < e and s < b for s, e in spans)


def _replace(text: str, spans: list[tuple[int, int, str]]) -> str:
    for s, e, rep in sorted(spans, key=lambda x: x[0], reverse=True):
        text = text[:s] + rep + text[e:]
    return text


def _canon_email(s: str) -> str:
    s = re.sub(r"\s*(?:\(at\)|\[at\]|\{at\}|\sat\s)\s*", "@", s, flags=re.I)
    s = re.sub(r"\s*(?:\(dot\)|\[dot\]|\{dot\}|\sdot\s)\s*", ".", s, flags=re.I)
    return re.sub(r"\s+", "", s).lower()


def looks_like_name(s: str) -> bool:
    words = s.strip().strip(",.").split()
    if not 1 <= len(words) <= 4:
        return False
    if any(w.lower().strip(".,") in _NOT_NAME for w in words):
        return False
    return all(_NAME_WORD.match(w.strip(",")) for w in words) and any(len(w) > 2 for w in words)


def loose_name(s: str) -> bool:
    """A labelled receiver name ("oriel Vantassel", "Bryony Kettleworth"): 1-4 words of letters, lower case allowed,
    no business/role words."""
    words = s.strip().strip(",.").split()
    if not 1 <= len(words) <= 4 or any(w.lower().strip(".,") in _NOT_NAME for w in words):
        return False
    return all(re.fullmatch(r"[A-Za-z][A-Za-z'\u2019\-.]*", w.strip(",")) for w in words) and sum(len(w) for w in words) >= 3


class TextTokenizer:
    def __init__(
        self,
        tokenizer: TypedTokenizer,
        index: ProtectedIndex,
        clear_names: set[str] | None = None,
        on_new: Callable[[Found], None] | None = None,
    ) -> None:
        self.tok = tokenizer
        self.index = index
        self.clear_names = {norm("PERSON_NAME", n) for n in (clear_names or set())}
        self.on_new = on_new

    def _make(self, kind: str, raw: str, found: list[Found], source: str = "pattern") -> str:
        if kind == "EMAIL":
            t = self.index.email_map.get(raw.lower()) or self.tok.token("EMAIL", raw)
        elif kind in ("PHONE", "ABN"):
            d = norm_phone(raw) if kind == "PHONE" else digits(raw)
            t = self.index.digit_map.get(d) or self.tok.token(kind, raw)
        else:
            t = self.index.exact.get(squash(raw)) or self.tok.token(kind, raw)
        assert t is not None
        f = Found(t, kind, source, raw)
        found.append(f)
        if self.on_new is not None:
            self.on_new(f)
        return t

    def tokenize(self, text: str) -> tuple[str, list[Found]]:
        found: list[Found] = []
        text = clean_text(html.unescape(text))

        # 1. e-mails (standard, then obfuscated)
        for rx in (EMAIL_RE, OBF_EMAIL_RE):
            spans = _token_spans(text)
            reps = []
            for m in rx.finditer(text):
                if _overlaps(*m.span(), spans):
                    continue
                reps.append((m.start(), m.end(), self._make("EMAIL", _canon_email(m.group(0)), found)))
            text = _replace(text, reps)
        # HTML tags split names apart (<b>Jane</b> <i>Citizen</i>): drop them (tokens are never tags)
        text = HTML_TAG_RE.sub("", text)

        # 2. header display names / sign-offs / introductions (before street/phone patterns eat context)
        text = self._names(text, found)

        # 3. known protected values from the vault
        spans = _token_spans(text)
        reps = []
        for s, e, tok, kind in self.index.find_known(text):
            if _overlaps(s, e, spans):
                continue
            reps.append((s, e, tok))
            found.append(Found(tok, kind, "known"))
        text = _replace(text, reps)

        # 4. street lines (suburb/state/postcode stay in clear)
        for rx in (POBOX_RE, STREET_RE):
            spans = _token_spans(text)
            reps = []
            for m in rx.finditer(text):
                if _overlaps(*m.span(), spans):
                    continue
                reps.append((m.start(), m.end(), self._make("ADDRESS", m.group(0).strip(), found)))
            text = _replace(text, reps)

        # 5. ABNs (checksum-valid), phones, and any digit run equal to a known phone/ABN
        spans = _token_spans(text)
        reps = []
        for m in ABN_RE.finditer(text):
            if not _overlaps(*m.span(), spans) and abn_valid(digits(m.group(0))):
                reps.append((m.start(), m.end(), self._make("ABN", m.group(0), found)))
        text = _replace(text, reps)
        for rx in PHONE_RES:
            spans = _token_spans(text)
            reps = []
            for m in rx.finditer(text):
                if _overlaps(*m.span(), spans) or len(digits(m.group(0))) < 6:
                    continue
                reps.append((m.start(), m.end(), self._make("PHONE", m.group(0), found)))
            text = _replace(text, reps)
        spans = _token_spans(text)
        reps = []
        for m in DIGIT_RUN_RE.finditer(text):
            if _overlaps(*m.span(), spans):
                continue
            d = digits(m.group(0))
            pd = norm_phone(m.group(0))
            known = self.index.digit_map.get(pd) or self.index.digit_map.get(d)
            if known:
                tok = known
                reps.append((m.start(), m.end(), tok))
                found.append(Found(tok, "PHONE" if tok.startswith("[PHONE") else "ABN", "known"))
        text = _replace(text, reps)
        return text, found

    def _names(self, text: str, found: list[Found]) -> str:
        reps: list[tuple[int, int, str]] = []
        spans = _token_spans(text)

        def take(s: int, e: int, name: str, person: bool = False) -> None:
            # person=True: the context says it is a person (an Attn:/Receiver: label), so a name that is also a public
            # business name elsewhere (a sole trader) is still tokenized here.
            name = name.strip().strip(",.")
            if not name or _overlaps(s, e, spans) or (not person and norm("PERSON_NAME", name) in self.clear_names):
                return
            if any(r[0] < e and s < r[1] for r in reps):
                return
            reps.append((s, e, self._make("PERSON_NAME", name, found)))

        for m in HEADER_NAME_RE.finditer(text):
            if looks_like_name(m.group("n")):
                take(m.start("n"), m.start("n") + len(m.group("n").rstrip()), m.group("n"))
        for h in HEADER_LIST_RE.finditer(text):
            line = h.group(0)
            body = line.index(":") + 1
            for m in LIST_NAME_RE.finditer(line, body):
                n = m.group("n").strip()
                if n and looks_like_name(n):
                    s = h.start() + m.start("n") + m.group("n").index(n)
                    take(s, s + len(n.rstrip(",.")), n)
        for m in LABEL_NAME_RE.finditer(text):
            n = m.group("n").strip()
            if n and loose_name(n):
                s = m.start("n") + m.group("n").index(n)
                take(s, s + len(n.rstrip(",.")), n, person=True)
        for m in GREETING_RE.finditer(text):
            if looks_like_name(m.group("n")):
                take(m.start("n"), m.end("n"), m.group("n"))
        for m in TITLE_LINE_RE.finditer(text):
            if looks_like_name(m.group("n")):
                take(m.start("n"), m.end("n"), m.group("n"))
        for m in SIGNOFF_RE.finditer(text):
            rest, nxt = m.group("rest").strip(), m.group("next").strip()
            if rest and looks_like_name(rest):
                s = m.start("rest") + m.group("rest").index(rest)
                take(s, s + len(rest.rstrip(",.")), rest)
            elif not rest and nxt and looks_like_name(nxt):
                s = m.start("next") + m.group("next").index(nxt)
                take(s, s + len(nxt.rstrip(",.")), nxt)
            # The signature block below a sign-off: a line that is only a full name ("Lorcan Featherstone" under a logo).
            pos, seen = m.end(), 0
            while pos < len(text) and seen < SIG_LINES:
                line_start = pos
                end = text.find("\n", pos)
                end = len(text) if end < 0 else end
                line = text[line_start:end]
                pos = end + 1
                t = line.strip()
                if not t:
                    continue
                seen += 1
                if HEADER_LIST_RE.match(t) or t.startswith("-----") or SIGNOFF_RE.match(t):
                    break
                if len(t.split()) >= 2 and looks_like_name(t):
                    s = line_start + line.index(t)
                    take(s, s + len(t.rstrip(",.")), t)
        for m in INTRO_RE.finditer(text):
            g = "n" if m.group("n") else "m"
            if looks_like_name(m.group(g)):
                take(m.start(g), m.end(g), m.group(g))
        return _replace(text, reps)
