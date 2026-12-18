"""Field-by-field masking of model requests and unmasking of model answers.

``Masker.mask_text`` runs, in order:

1. bank details (BSB / account / IBAN / SWIFT next to their label) -> ``[BANK_xxxx]``;
2. sealbox's ``TextTokenizer`` with the dictionary's ``ProtectedIndex`` and no clear names: e-mails (also obfuscated),
   context names (From/To/Cc display names, Attn/Receiver labels, greetings, sign-offs, signature blocks, "my name is"),
   every known dictionary value (exact + normalised + company core names), street lines / PO boxes, phones, ABNs;
3. single-word dictionary names (whole word, never product vocabulary or common words);
4. fuzzy: any run of 2-6 words within one edit of a dictionary name.

Every hit becomes a typed token; the same value gets the same token in every call. Tokens already in the text (from the
app's own sealbox) are left alone. A string with no hit is returned unchanged, byte for byte. HTML/XML-like tags and
entities are kept as written (protected during the scan).

``mask_json`` walks every string in a request body (message content, content parts, tool-call arguments parsed as JSON,
tool definitions, Jev states/instructions/options incl. option names used as keys). Structural fields (model, role,
type, ids, JSON-schema response formats) are not data and are skipped. Images are counted and left to the route policy.
``unmask_json`` turns this request's tokens in the answer back into the exact text the caller sent.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..errors import SealboxError
from ..nexus.textscan import TextTokenizer
from ..nexus.tokens import TYPED_TOKEN_RE, squash
from .dictionary import Dictionary, words

SKIP_KEYS = frozenset(
    {
        "model",
        "role",
        "type",
        "tool_call_id",
        "id",
        "object",
        "finish_reason",
        "response_format",
        "tool_choice",
        "logit_bias",
        "service_tier",
        "seed",
        "parallel_tool_calls",
        "store",
        "stream",
        "n",
        "temperature",
        "top_p",
        "max_tokens",
        "max_completion_tokens",
        "max_output_tokens",
        "detail",
        "format",
        "encoding_format",
        "dimensions",
        "reasoning_effort",
        "modalities",
        "logprobs",
        "top_logprobs",
        "frequency_penalty",
        "presence_penalty",
        "stream_options",
        "call_id",
        "status",
        "previous_response_id",
        "truncation",
        "metadata",
    }
)
MEDIA_TYPES = frozenset({"image_url", "input_image", "image", "input_file", "file", "input_audio", "audio"})
KEY_MASK_PARENTS = frozenset({"criteria", "options", "probabilities"})  # Jev option names are object keys
MAX_STRING = 400_000
_TAG = re.compile(r"</?[A-Za-z][A-Za-z0-9_:-]*(?:\s[^<>]{0,300})?/?>|&#?[A-Za-z0-9]{1,10};")
_PH = "\ue000"  # private-use placeholder char: survives NFKC, never alnum, never a tag

BANK_RES = [
    re.compile(r"(?i)\bBSB\b\s*(?:no\.?|number|#)?\s*[:.\-]?\s*(\d{3}[\s-]?\d{3})\b"),
    re.compile(r"(?i)\b(?:acc(?:ount)?|a/c)\.?\s*(?:no\.?|number|num|#)?\s*[:.\-]?\s*(\d[\d\s-]{4,14}\d)\b"),
    re.compile(r"(?i)\bIBAN\b\s*[:.\-]?\s*([A-Z]{2}\d{2}[A-Z0-9 ]{10,30}[A-Z0-9])"),
    re.compile(r"(?i)\b(?:SWIFT|BIC)\b(?:\s*code)?\s*[:.\-]?\s*([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b"),
]
_WORD = re.compile(r"[A-Za-z][A-Za-z'\u2019\-]*")


class ScanError(SealboxError):
    """The scan itself failed: the request is refused (fail closed)."""


@dataclass
class Hit:
    path: str
    kind: str
    token: str
    source: str  # known | pattern | single | fuzzy | bank | context


@dataclass
class MaskResult:
    body: Any
    hits: list[Hit] = field(default_factory=list)
    reverse: dict[str, str] = field(default_factory=dict)  # token -> text the caller sent (this request only)
    media: int = 0

    @property
    def masked(self) -> int:
        return len(self.hits)


class Masker:
    def __init__(self, dictionary: Dictionary) -> None:
        self.d = dictionary
        self.text = TextTokenizer(dictionary.tok, dictionary.index, clear_names=set())

    # ----------------------------------------------------------------------------------------------- text
    def mask_text(self, s: str, path: str = "", res: MaskResult | None = None) -> str:
        res = res if res is not None else MaskResult(None)
        if not s or len(s) > MAX_STRING:
            if s and len(s) > MAX_STRING:
                raise ScanError(f"string too long to scan at {path or 'body'}")
            return s
        if not any(ch.isalnum() for ch in s):
            return s
        # protect tags/entities so the scan never rewrites markup
        kept: list[str] = []

        def keep(m: re.Match[str]) -> str:
            kept.append(m.group(0))
            return f"{_PH}{chr(0xE100 + len(kept) - 1)}{_PH}"

        work = _TAG.sub(keep, s) if ("<" in s or "&" in s) else s
        if len(kept) > 6000:
            raise ScanError(f"too much markup to scan at {path or 'body'}")
        reps: list[tuple[str, str, str, str]] = []  # (token, raw, kind, source)

        # 1. bank details
        for rx in BANK_RES:

            def bank(m: re.Match[str]) -> str:
                raw = m.group(1)
                t = self.d.token_for("BANK", raw)
                reps.append((t, raw, "BANK", "bank"))
                return m.group(0).replace(raw, t)

            work = rx.sub(bank, work)

        # 2. sealbox text tokenizer (patterns + dictionary + context names)
        before = work
        out, found = self.text.tokenize(work)
        if found:
            # record what each new token stands for, in the caller's own spelling
            for f in found:
                reps.append((f.token, f.raw or "", f.kind, f.source))
            work = out
        else:
            work = before

        # 3. single-word names, 4. fuzzy multi-word names
        work = self._single(work, reps)
        if self.d.fuzzy_entries:
            work = self._fuzzy(work, reps)

        if not reps:
            return s
        # restore protected markup
        if kept:
            work = _restore(work, kept)
        for t, raw, kind, source in reps:
            res.hits.append(Hit(path, kind, t, source))
            if raw and t not in res.reverse:
                res.reverse[t] = raw
        _fill_reverse(s, work, res.reverse)
        for t, _raw, _kind, _src in reps:
            if t not in res.reverse and t in self.d.canonical:
                res.reverse[t] = self.d.canonical[t]
        return work

    def _single(self, work: str, reps: list[tuple[str, str, str, str]]) -> str:
        if not self.d.single:
            return work
        spans = [m.span() for m in TYPED_TOKEN_RE.finditer(work)]

        def sub(m: re.Match[str]) -> str:
            w = m.group(0)
            hit = self.d.single.get(w.lower())
            if hit is None or any(a < m.end() and m.start() < b for a, b in spans):
                return w
            reps.append((hit[0], w, hit[1], "single"))
            return hit[0]

        work = re.sub(r"(?<![\w\[@.])[A-Za-z0-9]{5,9}(?![\w\]@])", sub, work)
        return self._short_multi(work, reps)

    def _short_multi(self, work: str, reps: list[tuple[str, str, str, str]]) -> str:
        if not self.d.short_multi:
            return work
        toks = list(re.finditer(r"[A-Za-z0-9]+", work))
        spans = [m.span() for m in TYPED_TOKEN_RE.finditer(work)]
        out: list[tuple[int, int, str, str, str]] = []
        i = 0
        while i < len(toks):
            hit = None
            for n in range(min(4, len(toks) - i), 1, -1):
                a, b = toks[i].start(), toks[i + n - 1].end()
                if any(x < b and a < y for x, y in spans) or "\n" in work[a:b]:
                    continue
                h = self.d.short_multi.get(tuple(m.group(0).lower() for m in toks[i : i + n]))
                if h:
                    hit = (n, a, b, h)
                    break
            if hit:
                n, a, b, h = hit
                out.append((a, b, h[0], work[a:b], h[1]))
                i += n
            else:
                i += 1
        for a, b, t, raw, kind in reversed(out):
            work = work[:a] + t + work[b:]
            reps.append((t, raw, kind, "short"))
        return work

    def _fuzzy(self, work: str, reps: list[tuple[str, str, str, str]]) -> str:
        toks = [m for m in _WORD.finditer(work)]
        if len(toks) < 2:
            return work
        spans = [m.span() for m in TYPED_TOKEN_RE.finditer(work)]
        out: list[tuple[int, int, str, str, str]] = []
        i = 0
        while i < len(toks):
            taken = False
            for n in range(min(6, len(toks) - i), 1, -1):
                a, b = toks[i].start(), toks[i + n - 1].end()
                gap = work[a:b]
                if "\n" in gap or any(x < b and a < y for x, y in spans):
                    continue
                ws = words(gap)
                if all(w in self.d.readable for w in ws):
                    continue  # product words / places only: never a fuzzy name
                hit = self.d.fuzzy_lookup(squash(gap))
                if hit:
                    out.append((a, b, hit[0], gap, hit[1]))
                    i += n
                    taken = True
                    break
            if not taken:
                i += 1
        for a, b, t, raw, kind in reversed(out):
            work = work[:a] + t + work[b:]
            reps.append((t, raw, kind, "fuzzy"))
        return work

    # ----------------------------------------------------------------------------------------------- json
    def mask_json(self, body: Any) -> MaskResult:
        res = MaskResult(None)
        try:
            res.body = self._walk(body, "", res, parent_key="")
        except ScanError:
            raise
        except Exception as e:  # any scan failure -> fail closed
            raise ScanError(f"scan failed: {type(e).__name__}") from e
        return res

    def _walk(self, v: Any, path: str, res: MaskResult, parent_key: str) -> Any:
        if isinstance(v, str):
            if parent_key == "arguments":
                return self._args(v, path, res)
            if v.startswith("data:") and ";base64," in v[:100]:
                return v  # media payload; route policy decides
            return self.mask_text(v, path, res)
        if isinstance(v, list):
            return [self._walk(x, f"{path}[{i}]", res, parent_key) for i, x in enumerate(v)]
        if isinstance(v, dict):
            if v.get("type") in MEDIA_TYPES or ("image_url" in v and isinstance(v.get("image_url"), (dict, str))):
                res.media += 1
                return {k: (self._walk(x, f"{path}.{k}", res, k) if k in ("text",) else x) for k, x in v.items()}
            out: dict[str, Any] = {}
            for k, x in v.items():
                if k in SKIP_KEYS and not (k == "type" and isinstance(x, (dict, list))):
                    out[k] = x
                    continue
                if k == "name" and isinstance(x, str) and parent_key in ("function", "tools"):
                    out[k] = x  # a function name is code, not data
                    continue
                nk = k
                if parent_key in KEY_MASK_PARENTS:
                    nk = self.mask_text(k, f"{path}.<key>", res)
                    if nk != k and nk in out:
                        nk = self.d.token_for("OPTION", k)  # two options would share one token: keep them apart
                    if TYPED_TOKEN_RE.fullmatch(nk):
                        res.reverse[nk] = k  # an option name comes back as the exact key the caller sent
                out[nk] = self._walk(x, f"{path}.{k}", res, k)
            return out
        return v

    def _args(self, s: str, path: str, res: MaskResult) -> str:
        try:
            parsed = json.loads(s)
        except (ValueError, TypeError):
            return self.mask_text(s, path, res)
        masked = self._walk(parsed, path, res, "args")
        if masked == parsed:
            return s
        return json.dumps(masked, ensure_ascii=False)

    # ----------------------------------------------------------------------------------------------- answer
    @staticmethod
    def unmask_json(body: Any, reverse: dict[str, str]) -> tuple[Any, int]:
        n = [0]

        def text(s: str) -> str:
            def sub(m: re.Match[str]) -> str:
                raw = reverse.get(m.group(0))
                if raw is None:
                    return m.group(0)
                n[0] += 1
                return raw

            return TYPED_TOKEN_RE.sub(sub, s) if "[" in s else s

        def walk(v: Any, key: str) -> Any:
            if isinstance(v, str):
                if key == "arguments":
                    try:
                        parsed = json.loads(v)
                    except (ValueError, TypeError):
                        return text(v)
                    w = walk(parsed, "args")
                    return v if w == parsed else json.dumps(w, ensure_ascii=False)
                return text(v)
            if isinstance(v, list):
                return [walk(x, key) for x in v]
            if isinstance(v, dict):
                return {text(k): walk(x, k) for k, x in v.items()}
            return v

        return walk(body, ""), n[0]


def _restore(work: str, kept: list[str]) -> str:
    return re.sub(f"{_PH}([\ue100-\uf8ff]){_PH}", lambda m: kept[ord(m.group(1)) - 0xE100], work)


def _fill_reverse(original: str, masked: str, reverse: dict[str, str]) -> None:
    """For tokens whose raw spelling is unknown (dictionary hits), recover the caller's exact text by aligning the
    masked string with the original: the text between the same literal neighbours."""
    missing = [m for m in TYPED_TOKEN_RE.finditer(masked) if m.group(0) not in reverse]
    if not missing:
        return
    lits: list[str] = []
    toks: list[str] = []
    it = iter(TYPED_TOKEN_RE.finditer(masked))
    pos = 0
    for m in it:
        lits.append(masked[pos : m.start()])
        toks.append(m.group(0))
        pos = m.end()
    lits.append(masked[pos:])
    if not original.startswith(lits[0]):
        return
    cur = len(lits[0])
    for i, t in enumerate(toks):
        nxt = lits[i + 1]
        end = original.find(nxt, cur) if nxt else len(original)
        if end < 0:
            return
        if t not in reverse and not TYPED_TOKEN_RE.fullmatch(original[cur:end]):
            reverse[t] = original[cur:end]
        cur = end + len(nxt)
