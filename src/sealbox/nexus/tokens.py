"""Typed, stable, model-friendly tokens.

A token names the *kind* of value it replaces and is stable for one vault (same value, same token, in every
table and every call), so a model can still join, compare and refer to entities it cannot read::

    [CUSTOMER_NAME_7f3a91c2]   [PERSON_NAME_0b19e4aa]   [PHONE_91b0c3d4]
    [EMAIL_2c1e5f60@acme.com.au]   (the e-mail domain stays in clear)
    [ADDRESS_5d2e8a10]          (street line only; suburb, state and postcode stay in clear)

Tokens are ``HMAC-SHA256(nexus-token-key, kind || normalized value)`` truncated to ``hex_chars`` hex digits.
They cannot be reversed without the vault's master key; reversal is owner-side only (``detokenize``).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from typing import Any

# [KIND_hex] or [EMAIL_hex@domain]
TYPED_TOKEN_RE = re.compile(r"\[([A-Z][A-Z0-9_]{0,31}?)_([0-9a-f]{4,16})(?:@([A-Za-z0-9.-]{1,253}))?\]")

KINDS = (
    "CUSTOMER_NAME",  # a customer that is a private individual (business names stay in clear)
    "CUSTOMER_ID",  # stable reference for every customer (the key price_for/get_entity take)
    "PERSON_NAME",  # contact people
    "STAFF_NAME",  # salespeople, buyers, system users
    "EMAIL",
    "PHONE",
    "ADDRESS",  # street line(s)
    "ABN",  # Australian Business Number / company official number
    "ID",  # other personal identifiers (membership numbers, ...)
    "TEXT",  # free text: PII inside it is tokenized, the rest stays in clear
)
VALUE_KINDS = tuple(k for k in KINDS if k != "TEXT")

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\ufeff\u00ad"))
_WS = re.compile(r"\s+")


def clean_text(s: str) -> str:
    """NFKC (full-width digits/@, ligatures) and zero-width/soft-hyphen removal."""
    return unicodedata.normalize("NFKC", s).translate(_ZERO_WIDTH)


def digits(s: str) -> str:
    return "".join(ch for ch in s if ch.isdigit())


def norm_phone(s: str) -> str:
    d = digits(clean_text(s))
    if d.startswith("61") and len(d) == 11:  # +61 2 9999 8888 == 02 9999 8888
        d = "0" + d[2:]
    return d


def norm(kind: str, value: Any) -> str:
    s = clean_text(str(value)).strip()
    if kind == "PHONE":
        return norm_phone(s)
    if kind == "ABN":
        return digits(s)
    if kind == "EMAIL":
        return s.lower()
    if kind == "CUSTOMER_ID":
        return s  # the Ostendo key itself: two customers must never share a reference
    return _WS.sub(" ", s.casefold())


def squash(s: str) -> str:
    return "".join(ch for ch in clean_text(s).casefold() if ch.isalnum())


class TypedTokenizer:
    def __init__(self, key: bytes, hex_chars: int = 8) -> None:
        if len(key) < 16:
            raise ValueError("token key too short")
        if not 4 <= hex_chars <= 16:
            raise ValueError("hex_chars must be 4..16")
        self._key = key
        self.hex_chars = hex_chars

    def _digest(self, kind: str, normalized: str) -> str:
        return hmac.new(self._key, f"{kind}\x00{normalized}".encode(), hashlib.sha256).hexdigest()[: self.hex_chars]

    def token(self, kind: str, value: Any) -> str | None:
        """Typed token for one value; None for null/blank values (they are not secrets)."""
        if value is None:
            return None
        n = norm(kind, value)
        if not n or (kind == "PHONE" and len(n) < 6):
            return None
        if kind == "EMAIL":
            domain = n.rsplit("@", 1)[1] if "@" in n else ""
            domain = re.sub(r"[^a-z0-9.-]", "", domain)[:253]
            return f"[EMAIL_{self._digest(kind, n)}@{domain}]" if domain else f"[EMAIL_{self._digest(kind, n)}]"
        return f"[{kind}_{self._digest(kind, n)}]"


def is_token(s: str) -> bool:
    return TYPED_TOKEN_RE.fullmatch(s.strip()) is not None


def token_kind(tok: str) -> str | None:
    m = TYPED_TOKEN_RE.fullmatch(tok.strip())
    return m.group(1) if m else None


def abn_valid(d: str) -> bool:
    """ATO ABN checksum (11 digits)."""
    if len(d) != 11 or not d.isdigit():
        return False
    w = (10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19)
    nums = [int(c) for c in d]
    nums[0] -= 1
    return sum(a * b for a, b in zip(nums, w, strict=False)) % 89 == 0
