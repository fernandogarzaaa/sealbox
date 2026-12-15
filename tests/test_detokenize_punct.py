"""Known names that start or end with punctuation round-trip exactly through tokenize -> detokenize.

Before the fix, find_known's span stopped at the last letter/digit, so "Co." / "Pty. Ltd." / "(Wholesale)" left the
punctuation outside the token and detokenize (which restores the whole raw value) doubled it. Made-up names only.
"""

from __future__ import annotations

import pytest

from sealbox.nexus.textscan import ProtectedIndex, TextTokenizer
from sealbox.nexus.tokens import TYPED_TOKEN_RE, TypedTokenizer

NAMES = [
    "Harbourview Plumbing Pty Ltd",
    "St. Kilda Pump Repairs Pty. Ltd.",
    "Totara Irrigation & Drainage Co.",
    "Wattle Grove Nursery (Wholesale)",
    "D'Arcy Hydraulics (Qld) Pty Ltd",
    "ACME Rural Supplies Pty Ltd",
    "(Sample) Brackets Both Ends Trading)",
]


def _setup() -> tuple[TextTokenizer, dict[str, str]]:
    tok = TypedTokenizer(b"k" * 32, 8)
    index = ProtectedIndex()
    reverse: dict[str, str] = {}
    for n in NAMES:
        t = tok.token("CUSTOMER_NAME", n)
        reverse.setdefault(t, n)
        index.add("CUSTOMER_NAME", n, t)
    return TextTokenizer(tok, index, clear_names=set()), reverse


def _roundtrip(tt: TextTokenizer, reverse: dict[str, str], text: str) -> tuple[str, str]:
    out, _ = tt.tokenize(text)
    back = TYPED_TOKEN_RE.sub(lambda m: reverse.get(m.group(0), m.group(0)), out)
    return out, back


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize(
    "template",
    ["Order for {n}, PO 123. Thanks", "Order for {n}. Thanks", "{n}", "Please bill {n}; deliver Monday", "Re: {n}\nPO 9"],
)
def test_known_name_round_trips_exactly(name: str, template: str) -> None:
    tt, reverse = _setup()
    text = template.format(n=name)
    out, back = _roundtrip(tt, reverse, text)
    assert name.rstrip(".)").split()[1] not in out, "name was not tokenized"
    assert back == text


def test_name_written_without_its_trailing_dot_still_tokenized() -> None:
    # The email omits the vault value's final "." : still matched; the dot is not swallowed from the text that follows.
    tt, reverse = _setup()
    out, back = _roundtrip(tt, reverse, "Order for Totara Irrigation & Drainage Co, PO 123.")
    assert "Totara" not in out
    assert out.endswith(", PO 123.")
    assert back == "Order for Totara Irrigation & Drainage Co., PO 123."  # vault spelling, by design
