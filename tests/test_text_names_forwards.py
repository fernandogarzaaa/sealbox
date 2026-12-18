"""Forwarded order emails: personal names in forward headers, receiver labels, greetings and signatures are tokenized
(reversibly), business names and item codes stay readable. Made-up names only."""

from __future__ import annotations

from sealbox.nexus.textscan import ProtectedIndex, TextTokenizer
from sealbox.nexus.tokens import TYPED_TOKEN_RE, TypedTokenizer

EMAIL = """Hi Tamsin,

Please supply the following:
2 x ZX-410 CHECKOUT SCALE @ $450.00

DROPSHIP NO INVOICE TO:
Harbourview Cafe
ATT: oriel Vantassel
Attn. Bryony Kettleworth
12 Wattle Street
SAMPLEVILLE QLD 4999
0412 345 678

Kind regards,

Quentin Ashdown | Sales Assistant
P: +61 7 3000 0000

Regards,
Peta

  <https://example.invalid/logo.png>
Lorcan Featherstone
Supply Chain Coordinator

From: Harbourview Supplies Pty Ltd <orders@harbourview.example>
Sent: Monday, 28 September 2026 1:53 PM
To: Sample Co - Orders <orders@sample.example>; Wilhelmina Tracy <wil@sample.example>
Subject: ORDER ZX-410
"""

PEOPLE = ["Tamsin", "oriel Vantassel", "Bryony Kettleworth", "Quentin Ashdown", "Lorcan Featherstone", "Wilhelmina Tracy"]
CLEAR = ["Harbourview Cafe", "Harbourview Supplies Pty Ltd", "ZX-410", "Sample Co - Orders", "SAMPLEVILLE QLD 4999", "$450.00"]


def _tt() -> tuple[TextTokenizer, dict[str, str]]:
    tok = TypedTokenizer(b"k" * 32, 8)
    reverse: dict[str, str] = {}
    tt = TextTokenizer(tok, ProtectedIndex(), clear_names=set(), on_new=lambda f: reverse.setdefault(f.token, f.raw))
    return tt, reverse


def test_forward_names_are_tokenized_and_round_trip() -> None:
    tt, reverse = _tt()
    out, _ = tt.tokenize(EMAIL)
    for name in PEOPLE:
        assert name not in out, f"{name} left in clear"
    for value in CLEAR:
        assert value in out, f"{value} should stay readable"
    assert "0412 345 678" not in out and "+61 7 3000 0000" not in out
    back = TYPED_TOKEN_RE.sub(lambda m: reverse.get(m.group(0), m.group(0)), out)
    for name in PEOPLE:
        assert name in back, f"{name} did not come back"
    assert "| Sales Assistant" in out


def test_po_pdf_column_attn_is_tokenized() -> None:
    tt, _ = _tt()
    line = "          Tel:  07 3000 0000             Fax:          Attn: MARLOWE QUISENBERRY      Code: SAMPLECO\n"
    out, _ = tt.tokenize(line)
    assert "MARLOWE" not in out and "Code: SAMPLECO" in out


def test_business_receiver_label_is_not_a_person() -> None:
    tt, _ = _tt()
    out, _ = tt.tokenize("Attention: Accounts Payable\nContact: Sales Team\n")
    assert "Accounts Payable" in out and "Sales Team" in out


def test_attn_label_tokenizes_a_name_that_is_also_a_clear_business_name() -> None:
    tok = TypedTokenizer(b"k" * 32, 8)
    tt = TextTokenizer(tok, ProtectedIndex(), clear_names={"Marlowe Quisenberry"})
    out, _ = tt.tokenize("Attn: MARLOWE QUISENBERRY      Code: X\nMarlowe Quisenberry Pty Ltd is our customer")
    assert "MARLOWE" not in out
    assert "Marlowe Quisenberry Pty Ltd" in out
