"""NeXus model gateway: the single egress point between NeXus and cloud models (OpenAI, Jev).

Every request is scanned field by field (incl. tool-call arguments) against a dictionary of every identifying value in
Ostendo (exact, normalised and fuzzy) plus patterns for unknown people, e-mails, phones, street lines, ABNs and bank
details. Hits are replaced with consistent, reversible typed tokens before anything leaves the machine; tokens in the
model's answer are turned back into the values the caller sent. Every call is recorded in DuckDB with tokenized payloads
only. Product data (item codes, descriptions, specs, quantities, prices) stays readable.
"""

from .dictionary import Dictionary, build_dictionary
from .scanner import Masker, ScanError

__all__ = ["Dictionary", "Masker", "ScanError", "build_dictionary"]
