"""NeXus field profile: per-field ``mode`` (tokenize | clear | deny) for every dataset the row tools serve.

Stored as ``<vault>/nexus.yaml`` (operator-editable, no secrets, no data). Two built-in profiles:

* ``default``: typed stable tokens for personal data; business fields (company names, e-mail domains, item
  codes, PO numbers, quantities, prices, dates, suburb/state/postcode) in clear.
* ``pass-through`` (opt-in): every field in clear except bank/password-like fields, which are always dropped.
  The gate still strips prompt injection, enforces size caps and budgets, and audits every call.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..errors import PolicyError
from .tokens import KINDS

MODES = ("tokenize", "clear", "deny")
PROFILES = ("default", "pass-through")
FILENAME = "nexus.yaml"

# Always dropped, in every profile (pass-through included).
DENY_RE = re.compile(
    r"PASSWORD|PASSWD|BANK|BSB|IBAN|SWIFT|APIKEY|API_KEY|SECRET|CREDITCARD|CARDNUMBER|ACCOUNTNUMBER|"
    r"^DEFAULTBRANCH$|PINNUMBER|^TOKEN|TOKEN$",
    re.I,
)


@dataclass
class FieldRule:
    mode: str = "clear"
    kind: str | None = None  # for mode=tokenize

    def as_dict(self) -> dict[str, Any]:
        return {"mode": self.mode, **({"kind": self.kind} if self.kind else {})}


@dataclass
class DatasetProfile:
    dataset: str
    table: str = ""  # source table name (e.g. CUSTOMERMASTER)
    key: str | None = None  # get_entity key column
    lines: dict[str, str] | None = None  # {"dataset": ..., "on": ...} child rows for get_entity
    default_mode: str = "clear"
    fields: dict[str, FieldRule] = field(default_factory=dict)

    def rule(self, column: str) -> FieldRule:
        if DENY_RE.search(column):
            return FieldRule("deny")
        return self.fields.get(column, FieldRule(self.default_mode))


@dataclass
class NexusProfile:
    profile: str = "default"
    token_hex: int = 8
    # customers of these CUSTOMERTYPEs are private individuals: their names are tokenized as CUSTOMER_NAME
    personal_customer_types: list[str] = field(default_factory=lambda: ["End User"])
    customer_names: str = "personal_only"  # personal_only | all | none
    customer_dataset: str = "ostendo_customermaster"
    datasets: dict[str, DatasetProfile] = field(default_factory=dict)

    @property
    def pass_through(self) -> bool:
        return self.profile == "pass-through"

    def validate(self) -> None:
        if self.profile not in PROFILES:
            raise PolicyError(f"nexus profile must be one of {PROFILES}")
        if not 4 <= int(self.token_hex) <= 16:
            raise PolicyError("token_hex must be 4..16")
        if self.customer_names not in ("personal_only", "all", "none"):
            raise PolicyError("customer_names must be personal_only, all or none")
        for ds in self.datasets.values():
            if ds.default_mode not in MODES:
                raise PolicyError(f"{ds.dataset}: default_mode must be one of {MODES}")
            for col, r in ds.fields.items():
                if r.mode not in MODES:
                    raise PolicyError(f"{ds.dataset}.{col}: mode must be one of {MODES}")
                if r.mode == "tokenize" and r.kind not in KINDS:
                    raise PolicyError(f"{ds.dataset}.{col}: tokenize needs kind in {KINDS}")

    def to_yaml(self) -> str:
        data: dict[str, Any] = {
            "profile": self.profile,
            "token_hex": self.token_hex,
            "personal_customer_types": self.personal_customer_types,
            "customer_names": self.customer_names,
            "customer_dataset": self.customer_dataset,
            "datasets": {
                name: {
                    "table": d.table,
                    "key": d.key,
                    **({"lines": d.lines} if d.lines else {}),
                    "default_mode": d.default_mode,
                    "fields": {c: r.as_dict() for c, r in sorted(d.fields.items())},
                }
                for name, d in sorted(self.datasets.items())
            },
        }
        head = (
            "# sealbox NeXus field profile. mode: tokenize | clear | deny (kind required for tokenize).\n"
            "# Bank/password-like fields are dropped in every profile. No data or secrets in this file.\n"
        )
        return head + yaml.safe_dump(data, sort_keys=False)

    def save(self, vault_root: Path) -> Path:
        self.validate()
        path = Path(vault_root) / FILENAME
        path.write_text(self.to_yaml())
        return path


def load_profile(vault_root: Path) -> NexusProfile | None:
    path = Path(vault_root) / FILENAME
    if not path.exists():
        return None
    raw = yaml.safe_load(path.read_text()) or {}
    if not isinstance(raw, dict):
        raise PolicyError(f"{path}: must be a mapping")
    prof = NexusProfile(
        profile=raw.get("profile", "default"),
        token_hex=int(raw.get("token_hex", 8)),
        personal_customer_types=list(raw.get("personal_customer_types", ["End User"])),
        customer_names=raw.get("customer_names", "personal_only"),
        customer_dataset=raw.get("customer_dataset", "ostendo_customermaster"),
    )
    for name, d in (raw.get("datasets") or {}).items():
        fields = {
            c: FieldRule(mode=(r or {}).get("mode", "clear"), kind=(r or {}).get("kind"))
            for c, r in (d.get("fields") or {}).items()
        }
        prof.datasets[name] = DatasetProfile(
            dataset=name,
            table=d.get("table", ""),
            key=d.get("key"),
            lines=d.get("lines"),
            default_mode=d.get("default_mode", "clear"),
            fields=fields,
        )
    prof.validate()
    return prof
