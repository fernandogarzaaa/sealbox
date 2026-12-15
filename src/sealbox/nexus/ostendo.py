"""``sealbox ingest-preset ostendo <dir>``: ingest the NeXus Ostendo data pack with NeXus field policies.

The pack layout is ``<dir>/csv/OSTENDO.<TABLE>.csv.gz`` (19 tables, untyped CSV, dates as ``d/m/yyyy`` text)
plus Zoe's spreadsheets as ``<dir>/zoe/*.csv`` or ``<dir>/../zoe/*.csv``. Columns are typed on ingest
(``d/m/yyyy`` -> DATE, ``d/m/yyyy h:mm:ss AM`` -> TIMESTAMP, all-numeric -> BIGINT/DOUBLE; codes, numbers
with leading zeros, postcodes and phone-like columns stay text).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import duckdb

from ..errors import VaultError
from ..policy import AGGREGATE_ONLY, DENY, PUBLIC, TOKENIZE, DatasetPolicy
from ..vault import Vault, safe_name
from .profile import DENY_RE, DatasetProfile, FieldRule, NexusProfile

TABLES = (
    "ITEMMASTER",
    "CUSTOMERMASTER",
    "CUSTOMERCODES",
    "CONTACTMASTER",
    "SUPPLIERMASTER",
    "INVENTORY",
    "INVENTORYTRANSACTIONS",
    "ITEMSELLPRICES",
    "ITEMBUYPRICES",
    "SALESHEADER",
    "SALESLINES",
    "SALESINVOICEHEADER",
    "SALESINVOICELINES",
    "PURCHASEHEADER",
    "PURCHASELINES",
    "PURCHASERECEIPTS",
    "PURCHASERECEIPTLINES",
    "WAREHOUSEMASTER",
    "LOCATIONMASTER",
)

KEYS: dict[str, tuple[str, tuple[str, str] | None]] = {
    "ITEMMASTER": ("ITEMCODE", None),
    "CUSTOMERMASTER": ("CUSTOMER", None),
    "SUPPLIERMASTER": ("SUPPLIER", None),
    "WAREHOUSEMASTER": ("WAREHOUSECODE", None),
    "INVENTORY": ("ITEMCODE", None),
    "SALESHEADER": ("ORDERNUMBER", ("SALESLINES", "ORDERNUMBER")),
    "SALESINVOICEHEADER": ("INVOICENUMBER", ("SALESINVOICELINES", "INVOICENUMBER")),
    "PURCHASEHEADER": ("ORDERNUMBER", ("PURCHASELINES", "ORDERNUMBER")),
    "PURCHASERECEIPTS": ("RECEIPTNUMBER", ("PURCHASERECEIPTLINES", "RECEIPTNUMBER")),
}

ALIASES = {
    "customer": "ostendo_customermaster",
    "contact": "ostendo_contactmaster",
    "supplier": "ostendo_suppliermaster",
    "item": "ostendo_itemmaster",
    "stock": "ostendo_inventory",
    "warehouse": "ostendo_warehousemaster",
    "location": "ostendo_locationmaster",
    "sales_order": "ostendo_salesheader",
    "sales_line": "ostendo_saleslines",
    "invoice": "ostendo_salesinvoiceheader",
    "purchase_order": "ostendo_purchaseheader",
    "receipt": "ostendo_purchasereceipts",
    "sell_price": "ostendo_itemsellprices",
    "buy_price": "ostendo_itembuyprices",
}

# Customer references: the customer's name is its key in Ostendo. Business names stay in clear; customers that
# are private individuals (personal_customer_types) are tokenized as CUSTOMER_NAME.
CUSTOMER_REF_COLS = {
    "CUSTOMER",
    "BILLINGCUSTOMER",
    "DELIVERYCUSTOMER",
    "SENDTOCUSTOMER",
    "COMPANYLINKEDTO",
    "CUSTOMERORSUPPLIER",
    "DEFAULTPAYER",
    "CUSTOMERINVOICENAME",
    "CUSTOMERORDERNAME",
    "SENDTOCUSTOMERINVOICENAME",
    "INVOICESENDTOCUSTOMER",
}
PERSON_COLS = {
    "CONTACTNAME",
    "CONTACTFIRSTNAME",
    "CONTACTLASTNAME",
    "ORDERCONTACT",
    "PRIMARYCONTACT",
    "DELIVERYNAME",
}
STAFF_COLS = {
    "SALESPERSON",
    "BUYER",
    "SYSUSERCREATED",
    "SYSUSERMODIFIED",
    "APPROVALUSERNAME",
    "RECEIPTEDEMPLOYEE",
    "MOBILITYLINKEDEMPLOYEE",
}
TEXT_RE = re.compile(
    r"(NOTES|MESSAGE|INSTRUCTIONS\d*|^ADDITIONALFIELD_\d+|^ORDERDESCRIPTION|^DELIVERTO|^CREDITREASON|"
    r"^QUOTELOSTREASON|^ONHOLDREASON|^PLANNINGNOTE|^RECEIPTREFERENCE)$"
)
EMAIL_RE = re.compile(r"EMAIL")
PHONE_RE = re.compile(r"(PHONE|FAX|MOBILE)$")
STREET_RE = re.compile(r"ADDRESS[1-3]$")
ID_COLS = {"COMPANYOFFICIALNUMBER": "ABN", "MEMBERSHIPNUMBER": "ID"}
# Text stays text even when every value looks numeric (codes with leading zeros, postcodes, phone numbers).
KEYISH_RE = re.compile(r"(CODE|NUMBER|NO|ID|REFERENCE|BARCODE|POSTALCODE|PHONE|FAX|MOBILE|SERIAL|BATCH|INVOICENO)$")


def default_rule(column: str) -> FieldRule:
    c = column.upper()
    if DENY_RE.search(c):
        return FieldRule("deny")
    if c in ID_COLS:
        return FieldRule("tokenize", ID_COLS[c])
    if EMAIL_RE.search(c):
        return FieldRule("tokenize", "EMAIL")
    if PHONE_RE.search(c):
        return FieldRule("tokenize", "PHONE")
    if STREET_RE.search(c):
        return FieldRule("tokenize", "ADDRESS")
    if c in CUSTOMER_REF_COLS:
        return FieldRule("tokenize", "CUSTOMER_NAME")
    if c in PERSON_COLS:
        return FieldRule("tokenize", "PERSON_NAME")
    if c in STAFF_COLS:
        return FieldRule("tokenize", "STAFF_NAME")
    if TEXT_RE.search(c):
        return FieldRule("tokenize", "TEXT")
    return FieldRule("clear")


def dataset_profile(name: str, table: str, columns: list[str], profile: str) -> DatasetProfile:
    key, lines = KEYS.get(table, ("SYSUNIQUEID" if "SYSUNIQUEID" in columns else None, None))
    dp = DatasetProfile(
        dataset=name,
        table=table,
        key=key,
        lines={"dataset": "ostendo_" + lines[0].lower(), "on": lines[1]} if lines else None,
    )
    for c in columns:
        r = default_rule(c) if profile == "default" else (FieldRule("deny") if DENY_RE.search(c) else FieldRule())
        if r.mode != "clear":
            dp.fields[c] = r
    return dp


def sql_policy(name: str, dp: DatasetProfile, columns: list[str], profile: str, description: str) -> DatasetPolicy:
    """Map NeXus field modes onto the run_sql policy tags."""
    pol = DatasetPolicy(dataset=name, description=description, allow_python=False)
    for c in columns:
        r = dp.rule(c)
        if r.mode == "deny":
            pol.columns[c] = DENY
        elif r.mode == "clear":
            pol.columns[c] = PUBLIC
        elif r.kind == "TEXT":
            pol.columns[c] = AGGREGATE_ONLY
        else:
            pol.columns[c] = TOKENIZE
    pol.default_column = DENY  # columns added later are hidden until reviewed
    for ent in ("CUSTOMER", "SUPPLIER", "COMPANYLINKEDTO", "CUSTOMERORSUPPLIER"):
        if ent in columns and pol.columns.get(ent) != DENY:
            pol.entity_column = ent
            break
    if profile == "pass-through":
        pol.pii_action = "allow"
    pol.dp.enabled = False  # every aggregatable business field is public; tokens are only GROUP BY/COUNT keys
    pol.max_output_bytes = 64_000
    return pol


def _ident(c: str) -> str:
    return '"' + c.replace('"', '""') + '"'


TS_RE = "\\d{1,2}/\\d{1,2}/\\d{4} \\d{1,2}:\\d{2}:\\d{2}( [AP]M)?"


def load_typed(conn: duckdb.DuckDBPyConnection, path: Path, table: str = "src") -> list[str]:
    """Read an untyped CSV(.gz) and type its columns. Returns the column names."""
    try:
        conn.execute(
            "CREATE OR REPLACE TABLE raw AS SELECT * FROM read_csv(?, all_varchar=true, header=true, delim=',', "
            "quote='\"', escape='\"', normalize_names=false, sample_size=-1)",
            [str(path)],
        )
    except duckdb.Error as exc:
        # reader errors can quote the offending row: keep only the first line (file, line number, reason)
        first = str(exc).splitlines()[0][:200] if str(exc) else type(exc).__name__
        raise VaultError(f"could not read {path.name}: {first}") from None
    cols = [r[0] for r in conn.execute("DESCRIBE raw").fetchall()]
    exprs = []
    for c in cols:
        q = _ident(c)
        nn, n_date, n_ts, n_num, n_lead, n_int, n_bool = conn.execute(
            f"""SELECT count({q}),
            count(*) FILTER (WHERE regexp_full_match({q}, '\\d{{1,2}}/\\d{{1,2}}/\\d{{4}}')),
            count(*) FILTER (WHERE regexp_full_match({q}, '{TS_RE}')),
            count(TRY_CAST({q} AS DOUBLE)),
            count(*) FILTER (WHERE regexp_matches({q}, '^\\s*-?0\\d')),
            count(*) FILTER (WHERE regexp_full_match({q}, '-?\\d{{1,15}}')),
            count(*) FILTER (WHERE lower({q}) IN ('true', 'false'))
            FROM raw"""
        ).fetchone()  # type: ignore[misc]
        if nn == 0:
            exprs.append(f"{q}")
        elif n_date == nn:
            exprs.append(f"CAST(try_strptime({q}, '%d/%m/%Y') AS DATE) AS {q}")
        elif n_ts == nn:
            exprs.append(
                f"coalesce(try_strptime({q}, '%d/%m/%Y %I:%M:%S %p'), try_strptime({q}, '%d/%m/%Y %H:%M:%S')) AS {q}"
            )
        elif n_bool == nn:
            exprs.append(f"(lower({q}) = 'true') AS {q}")
        elif n_num == nn and n_lead == 0 and not KEYISH_RE.search(c.upper()):
            exprs.append(f"CAST({q} AS BIGINT) AS {q}" if n_int == nn else f"CAST({q} AS DOUBLE) AS {q}")
        else:
            exprs.append(q)
    conn.execute(f'CREATE OR REPLACE TABLE "{table}" AS SELECT {", ".join(exprs)} FROM raw')
    conn.execute("DROP TABLE raw")
    return cols


def find_pack(source: Path) -> tuple[dict[str, Path], list[Path]]:
    source = Path(source).expanduser()
    csv_dir = source / "csv" if (source / "csv").is_dir() else source
    tables = {t: csv_dir / f"OSTENDO.{t}.csv.gz" for t in TABLES if (csv_dir / f"OSTENDO.{t}.csv.gz").exists()}
    zoe: list[Path] = []
    for zd in (source / "zoe", source.parent / "zoe"):
        if zd.is_dir():
            zoe = sorted(p for p in zd.glob("*.csv") if p.is_file())
            break
    if not tables:
        raise VaultError(f"no OSTENDO.<TABLE>.csv.gz files under {csv_dir}")
    return tables, zoe


def ingest_ostendo(
    vault: Vault, source: Path, profile: str = "default", overwrite: bool = False, token_hex: int = 8
) -> dict[str, Any]:
    """Ingest the pack; write SQL policies and ``nexus.yaml``. Returns counts only (no data)."""
    tables, zoe = find_pack(source)
    prof = NexusProfile(profile=profile, token_hex=token_hex)
    summary: dict[str, Any] = {
        "profile": profile,
        "datasets": {},
        "missing_tables": [t for t in TABLES if t not in tables],
    }
    jobs: list[tuple[str, str, Path]] = [("ostendo_" + t.lower(), t, p) for t, p in tables.items()]
    jobs += [("zoe_" + safe_name(p.stem)[:58], "ZOE", p) for p in zoe]
    for name, table, path in jobs:
        conn = duckdb.connect()
        try:
            cols = load_typed(conn, path)
            dp = dataset_profile(name, table, cols, profile)
            desc = f"Ostendo {table}" if table != "ZOE" else f"Zoe reorder spreadsheet {path.name}"
            pol = sql_policy(name, dp, cols, profile, desc)
            n = vault.ingest_conn(name, conn, "src", fmt="csv", overwrite=overwrite, policy=pol)
        finally:
            conn.close()
        prof.datasets[name] = dp
        modes: dict[str, int] = {}
        for c in cols:
            m = dp.rule(c).mode
            modes[m] = modes.get(m, 0) + 1
        summary["datasets"][name] = {"rows": n, "columns": len(cols), "modes": modes}
    prof.save(vault.root)
    vault.tune_session({"bytes_budget": 50_000_000, "max_queries": 100_000, "max_errors": 5_000, "max_data_errors": 50})
    return summary
