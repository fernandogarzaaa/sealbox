"""Nightly read of the identifying columns from the Ostendo TEST clone over its REST API (``/sqlquery``, config 2).

Read only: every statement is one ``SELECT FIRST n ... WHERE SYSUNIQUEID > last ORDER BY SYSUNIQUEID`` (keyset paging,
a short pause between pages). Refuses any origin other than the expected TEST one and any configuration but 2. The
Ostendo key is read from the NeXus config file and never logged.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .dictionary import FIELDS, ITEM_COLS, PLACE_COLS

TEST_CONFIGURATION = "2"
_RO = re.compile(r"^\s*SELECT\s", re.I)
_BAD = re.compile(
    r";|\b(insert|update|delete|merge|alter|create|drop|execute|grant|revoke|recreate|set\s+generator)\b", re.I
)


def columns_for(table: str) -> list[str]:
    cols: list[str] = []
    for c, _k in FIELDS.get(table, []):
        if c == "FIRST+LAST":
            cols += ["CONTACTFIRSTNAME", "CONTACTLASTNAME"]
        else:
            cols.append(c)
    cols += list(PLACE_COLS.get(table, ()))
    if table == "ITEMMASTER":
        cols += list(ITEM_COLS)
    return list(dict.fromkeys(cols))


def page_sql(table: str, cols: list[str], last: int, size: int) -> str:
    if not re.fullmatch(r"[A-Z_0-9]+", table) or any(not re.fullmatch(r"[A-Z_0-9]+", c) for c in cols):
        raise ValueError("bad table or column name")
    return (
        f"SELECT FIRST {int(size)} {','.join(cols)},SYSUNIQUEID AS ZZID FROM {table} "
        f"WHERE SYSUNIQUEID > {int(last)} ORDER BY SYSUNIQUEID"
    )


def read_only(sql: str) -> bool:
    return bool(_RO.match(sql)) and not _BAD.search(sql)


def fetch_tables(
    q: Callable[[str], list[dict[str, Any]]],
    tables: list[str] | None = None,
    size: int = 10_000,
    pause_s: float = 0.4,
    log: Callable[[str], None] = lambda _m: None,
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for t in tables or [*FIELDS, "ITEMMASTER"]:
        cols = columns_for(t)
        rows: list[dict[str, Any]] = []
        last = 0
        while True:
            sql = page_sql(t, cols, last, size)
            if not read_only(sql):
                raise RuntimeError("refused: not a single read-only SELECT")
            b = q(sql)
            if not b:
                break
            for r in b:
                rows.append({k.upper(): v for k, v in r.items()})
            z = int(rows[-1].get("ZZID") or 0)
            if z <= last:
                raise RuntimeError(f"paging did not move forward on {t}")
            last = z
            if len(b) < size:
                break
            time.sleep(pause_s)
        out[t] = rows
        log(f"read {t}: {len(rows)} rows")
    return out


def rest_query(
    config_file: Path,
    expect_origin: str,
    origin_field: str = "NEXUS_OSTENDO_ORIGIN",
    key_field: str = "OSTENDO_DEMO_SENOR_KEY",
) -> Callable[[str], list[dict[str, Any]]]:
    cfg = json.loads(Path(config_file).read_text(encoding="utf-8-sig"))
    origin = str(cfg.get(origin_field) or "").rstrip("/")
    key = str(cfg.get(key_field) or "")
    if origin != expect_origin.rstrip("/") or not origin.startswith(("http://", "https://")):
        raise RuntimeError("refused: the Ostendo origin is not the expected TEST clone")
    if not key:
        raise RuntimeError("no Ostendo key in the config file")

    def q(sql: str) -> list[dict[str, Any]]:
        u = f"{origin}/sqlquery?" + urllib.parse.urlencode(
            {"configuration": TEST_CONFIGURATION, "format": "json", "apikey": key}
        )
        req = urllib.request.Request(  # noqa: S310 - origin checked: the expected http(s) TEST one
            u,
            data=sql.encode(),
            method="POST",
            headers={"Accept": "application/json", "Content-Type": "text/plain; charset=utf-8"},
        )
        for attempt in range(1, 4):
            try:
                with urllib.request.urlopen(req, timeout=240) as r:  # noqa: S310 - origin checked against the expected http(s) one
                    if r.status != 200:
                        raise RuntimeError(f"Ostendo answered HTTP {r.status}")
                    data = json.loads(r.read().decode("utf-8"))
                    return data if isinstance(data, list) else []
            except Exception as e:
                if attempt == 3:
                    raise RuntimeError(f"Ostendo read failed: {type(e).__name__}") from None
                time.sleep(5 * attempt)
        return []

    return q
