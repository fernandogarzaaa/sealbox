"""``python -m sealbox.gateway <command>``

serve       --config gateway.json
build-dict  --out dict.duckdb (--pack <ostendo pack folder> | --config-file <hosted.env.json> --expect-origin <url>)
dict-stats  --db dict.duckdb
leak-check  --db dict.duckdb --capture gateway-calls.duckdb   (outbound payloads in the record vs the dictionary)
calls       --capture gateway-calls.duckdb [--day YYYY-MM-DD]  (counts, cost and outcomes; no payloads)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import duckdb


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sealbox-gateway")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--config", required=True)
    b = sub.add_parser("build-dict")
    b.add_argument("--out", required=True)
    b.add_argument("--pack")
    b.add_argument("--config-file")
    b.add_argument("--expect-origin", default="http://192.168.1.216:82")
    b.add_argument("--log")
    d = sub.add_parser("dict-stats")
    d.add_argument("--db", required=True)
    lc = sub.add_parser("leak-check")
    lc.add_argument("--db", required=True)
    lc.add_argument("--capture", required=True)
    c = sub.add_parser("calls")
    c.add_argument("--capture", required=True)
    c.add_argument("--day")
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        from .server import GatewayConfig, serve

        cfg = GatewayConfig.load(Path(a.config))
        httpd, gw = serve(cfg)
        print(json.dumps({"listening": f"{cfg.host}:{cfg.port}", "dictionary": gw.masker.d.stats}), flush=True)
        try:
            httpd.serve_forever()
        finally:
            gw.close()
        return 0
    if a.cmd == "build-dict":
        from .dictionary import build_dictionary

        def log(m: str) -> None:
            line = time.strftime("%Y-%m-%dT%H:%M:%S ") + m
            print(line, flush=True)
            if a.log:
                with open(a.log, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")

        if a.pack:
            stats = build_dictionary(Path(a.out), pack=Path(a.pack), source=f"pack:{Path(a.pack).name}")
        elif a.config_file:
            from .ostendo_fetch import fetch_tables, rest_query

            rows = fetch_tables(rest_query(Path(a.config_file), a.expect_origin), log=log)
            stats = build_dictionary(Path(a.out), rows=rows, source="ostendo-rest:configuration=2")
        else:
            ap.error("give --pack or --config-file")
        log("built " + json.dumps(stats))
        return 0
    if a.cmd == "dict-stats":
        from .dictionary import dictionary_stats

        print(json.dumps(dictionary_stats(Path(a.db)), indent=1))
        return 0
    if a.cmd == "leak-check":
        from .leakcheck import LeakChecker

        con = duckdb.connect(a.capture, read_only=True)
        bodies = [r[0] for r in con.execute("SELECT body FROM payloads WHERE direction='request'").fetchall()]
        con.close()
        rep = LeakChecker(Path(a.db)).check(bodies)
        print(
            json.dumps(
                {
                    "bodies": rep.bodies,
                    "values_checked": rep.values_checked,
                    "leaks": dict(rep.leaks),
                    "total": rep.total,
                    "examples": rep.examples[:20],
                    "excluded": rep.excluded,
                },
                indent=1,
            )
        )
        return 1 if rep.total else 0
    if a.cmd == "calls":
        con = duckdb.connect(a.capture, read_only=True)
        where = "WHERE day = ?" if a.day else ""
        summary = con.execute(
            "SELECT route, caller, outcome, count(*), round(sum(cost_usd),6), sum(masked_values), "
            "round(median(latency_ms),1) "
            f"FROM calls {where} GROUP BY ALL ORDER BY ALL",
            [a.day] if a.day else [],
        ).fetchall()
        con.close()
        for r in summary:
            print("\t".join(str(x) for x in r))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
