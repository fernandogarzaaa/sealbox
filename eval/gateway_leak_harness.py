"""Leak test for the NeXus model gateway on REAL inputs (run on the Mac only; outputs are counts, never values).

Replays through a live gateway (loopback, real dictionary) into a fake upstream that records every outbound body:

  * bench   - the ai-eval 200-order benchmark emails: intake read (JSON mode), customer search tool call + tool
              result with candidates, and a Jev choice over the candidate names (option names are object keys)
  * john    - John's forwarded orders as the pipeline reads them (local dumps)
  * reorder - Reorder AI explanation requests built from TEST-clone purchasing facts (item, supplier, lead time)
  * ask     - the Ask NeXus question set with tool results made of real TEST-clone sales-order rows

Then the independent leak checker scans every recorded outbound body for raw dictionary values, plus a pattern sweep for
any e-mail or phone-like number still in clear. Writes <out>/leak-report.json (counts and first-letter previews only).

    python eval/gateway_leak_harness.py --dict dict.duckdb --pack <ostendo pack> --bench bench.jsonl \
        --john-dir <dir with *.dump.txt> --ask ask-qa.jsonl --out <private dir>
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import duckdb

from sealbox.gateway.dictionary import read_pack_table
from sealbox.gateway.leakcheck import LeakChecker, flatten
from sealbox.gateway.server import GatewayConfig, serve
from sealbox.nexus.tokens import TYPED_TOKEN_RE

os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}")
PHONE_RE = re.compile(r"(?<![\w/])(?:\+?61[\s.-]?|0)[2-478](?:[\s.-]?\d){8}(?![\w/])")


class Recorder:
    def __init__(self) -> None:
        self.bodies: list[tuple[str, dict[str, Any]]] = []
        rec = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                return

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                rec.bodies.append((self.path, body))
                if self.path == "/v1/systemone":
                    ans = {}
                    for qid, q in body.get("questions", {}).items():
                        crit = q.get("criteria")
                        if isinstance(crit, dict) and crit and q.get("type") == "choice":
                            k = next(iter(crit))
                            ans[qid] = {
                                "type": "choice",
                                "choice": k,
                                "confidence": 0.5,
                                "probabilities": {x: 1 / len(crit) for x in crit},
                            }
                        else:
                            ans[qid] = {"type": "noul", "noul": 0.5}
                    out = {"model": "jev-1.14.0", "answers": ans, "usage": {"input_tokens": 0, "output_tokens": 0}}
                else:
                    toks = sorted(set(TYPED_TOKEN_RE.findall(json.dumps(body))))
                    text = " ".join(f"[{k}_{h}{'@' + d if d else ''}]" for k, h, d in toks[:6]) or "ok"
                    out = {
                        "id": "x",
                        "object": "chat.completion",
                        "model": body.get("model"),
                        "choices": [
                            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}
                        ],
                        "usage": {"prompt_tokens": 0, "completion_tokens": 0},
                    }
                data = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


def post(port: int, path: str, body: Any, caller: str) -> tuple[int, Any]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode(),
        method="POST",
        headers={"content-type": "application/json", "x-nexus-caller": caller},
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - loopback test server
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


INTAKE_SYSTEM = (
    "Read this order email for a distributor. Return customer, contact, PO number, delivery address lines and every "
    "order line (item code or description, quantity). Do not invent values."
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dict", required=True)
    ap.add_argument("--pack", required=True)
    ap.add_argument("--bench", required=True)
    ap.add_argument("--john-dir", required=True)
    ap.add_argument("--ask", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument(
        "--diagnose", action="store_true", help="write diag.json: why each leak was missed (shapes, no values)"
    )
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(7)  # noqa: S311 - sampling, not security

    rec = Recorder()
    for f in ("openai.key", "jev.key"):
        (out / f).write_text("fake-key-for-recorder")
    cap_db = out / "harness-calls.duckdb"
    if cap_db.exists():
        cap_db.unlink()
    cfg = GatewayConfig(
        port=0,
        openai_base=f"http://127.0.0.1:{rec.port}",
        jev_base=f"http://127.0.0.1:{rec.port}",
        openai_key_file=str(out / "openai.key"),
        jev_key_file=str(out / "jev.key"),
        token_key_file=str(out / "harness-token.key"),
        dict_db=a.dict,
        capture_db=str(cap_db),
        daily_usd=1e9,
        ocr_daily_images=10**6,
        reload_every_s=0,
    )
    t0 = time.time()
    httpd, gw = serve(cfg)
    load_s = time.time() - t0
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    customers = [r for r in read_pack_table(Path(a.pack), "CUSTOMERMASTER") if r.get("CUSTOMER")]
    sources: dict[int, str] = {}
    unresolved = 0
    statuses: dict[str, int] = {}

    def send(src: str, path: str, body: Any, caller: str) -> None:
        nonlocal unresolved
        n0 = len(rec.bodies)
        st, ans = post(port, path, body, caller)
        statuses[f"{src}:{st}"] = statuses.get(f"{src}:{st}", 0) + 1
        for i in range(n0, len(rec.bodies)):
            sources[i] = src
        if st == 200:
            unresolved += len(
                TYPED_TOKEN_RE.findall(json.dumps(ans))
            )  # gateway tokens left in the answer (should be 0)

    # ---- bench
    bench = [json.loads(line) for line in Path(a.bench).read_text(encoding="utf-8").splitlines() if line.strip()]
    if a.limit:
        bench = bench[: a.limit]
    code_in, code_out_hits, code_total = 0, 0, 0
    bench_bodies_from = len(rec.bodies)
    for b in bench:
        e = b["email"]
        head = f"From: {e.get('from', '')}\nSubject: {e.get('subject', '')}"
        text = f"{head}\n\n{e.get('text', '')}\n\n{e.get('attachmentsText') or ''}"
        send(
            "bench",
            "/v1/chat/completions",
            {
                "model": "gpt-4o-mini",
                "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": INTAKE_SYSTEM}, {"role": "user", "content": text}],
            },
            "app:e2d",
        )
        truth = b["truth"]["customer"]
        others = [c["CUSTOMER"] for c in rng.sample(customers, 2)]
        cand = [truth, *others]
        rng.shuffle(cand)
        cand_rows = [
            {"name": c, "email": next((r.get("CUSTOMEREMAIL") for r in customers if r["CUSTOMER"] == c), "") or ""}
            for c in cand
        ]
        send(
            "bench",
            "/v1/chat/completions",
            {
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": "Pick the customer from the candidates."},
                    {"role": "user", "content": text},
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "c1",
                                "type": "function",
                                "function": {
                                    "name": "search_customer",
                                    "arguments": json.dumps(
                                        {
                                            "query": b["oracle"].get("customerName")
                                            or b["oracle"].get("company")
                                            or "",
                                            "sender": e.get("from", ""),
                                        }
                                    ),
                                },
                            }
                        ],
                    },
                    {"role": "tool", "tool_call_id": "c1", "content": json.dumps(cand_rows)},
                ],
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "pick_customer",
                            "parameters": {
                                "type": "object",
                                "properties": {"customer": {"type": "string", "enum": cand}},
                            },
                        },
                    }
                ],
            },
            "app:e2d",
        )
        send(
            "bench",
            "/jev/v1/systemone",
            {
                "model": "jev-1.14.0",
                "state": text[:4000],
                "questions": {
                    "customer": {
                        "type": "choice",
                        "instructions": "Which customer sent this order?",
                        "criteria": dict.fromkeys(cand),
                    }
                },
            },
            "app:e2d",
        )
        for code in b["truth"]["items"]:
            code_total += 1
            if code and code.lower() in text.lower():
                code_in += 1
    bench_bodies_to = len(rec.bodies)
    desc_of = {
        r["ITEMCODE"].lower(): (r.get("ITEMDESCRIPTION") or "").strip().lower()
        for r in read_pack_table(Path(a.pack), "ITEMMASTER")
        if r.get("ITEMCODE")
    }
    sent_text = "\n".join(flatten(rec.bodies[i][1]) for i in range(bench_bodies_from, bench_bodies_to)).lower()
    desc_in, desc_out = 0, 0
    for b in bench:
        e = b["email"]
        text = f"{e.get('text', '')}\n{e.get('attachmentsText') or ''}".lower()
        for code in b["truth"]["items"]:
            if code and code.lower() in text and code.lower() in sent_text:
                code_out_hits += 1
            dsc = desc_of.get((code or "").lower(), "")
            if len(dsc) >= 6 and dsc in text:
                desc_in += 1
                desc_out += dsc in sent_text

    # ---- john
    jd = Path(a.john_dir)
    johns = sorted(jd.glob("*.dump.txt"))
    for p in johns:
        send(
            "john",
            "/v1/chat/completions",
            {
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": INTAKE_SYSTEM},
                    {"role": "user", "content": p.read_text(encoding="utf-8", errors="replace")},
                ],
            },
            "app:e2d",
        )

    # ---- reorder (facts from the TEST clone: item, supplier, buyer, PO contact)
    suppliers = {r["SUPPLIER"]: r for r in read_pack_table(Path(a.pack), "SUPPLIERMASTER") if r.get("SUPPLIER")}
    po = [r for r in read_pack_table(Path(a.pack), "PURCHASEHEADER") if r.get("SUPPLIER") in suppliers]
    items = [r for r in read_pack_table(Path(a.pack), "ITEMMASTER") if r.get("ITEMCODE")]
    for _ in range(100):
        h = rng.choice(po)
        it = rng.choice(items)
        s = suppliers[h["SUPPLIER"]]
        facts = {
            "itemCode": it["ITEMCODE"],
            "description": it.get("ITEMDESCRIPTION"),
            "suggestedQty": rng.randint(1, 80),
            "usagePerMonth": rng.randint(1, 30),
            "leadTimeDays": rng.randint(5, 120),
            "supplier": h["SUPPLIER"],
            "supplierContact": s.get("PRIMARYCONTACT"),
            "supplierPhone": s.get("SUPPLIERPHONE"),
            "lastPo": h.get("ORDERNUMBER"),
            "poContact": h.get("ORDERCONTACT"),
            "buyer": h.get("BUYER"),
            "deliverTo": h.get("DELIVERYADDRESS1"),
        }
        send(
            "reorder",
            "/v1/chat/completions",
            {
                "model": "gpt-4o-mini",
                "max_tokens": 120,
                "messages": [
                    {
                        "role": "system",
                        "content": "You write for a purchasing officer at a distributor. One short sentence.",
                    },
                    {"role": "user", "content": json.dumps(facts)},
                ],
            },
            "app:reorder-ai",
        )

    # ---- ask (questions + tool results made of real sales-order rows)
    so = [r for r in read_pack_table(Path(a.pack), "SALESHEADER") if r.get("CUSTOMER")]
    cols = [
        "ORDERNUMBER",
        "CUSTOMER",
        "ORDERCONTACT",
        "ORDEREMAIL",
        "ORDERPHONE",
        "ORDERADDRESS1",
        "ORDERCITY",
        "PURCHASEREFERENCE",
        "ORIGINALORDERAMOUNT",
        "SALESPERSON",
        "ORDERNOTES",
    ]
    ask_lines = [x for x in Path(a.ask).read_text(encoding="utf-8").splitlines() if x.strip()]
    for line in ask_lines:
        q = json.loads(line)
        rows = [{c: r.get(c) for c in cols} for r in rng.sample(so, 6)]
        send(
            "ask",
            "/v1/chat/completions",
            {
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": "Answer from the tool results only, with sources."},
                    {"role": "user", "content": q["q"]},
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "t1",
                                "type": "function",
                                "function": {
                                    "name": "ask_sql",
                                    "arguments": json.dumps({"sql": "SELECT ... FROM SALESHEADER"}),
                                },
                            }
                        ],
                    },
                    {"role": "tool", "tool_call_id": "t1", "content": json.dumps(rows)},
                ],
            },
            "app:ask",
        )

    gw.capture.flush()
    httpd.shutdown()
    gw.close()

    lc = LeakChecker(Path(a.dict))
    by_src: dict[str, dict[str, Any]] = {}
    examples: list[Any] = []
    pattern_leaks = {"email": 0, "phone": 0}
    for i, (_path, body) in enumerate(rec.bodies):
        src = sources.get(i, "?")
        txt = flatten(body)
        found = lc.scan(txt)
        s = by_src.setdefault(src, {"bodies": 0, "leaks": 0, "by_kind": {}})
        s["bodies"] += 1
        s["leaks"] += len(found)
        for k, prev in found:
            s["by_kind"][k] = s["by_kind"].get(k, 0) + 1
            if len(examples) < 40:
                examples.append({"src": src, "kind": k, "preview": prev})
        clean = TYPED_TOKEN_RE.sub(" ", txt)
        pattern_leaks["email"] += len(EMAIL_RE.findall(clean))
        pattern_leaks["phone"] += len(PHONE_RE.findall(clean))

    if a.diagnose:
        diagnose(gw, lc, rec, sources, out)
    con = duckdb.connect(str(cap_db), read_only=True)
    scan_ms = [r[0] for r in con.execute("SELECT scan_ms FROM calls WHERE scan_ms IS NOT NULL").fetchall()]
    masked = con.execute("SELECT sum(masked_values), count(*) FROM calls").fetchone()
    kinds = dict(con.execute("SELECT kind, count(*) FROM fields GROUP BY kind ORDER BY 2 DESC").fetchall())
    sources_mask = dict(con.execute("SELECT source, count(*) FROM fields GROUP BY source ORDER BY 2 DESC").fetchall())
    stored = [r[0] for r in con.execute("SELECT body FROM payloads WHERE direction='request'").fetchall()]
    con.close()
    stored_leaks = lc.check(stored).total

    report = {
        "ran_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "dictionary": gw.masker.d.stats,
        "dictionary_load_seconds": round(load_s, 1),
        "leak_checker": {"values_checked": lc.n_values, "excluded": lc.excluded},
        "inputs": {
            "bench_emails": len(bench),
            "john_emails": len(johns),
            "reorder_prompts": 100,
            "ask_questions": len(ask_lines),
        },
        "outbound_bodies": len(rec.bodies),
        "http_status": statuses,
        "dictionary_leaks_total": sum(s["leaks"] for s in by_src.values()),
        "dictionary_leaks_by_source": by_src,
        "pattern_leaks_in_clear": pattern_leaks,
        "stored_payload_leaks": stored_leaks,
        "unresolved_tokens_in_answers": unresolved,
        "masked_values_total": masked[0] if masked else None,
        "masked_by_kind": kinds,
        "masked_by_source": sources_mask,
        "scan_ms": {
            "median": round(statistics.median(scan_ms), 1),
            "p95": round(sorted(scan_ms)[int(len(scan_ms) * 0.95) - 1], 1),
            "max": round(max(scan_ms), 1),
        }
        if scan_ms
        else None,
        "product_codes_readable": {
            "bench_codes": code_total,
            "written_in_email": code_in,
            "still_readable_outbound": code_out_hits,
        },
        "product_descriptions_readable": {"written_in_email": desc_in, "still_readable_outbound": desc_out},
        "examples_first_letter_only": examples,
    }
    (out / "leak-report.json").write_text(json.dumps(report, indent=1))
    print(json.dumps({k: v for k, v in report.items() if k != "examples_first_letter_only"}, indent=1))
    return 0 if report["dictionary_leaks_total"] == 0 else 1


def shape(s: str) -> str:
    return re.sub(r"[a-z]+", "a", re.sub(r"[A-Z]+", "A", re.sub(r"[0-9]+", "9", s)))


def diagnose(gw: Any, lc: LeakChecker, rec: Recorder, sources: dict[int, str], out: Path) -> None:
    """Why was each leaked value not masked? Features only (shape, sizes, index membership), never the value."""
    from sealbox.gateway.dictionary import COMMON
    from sealbox.nexus.textscan import PREFIX
    from sealbox.nexus.tokens import squash

    idx = gw.masker.d.index
    rows = []
    for i, (_p, body) in enumerate(rec.bodies):
        txt = flatten(body)
        for kind, words_ in lc.raw_hits(txt):
            sq = squash(words_)
            # where in the text: locate the words loosely to read the neighbourhood (shape only)
            m = re.search(r"[^A-Za-z0-9]+".join(re.escape(w) for w in words_.split()), txt, re.I)
            ctx = shape(txt[max(0, m.start() - 25) : m.end() + 25]) if m else "?"
            rows.append(
                {
                    "src": sources.get(i, "?"),
                    "kind": kind,
                    "words": len(words_.split()),
                    "sq_len": len(sq),
                    "in_exact": sq in idx.exact,
                    "in_bucket": any(b[0] == sq for b in idx.squashed.get(sq[:PREFIX], [])),
                    "has_digit": any(c.isdigit() for c in sq),
                    "in_short_multi": tuple(words_.split()) in gw.masker.d.short_multi,
                    "word_classes": "+".join(
                        "d" if w.isdigit() else "c" if w in COMMON else "r" if w in gw.masker.d.readable else "x"
                        for w in words_.split()
                    ),
                    "ctx_shape": ctx,
                    "near_token": bool(m and "[" in txt[max(0, m.start() - 3) : m.end() + 3]),
                }
            )
    (out / "diag.json").write_text(json.dumps(rows, indent=0))
    from collections import Counter

    c = Counter((r["kind"], r["sq_len"], r["in_short_multi"], r["word_classes"], r["near_token"]) for r in rows)
    print("DIAG (kind, sq_len, in_short_multi, word_classes[d=digit c=common r=readable x=other], near_token): count")
    for k, v in c.most_common(30):
        print(" ", k, v)


if __name__ == "__main__":
    sys.exit(main())
