"""NeXus model gateway: dictionary, masking, unmasking, capture, routes, caps, leak check. Synthetic data only."""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import duckdb
import pytest

from sealbox.gateway.dictionary import Dictionary, build_dictionary, core_name
from sealbox.gateway.leakcheck import LeakChecker, flatten
from sealbox.gateway.ostendo_fetch import fetch_tables, page_sql, read_only
from sealbox.gateway.scanner import Masker, ScanError
from sealbox.gateway.server import GatewayConfig, business_day, cost_usd, serve
from sealbox.nexus.tokens import TYPED_TOKEN_RE, TypedTokenizer

KEY = b"k" * 32
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

ROWS: dict[str, list[dict[str, Any]]] = {
    "CUSTOMERMASTER": [
        {
            "CUSTOMER": "Quandong Electrical Pty Ltd",
            "CUSTOMERINVOICENAME": "Quandong Electrical Pty Ltd",
            "CUSTOMERADDRESS1": "14 Wattlebird Crescent",
            "CUSTOMERADDRESS2": "Maroochydore QLD 4558",
            "CUSTOMERCITY": "Maroochydore",
            "CUSTOMERSTATE": "QLD",
            "PRIMARYCONTACT": "Brindle Ashcombe",
            "CUSTOMERPHONE": "07 5443 9182",
            "CUSTOMEREMAIL": "orders@quandong-elec.com.au; brindle@quandong-elec.com.au",
            "COMPANYOFFICIALNUMBER": "51 824 753 556",
            "SALESPERSON": "Tamsin Okonkwo-Reyes",
            "DELIVERYADDRESS1": "Rear Loading Dock",
            "DELIVERYADDRESS2": "Maroochydore",
        },
        {
            "CUSTOMER": "Pellucid Solar",
            "CUSTOMERADDRESS1": "PO Box 4471",
            "CUSTOMERCITY": "Ballina",
            "CUSTOMERPHONE": "0412 778 903",
            "PRIMARYCONTACT": "Oriel Vantassel",
            "CUSTOMEREMAIL": "oriel.v@gmail.com",
        },
        {"CUSTOMER": "Thistlewood", "CUSTOMERCITY": "Gympie"},
        {"CUSTOMER": "LED Downlight Kit 10W", "CUSTOMERCITY": "Gympie"},  # equals a product description -> not a name
    ],
    "CONTACTMASTER": [
        {
            "CONTACTNAME": "Corvina Delacroix-Hale",
            "CONTACTFIRSTNAME": "Corvina",
            "CONTACTLASTNAME": "Delacroix-Hale",
            "COMPANYLINKEDTO": "Larkspur Wholesale Supplies",
            "CONTACTMOBILE": "0433 210 554",
            "CONTACTEMAIL": "corvina@larkspur.net.au",
        },
    ],
    "SUPPLIERMASTER": [
        {
            "SUPPLIER": "Larkspur Wholesale Supplies",
            "SUPPLIERADDRESS1": "Unit 7, 220 Industrial Avenue",
            "SUPPLIERCITY": "Wacol",
            "PRIMARYCONTACT": "Corvina Delacroix-Hale",
            "SUPPLIERPHONE": "(07) 3271 4400",
            "BUYER": "Fenwick Ambrose",
        },
    ],
    "SALESHEADER": [
        {
            "ORDERADDRESS1": "88 Kookaburra Parade",
            "ORDERADDRESS2": "Noosaville",
            "ORDERCITY": "Noosaville",
            "ORDERCONTACT": "Halloran Pemberton-Wyse",
            "ORDEREMAIL": "h.pemberton@bigpond.com",
            "ORDERPHONE": "0400 123 987",
            "SITENAME": "Coolum Beach Surf Club",
        },
    ],
    "ITEMMASTER": [
        {"ITEMCODE": "SL-DL10W-TRI", "ITEMDESCRIPTION": "LED Downlight Kit 10W"},
        {"ITEMCODE": "PV-INV-5KW", "ITEMDESCRIPTION": "Hybrid Solar Inverter 5kW Pellucid Series"},
        {"ITEMCODE": "CB-25-TWIN", "ITEMDESCRIPTION": "Twin and Earth Cable 2.5mm 100m"},
    ],
}


@pytest.fixture(scope="module")
def dict_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    p = tmp_path_factory.mktemp("gw") / "dict.duckdb"
    build_dictionary(p, rows=ROWS, source="test")
    return p


@pytest.fixture(scope="module")
def masker(dict_db: Path) -> Masker:
    return Masker(Dictionary.load(dict_db, TypedTokenizer(KEY, 10)))


def raws_in(text: str, *vals: str) -> list[str]:
    low = text.lower()
    return [v for v in vals if v.lower() in low]


# ------------------------------------------------------------------ dictionary
def test_dictionary_kinds_and_address_rules(dict_db: Path) -> None:
    con = duckdb.connect(str(dict_db), read_only=True)
    rows = {(k, r) for k, r in con.execute("SELECT kind, raw FROM ident").fetchall()}
    meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
    con.close()
    assert ("CUSTOMER_NAME", "Quandong Electrical Pty Ltd") in rows
    assert ("SUPPLIER_NAME", "Larkspur Wholesale Supplies") in rows
    assert ("PERSON_NAME", "Corvina Delacroix-Hale") in rows
    assert ("STAFF_NAME", "Fenwick Ambrose") in rows
    assert ("EMAIL", "brindle@quandong-elec.com.au") in rows and ("EMAIL", "orders@quandong-elec.com.au") in rows
    assert ("ADDRESS", "14 Wattlebird Crescent") in rows and ("ADDRESS", "PO Box 4471") in rows
    assert ("SITE_NAME", "Rear Loading Dock") in rows and ("SITE_NAME", "Coolum Beach Surf Club") in rows
    assert ("ABN", "51 824 753 556") in rows
    # a suburb line stays readable; a "customer" that is a product description is not a name
    assert not any(r in ("Maroochydore QLD 4558", "Maroochydore", "Noosaville") for _k, r in rows)
    assert not any(r == "LED Downlight Kit 10W" for _k, r in rows)
    assert meta["skipped_product_names"] == "1" and len(meta["version"]) == 16


def test_core_name() -> None:
    assert core_name("Quandong Electrical Pty Ltd") == "Quandong Electrical"
    assert core_name("The Trustee for Smith Family Trust") == "for Smith Family"


def test_rebuild_keeps_prev(tmp_path: Path) -> None:
    p = tmp_path / "d.duckdb"
    build_dictionary(p, rows=ROWS)
    build_dictionary(p, rows=ROWS)
    assert p.exists() and (tmp_path / "d.duckdb.prev").exists()


# ------------------------------------------------------------------ masking
EMAIL = """From: Halloran Pemberton-Wyse <h.pemberton@bigpond.com>
To: Sales <sales@senor.example>

Hi Tamsin,

Please supply for quandong electrical:
  10 x SL-DL10W-TRI LED Downlight Kit 10W
  2 x PV-INV-5KW Hybrid Solar Inverter 5kW Pellucid Series
Deliver to 88 Kookaburra Parade, Noosaville QLD 4566, Attn: Brindle Ashcombe. Call 0400 123 987.
Copy accounts at Quandong Electrcal and Larkspur Wholesale (Corvina's team). Bank BSB 064-123 Acc No 1234 5678.
ABN 51 824 753 556. Site: Coolum Beach Surf Club. Also cc Thistlewood.

Kind regards,
Jasper Quillfeather
Procurement | Pellucid Solar
"""

SECRETS = [
    "Halloran Pemberton-Wyse",
    "h.pemberton@bigpond.com",
    "Tamsin",
    "quandong electrical",
    "88 Kookaburra Parade",
    "Brindle Ashcombe",
    "0400 123 987",
    "Quandong Electrcal",
    "Larkspur Wholesale",
    "064-123",
    "1234 5678",
    "51 824 753 556",
    "Coolum Beach Surf Club",
    "Thistlewood",
    "Jasper Quillfeather",
    "Pellucid Solar",
]


def test_email_every_identifying_value_masked_product_readable(masker: Masker) -> None:
    out = masker.mask_text(EMAIL)
    assert raws_in(out, *SECRETS) == []
    for keep in (
        "SL-DL10W-TRI",
        "LED Downlight Kit 10W",
        "PV-INV-5KW",
        "Hybrid Solar Inverter 5kW",
        "Noosaville QLD 4566",
        "10 x",
        "2 x",
        "@senor.example",
    ):
        assert keep in out, keep


def test_tokens_are_consistent_and_typed(masker: Masker) -> None:
    a = masker.mask_text("Order from Quandong Electrical Pty Ltd please")
    b = masker.mask_text("quandong electrical pty. ltd. again")
    c = masker.mask_text("Quandong Electrical wants more")  # core name, same entity, same token
    ta, tb, tc = (TYPED_TOKEN_RE.search(x).group(0) for x in (a, b, c))  # type: ignore[union-attr]
    assert ta == tb == tc and ta.startswith("[CUSTOMER_NAME_")


def test_fuzzy_typo_hits_same_token(masker: Masker) -> None:
    exact = TYPED_TOKEN_RE.search(masker.mask_text("Larkspur Wholesale Supplies"))
    typo = masker.mask_text("Larkspar Wholesale Supplies")
    assert "Larkspar" not in typo and exact is not None and exact.group(0) in typo


def test_unchanged_text_is_byte_identical(masker: Masker) -> None:
    s = "Need 5 x CB-25-TWIN Twin and Earth Cable 2.5mm 100m — urgent… <b>today</b> &amp; tomorrow"
    assert masker.mask_text(s) is s or masker.mask_text(s) == s


def test_markup_kept_when_masking(masker: Masker) -> None:
    s = "<email><from>Brindle Ashcombe</from><body>2 x SL-DL10W-TRI &amp; more</body></email>"
    out = masker.mask_text(s)
    assert (
        "Brindle" not in out
        and out.startswith("<email><from>[PERSON_NAME_")
        and "</from><body>2 x SL-DL10W-TRI &amp; more</body></email>" in out
    )


def test_app_tokens_left_alone(masker: Masker) -> None:
    s = "Customer [CUSTOMER_NAME_1a2b3c4d] contact [PERSON_NAME_0b19e4aa] wants PV-INV-5KW"
    assert masker.mask_text(s) == s


def test_unknown_person_and_numbers(masker: Masker) -> None:
    out = masker.mask_text("Thanks,\nWilhelmina Strickland-Oyelaran\nMob +61 498 112 334\nIBAN GB29NWBK60161331926819")
    assert raws_in(out, "Wilhelmina", "498 112 334", "GB29NWBK60161331926819") == []


# ------------------------------------------------------------------ json walk
def chat_body() -> dict[str, Any]:
    return {
        "model": "gpt-4o-mini",
        "response_format": {"type": "json_schema", "json_schema": {"name": "order", "schema": {"type": "object"}}},
        "messages": [
            {"role": "system", "content": "Read the order. Customer candidates follow."},
            {"role": "user", "content": [{"type": "text", "text": EMAIL}]},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "search_customer",
                            "arguments": json.dumps(
                                {"query": "Quandong Electrical", "email": "brindle@quandong-elec.com.au"}
                            ),
                        },
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "call_1",
                "content": json.dumps([{"name": "Quandong Electrical Pty Ltd", "id": 1}]),
            },
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "pick_customer",
                    "description": "Pick one",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "customer": {"type": "string", "enum": ["Quandong Electrical Pty Ltd", "Pellucid Solar"]}
                        },
                    },
                },
            }
        ],
    }


def test_mask_json_everywhere_but_structure(masker: Masker) -> None:
    body = chat_body()
    res = masker.mask_json(body)
    flat = flatten(res.body)
    assert raws_in(flat, *SECRETS, "brindle@quandong-elec.com.au") == []
    args = json.loads(res.body["messages"][2]["tool_calls"][0]["function"]["arguments"])
    assert args["query"].startswith("[CUSTOMER_NAME_") and args["email"].endswith("@quandong-elec.com.au]")
    assert res.body["tools"][0]["function"]["name"] == "pick_customer"
    assert res.body["messages"][2]["tool_calls"][0]["function"]["name"] == "search_customer"
    assert res.body["response_format"] == body["response_format"] and res.body["model"] == "gpt-4o-mini"
    assert res.masked >= 15 and res.media == 0


def test_jev_option_names_masked_as_keys_and_restored(masker: Masker) -> None:
    body = {
        "model": "jev-1.14.0",
        "state": "Email from Brindle Ashcombe at Quandong Electrical",
        "questions": {
            "customer": {
                "type": "choice",
                "instructions": "Which customer sent this?",
                "criteria": {"Quandong Electrical Pty Ltd": None, "Pellucid Solar": "solar retailer"},
            }
        },
    }
    res = masker.mask_json(body)
    keys = list(res.body["questions"]["customer"]["criteria"])
    assert all(k.startswith("[CUSTOMER_NAME_") for k in keys)
    answer = {
        "answers": {"customer": {"type": "choice", "choice": keys[0], "probabilities": {keys[0]: 0.9, keys[1]: 0.1}}}
    }
    clear, n = Masker.unmask_json(answer, res.reverse)
    assert clear["answers"]["customer"]["choice"] == "Quandong Electrical Pty Ltd"
    assert (
        set(clear["answers"]["customer"]["probabilities"]) == {"Quandong Electrical Pty Ltd", "Pellucid Solar"}
        and n == 3
    )


def test_unmask_restores_callers_own_spelling(masker: Masker) -> None:
    res = masker.mask_json(
        {"messages": [{"role": "user", "content": "order for quandong electrical, ring 0400 123 987"}]}
    )
    toks = TYPED_TOKEN_RE.findall(res.body["messages"][0]["content"])
    assert len(toks) == 2
    said = res.body["messages"][0]["content"]
    clear, _ = Masker.unmask_json({"choices": [{"message": {"content": said}}]}, res.reverse)
    assert clear["choices"][0]["message"]["content"] == "order for quandong electrical, ring 0400 123 987"


def test_images_counted(masker: Masker) -> None:
    body = {
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Read this for Brindle Ashcombe"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
                ],
            }
        ]
    }
    res = masker.mask_json(body)
    assert res.media == 1 and "Brindle" not in flatten(res.body)
    assert res.body["messages"][0]["content"][1]["image_url"]["url"] == "data:image/png;base64,AAAA"


def test_scan_error_is_raised(masker: Masker) -> None:
    with pytest.raises(ScanError):
        masker.mask_json({"messages": [{"role": "user", "content": "x" * 500_001}]})


# ------------------------------------------------------------------ leak check
def test_leak_checker_independent(dict_db: Path, masker: Masker) -> None:
    lc = LeakChecker(dict_db)
    raw = lc.check([EMAIL])
    assert raw.total >= 8 and raw.leaks["PERSON_NAME"] >= 2
    assert all(len(ex[1]) <= 12 and "*" in ex[1] for ex in raw.examples)  # previews never show the value
    assert lc.check([masker.mask_text(EMAIL)]).total == 0
    assert lc.check(["10 x SL-DL10W-TRI LED Downlight Kit 10W, Hybrid Solar Inverter 5kW Pellucid Series"]).total == 0


# ------------------------------------------------------------------ ostendo fetch
def test_fetch_is_read_only_and_pages() -> None:
    assert read_only(page_sql("CONTACTMASTER", ["CONTACTNAME"], 0, 10))
    assert not read_only("SELECT 1; DELETE FROM X") and not read_only("UPDATE X SET A=1")
    with pytest.raises(ValueError):
        page_sql("X; DROP", ["A"], 0, 1)
    pages = [
        [{"contactname": "A B", "ZZID": 1}, {"contactname": "C D", "ZZID": 2}],
        [{"contactname": "E F", "ZZID": 3}],
    ]
    seen: list[str] = []

    def q(sql: str) -> list[dict[str, Any]]:
        seen.append(sql)
        return pages[len(seen) - 1] if len(seen) <= len(pages) else []

    out = fetch_tables(q, tables=["CONTACTMASTER"], size=2, pause_s=0)
    assert [r["CONTACTNAME"] for r in out["CONTACTMASTER"]] == ["A B", "C D", "E F"]
    assert "SYSUNIQUEID > 2" in seen[1]


# ------------------------------------------------------------------ server end to end
class Upstream:
    """Fake OpenAI/Jev on loopback: records every body it receives and the auth header (as a hash flag only)."""

    def __init__(self) -> None:
        self.bodies: list[dict[str, Any]] = []
        self.auth: list[str] = []
        up = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                return

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                up.bodies.append(body)
                up.auth.append(self.headers.get("authorization", ""))
                if self.path == "/v1/systemone":
                    crit = body["questions"]["customer"]["criteria"]
                    first = next(iter(crit))
                    out = {
                        "model": "jev-1.14.0",
                        "answers": {
                            "customer": {
                                "type": "choice",
                                "choice": first,
                                "confidence": 0.9,
                                "probabilities": {k: 1 / len(crit) for k in crit},
                            }
                        },
                        "usage": {"input_tokens": 1000, "output_tokens": 0},
                    }
                else:
                    text = flatten(body.get("messages", []))
                    toks = TYPED_TOKEN_RE.findall(text)
                    content = "Picked " + (
                        " and ".join(sorted({m.group(0) for m in TYPED_TOKEN_RE.finditer(text)})[:2])
                        if toks
                        else "nothing"
                    )
                    out = {
                        "id": "c1",
                        "object": "chat.completion",
                        "created": 1,
                        "model": body.get("model", "gpt-4o-mini"),
                        "choices": [
                            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}
                        ],
                        "usage": {"prompt_tokens": 1000, "completion_tokens": 100, "total_tokens": 1100},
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


@pytest.fixture()
def gw(tmp_path: Path, dict_db: Path):  # type: ignore[no-untyped-def]
    up = Upstream()
    (tmp_path / "openai.key").write_text("sk-test-openai")
    (tmp_path / "jev.key").write_text("jev-test")
    cfg = GatewayConfig(
        port=0,
        openai_base=f"http://127.0.0.1:{up.port}",
        jev_base=f"http://127.0.0.1:{up.port}",
        openai_key_file=str(tmp_path / "openai.key"),
        jev_key_file=str(tmp_path / "jev.key"),
        token_key_file=str(tmp_path / "token.key"),
        dict_db=str(dict_db),
        capture_db=str(tmp_path / "calls.duckdb"),
        log_file=str(tmp_path / "gw.log"),
        daily_usd=1.0,
        ocr_daily_images=2,
        reload_every_s=0,
    )
    httpd, g = serve(cfg)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield {"port": port, "up": up, "gw": g, "cfg": cfg, "tmp": tmp_path}
    httpd.shutdown()
    g.close()
    up.httpd.shutdown()


def post(port: int, path: str, body: Any, headers: dict[str, str] | None = None) -> tuple[int, Any, str]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode(),
        method="POST",
        headers={"content-type": "application/json", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            txt = r.read().decode()
            ct = r.headers.get("content-type", "")
            return r.status, (json.loads(txt) if "json" in ct else txt), ct
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode()), "application/json"


def test_end_to_end_masks_records_and_unmasks(gw: dict[str, Any]) -> None:
    st, ans, _ = post(
        gw["port"],
        "/v1/chat/completions",
        chat_body(),
        {"x-nexus-caller": "app:e2d", "authorization": "Bearer caller-must-not-pass"},
    )
    assert st == 200
    sent = flatten(gw["up"].bodies[-1])
    assert raws_in(sent, *SECRETS, "brindle@quandong-elec.com.au") == []
    assert gw["up"].auth[-1] == "Bearer sk-test-openai"  # the gateway's key, never the caller's
    content = ans["choices"][0]["message"]["content"]
    assert "[" not in content and content.startswith("Picked ")  # tokens turned back into the caller's values
    gw["gw"].capture.flush()
    con = duckdb.connect(str(gw["tmp"] / "calls.duckdb"))
    call = con.execute(
        "SELECT caller, route, outcome, status, masked_values, unmasked_values, cost_usd, prompt_tokens FROM calls"
    ).fetchall()
    payload = " ".join(r[0] for r in con.execute("SELECT body FROM payloads").fetchall())
    kinds = {r[0] for r in con.execute("SELECT DISTINCT kind FROM fields").fetchall()}
    msgs = con.execute("SELECT count(*) FROM messages").fetchone()
    con.close()
    assert call[0][:4] == ("app:e2d", "text", "forwarded", 200) and call[0][4] >= 15 and call[0][5] >= 1
    assert call[0][6] == pytest.approx(
        cost_usd("gpt-4o-mini", {"prompt_tokens": 1000, "completion_tokens": 100}, "text")
    )
    assert raws_in(payload, *SECRETS) == [] and "sk-test" not in payload
    assert (
        {"CUSTOMER_NAME", "PERSON_NAME", "EMAIL", "PHONE", "ADDRESS", "BANK"} <= kinds
        and msgs is not None
        and msgs[0] >= 5
    )


def test_images_refused_on_text_route_allowed_on_ocr_with_cap(gw: dict[str, Any]) -> None:
    img = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Read the page"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}},
                ],
            }
        ],
    }
    n0 = len(gw["up"].bodies)
    st, ans, _ = post(gw["port"], "/v1/chat/completions", img)
    assert st == 400 and ans["error"]["code"] == "media_refused" and len(gw["up"].bodies) == n0
    assert post(gw["port"], "/ocr/v1/chat/completions", img)[0] == 200
    assert post(gw["port"], "/ocr/v1/chat/completions", img)[0] == 200
    st, ans, _ = post(gw["port"], "/ocr/v1/chat/completions", img)
    assert st == 429 and ans["error"]["code"] == "ocr_image_cap"
    gw["gw"].capture.flush()
    con = duckdb.connect(str(gw["tmp"] / "calls.duckdb"))
    stored = " ".join(r[0] for r in con.execute("SELECT body FROM payloads").fetchall())
    con.close()
    assert "iVBORw0KGgo" not in stored and "[media bytes=" in stored


def test_daily_cap_stops_calls(gw: dict[str, Any]) -> None:
    gw["cfg"].daily_usd = 0.0002  # one gpt-4o-mini call costs 0.00021
    assert post(gw["port"], "/v1/chat/completions", chat_body())[0] == 200
    st, ans, _ = post(gw["port"], "/v1/chat/completions", chat_body())
    assert st == 429 and ans["error"]["code"] == "daily_cap"


def test_scan_failure_fails_closed(gw: dict[str, Any]) -> None:
    n0 = len(gw["up"].bodies)
    st, _ans, _ = post(
        gw["port"],
        "/v1/chat/completions",
        {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "y" * 500_001}]},
    )
    assert st in (413, 503) and len(gw["up"].bodies) == n0


def test_stream_answered_as_one_sse_event(gw: dict[str, Any]) -> None:
    body = {**chat_body(), "stream": True, "stream_options": {"include_usage": True}}
    st, txt, ct = post(gw["port"], "/v1/chat/completions", body)
    assert st == 200 and ct.startswith("text/event-stream") and txt.endswith("data: [DONE]\n\n")
    chunk = json.loads(txt.split("\n\n")[0][len("data: ") :])
    assert chunk["object"] == "chat.completion.chunk" and "[" not in chunk["choices"][0]["delta"]["content"]
    assert "stream" not in gw["up"].bodies[-1]


def test_jev_route(gw: dict[str, Any]) -> None:
    body = {
        "model": "jev-1.14.0",
        "state": "PO from Brindle Ashcombe, 0412 778 903",
        "questions": {
            "customer": {
                "type": "choice",
                "instructions": "Who?",
                "criteria": {"Pellucid Solar": None, "Thistlewood": None},
            }
        },
    }
    st, ans, _ = post(gw["port"], "/jev/v1/systemone", body, {"x-nexus-caller": "job:intel-refresh"})
    assert st == 200 and ans["answers"]["customer"]["choice"] in ("Pellucid Solar", "Thistlewood")
    sent = flatten(gw["up"].bodies[-1])
    assert raws_in(sent, "Brindle", "0412 778 903", "Pellucid Solar", "Thistlewood") == []
    assert gw["up"].auth[-1] == "Bearer jev-test"


def test_no_key_no_call_and_unknown_route(gw: dict[str, Any]) -> None:
    (gw["tmp"] / "openai.key").write_text("")
    n0 = len(gw["up"].bodies)
    st, ans, _ = post(gw["port"], "/v1/chat/completions", chat_body())
    assert st == 503 and ans["error"]["code"] == "no_key" and len(gw["up"].bodies) == n0
    assert post(gw["port"], "/v1/files", {})[0] == 404


def test_health_has_counts_not_secrets(gw: dict[str, Any]) -> None:
    with urllib.request.urlopen(f"http://127.0.0.1:{gw['port']}/healthz", timeout=5) as r:
        h = json.loads(r.read())
    txt = json.dumps(h)
    assert h["ok"] and h["dictionary"]["values"] > 10 and h["keys"] == {"openai": True, "jev": True}
    assert "sk-test" not in txt and "Quandong" not in txt


def test_dictionary_hot_reload(tmp_path: Path, dict_db: Path) -> None:
    import shutil

    d = tmp_path / "dict.duckdb"
    shutil.copy(dict_db, d)
    cfg = GatewayConfig(
        port=0,
        token_key_file=str(tmp_path / "t.key"),
        dict_db=str(d),
        capture_db=str(tmp_path / "c.duckdb"),
        reload_every_s=0.2,
    )
    httpd, g = serve(cfg)
    try:
        v0 = g.masker.d.version
        rows = {**ROWS, "CONTACTMASTER": [*ROWS["CONTACTMASTER"], {"CONTACTNAME": "Peregrine Wolstenholme"}]}
        time.sleep(1.1)
        build_dictionary(d, rows=rows)
        for _ in range(50):
            if g.masker.d.version != v0:
                break
            time.sleep(0.1)
        assert g.masker.d.version != v0 and "Peregrine" not in g.masker.mask_text("hello Peregrine Wolstenholme here")
    finally:
        httpd.server_close()
        g.close()


def test_upstream_host_allowlist(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError):
        serve(
            GatewayConfig(
                port=0,
                openai_base="https://evil.example",
                token_key_file=str(tmp_path / "t.key"),
                capture_db=str(tmp_path / "c.duckdb"),
            )
        )
    with pytest.raises(RuntimeError):
        serve(
            GatewayConfig(
                port=0, host="0.0.0.0", token_key_file=str(tmp_path / "t.key"), capture_db=str(tmp_path / "c.duckdb")
            )
        )


def test_business_day_brisbane() -> None:
    assert business_day(0) == "1970-01-01" and business_day(14 * 3600) == "1970-01-02"


def test_two_options_never_share_a_token(masker: Masker) -> None:
    body = {
        "questions": {
            "c": {"type": "choice", "criteria": {"Quandong Electrical Pty Ltd": None, "Quandong Electrical": None}}
        }
    }
    res = masker.mask_json(body)
    keys = list(res.body["questions"]["c"]["criteria"])
    assert len(keys) == 2 and len(set(keys)) == 2
    back = Masker.unmask_json({"k": dict.fromkeys(keys, 1)}, res.reverse)[0]["k"]
    assert set(back) == {"Quandong Electrical Pty Ltd", "Quandong Electrical"}


def test_short_values_matched_as_whole_words(tmp_path: Path) -> None:
    rows = {
        "CUSTOMERMASTER": [
            {
                "CUSTOMER": "Bo Luan",
                "PRIMARYCONTACT": "Al Ngai",
                "CUSTOMERADDRESS1": "3 Elm Rd",
                "CUSTOMERCITY": "Gympie",
            },
            {"CUSTOMER": "Kv22x"},
        ],
        "ITEMMASTER": [{"ITEMCODE": "AB123", "ITEMDESCRIPTION": "Red Lamp"}],
    }
    p = tmp_path / "d.duckdb"
    build_dictionary(p, rows=rows)
    m = Masker(Dictionary.load(p, TypedTokenizer(KEY, 10)))
    out = m.mask_text(
        "Bo Luan ordered 2 x AB123 Red Lamp for Al Ngai at 3 Elm Rd Gympie; ref Kv22x; Boluan is not them"
    )
    assert raws_in(out, "Bo Luan", "Al Ngai", "3 Elm Rd", "Kv22x") == []
    assert "AB123 Red Lamp" in out and "Gympie" in out and "Boluan" in out


def test_second_lock_masks_what_the_first_scan_missed(gw: dict[str, Any]) -> None:
    g = gw["gw"]
    real = g.masker.mask_text
    g.masker.mask_text = lambda s, path="", res=None: s  # simulate a first-scan miss
    try:
        st, ans, _ = post(
            gw["port"],
            "/v1/chat/completions",
            {
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "user", "content": "Ship to Corvina Delacroix-Hale, Larkspur Wholesale Supplies"}
                ],
            },
        )
    finally:
        g.masker.mask_text = real
    assert st == 200
    sent = flatten(gw["up"].bodies[-1])
    assert raws_in(sent, "Corvina Delacroix-Hale", "Larkspur Wholesale Supplies") == []
    assert "Corvina" in ans["choices"][0]["message"]["content"]  # turned back for the caller
    g.capture.flush()
    s = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{gw['port']}/audit/summary", timeout=5).read())
    assert s["rows"][0]["second_lock"] >= 2
    lk = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{gw['port']}/audit/leak-check", timeout=5).read())
    assert lk["bodies"] >= 1 and lk["total"] == 0


def test_audit_endpoints_counts_only(gw: dict[str, Any]) -> None:
    assert post(gw["port"], "/v1/chat/completions", chat_body(), {"x-nexus-caller": "app:e2d"})[0] == 200
    gw["gw"].capture.flush()
    raw = urllib.request.urlopen(f"http://127.0.0.1:{gw['port']}/audit/summary", timeout=5).read().decode()
    s = json.loads(raw)
    assert s["rows"][0]["caller"] == "app:e2d" and s["rows"][0]["masked"] >= 15 and "PERSON_NAME" in s["masked_by_kind"]
    assert raws_in(raw, *SECRETS) == []
    lk = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{gw['port']}/audit/leak-check", timeout=5).read())
    assert lk["total"] == 0 and lk["bodies"] == 1


def test_bulk_insert_round_trips_awkward_values(tmp_path: Path) -> None:
    from sealbox.gateway.dictionary import _bulk

    rows = [("a,b", 'say "hi"', "line\\nbreak", "é ü ✓"), ("", "x", "'single'", "tab\there"), ("\\", '""', ",,", "end")]
    con = duckdb.connect(str(tmp_path / "b.duckdb"))
    con.execute("CREATE TABLE t(a VARCHAR, b VARCHAR, c VARCHAR, d VARCHAR)")
    _bulk(con, "t", rows)
    got = con.execute("SELECT a, b, c, d FROM t").fetchall()
    con.close()
    assert [tuple("" if v is None else v for v in r) for r in got] == rows
    assert not list(tmp_path.glob(".t-*.csv"))
