"""Sealbox vision (cloud OCR): seal a picture's identifying words, check the painted re-read, unseal the answer.
Synthetic data only (the same made-up Ostendo rows as test_gateway)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from sealbox.gateway.dictionary import Dictionary, build_dictionary
from sealbox.gateway.server import GatewayConfig, serve
from sealbox.gateway.vision import OcrSealer, Word, fold, group_lines, paint_pil, parse_words, unseal_text
from sealbox.nexus.tokens import TypedTokenizer
from test_gateway import KEY, ROWS, post


@pytest.fixture(scope="module")
def vdict(tmp_path_factory: pytest.TempPathFactory) -> Path:
    p = tmp_path_factory.mktemp("gwv") / "dict.duckdb"
    build_dictionary(p, rows=ROWS, source="test")
    return p


@pytest.fixture(scope="module")
def sealer(vdict: Path) -> OcrSealer:
    return OcrSealer(Dictionary.load(vdict, TypedTokenizer(KEY, 10)))


def page(*lines: str) -> list[Word]:
    """Words with boxes laid out like a page: one line per string, words left to right."""
    out: list[Word] = []
    for li, line in enumerate(lines):
        x = 0.05
        for t in line.split():
            w = 0.012 * len(t)
            out.append(Word(t, x, 0.05 + li * 0.04, w, 0.025, li, 0.95))
            x += w + 0.01
    return out


PO = [
    "PURCHASE ORDER PO-55210 Date 12/03/2026",
    "Quandong Electrical Pty Ltd ABN 51 824 753 556",
    "Attn: Brindle Ashcombe Ph: 07 5443 9182",
    "orders@quandong-elec.com.au",
    "Deliver to: 88 Kookaburra Parade Noosaville QLD 4566",
    "Qty Code Description Unit Total",
    "4 SL-DL10W-TRI LED Downlight Kit 10W $12.50 $50.00",
    "2 PV-INV-5KW Hybrid Solar Inverter 5kW $1,890.00 $3,780.00",
]


def covered(ws: list[Word], hits: Any) -> set[str]:
    idx = {i for h in hits for i in h.words}
    return {ws[i].t for i in idx}


def test_clean_page_hides_every_identifying_word_and_keeps_order_data(sealer: OcrSealer) -> None:
    ws = page(*PO)
    hits = sealer.scan(ws)
    kinds = {h.kind for h in hits}
    assert {"CUSTOMER_NAME", "PERSON_NAME", "PHONE", "EMAIL", "ADDRESS", "ABN"} <= kinds
    hidden = covered(ws, hits)
    for w in ("Quandong", "Brindle", "Ashcombe", "5443", "9182", "orders@quandong-elec.com.au", "Kookaburra", "824"):
        assert w in hidden, w
    for w in (
        "PO-55210",
        "SL-DL10W-TRI",
        "PV-INV-5KW",
        "$12.50",
        "$3,780.00",
        "Noosaville",
        "QLD",
        "4566",
        "Downlight",
    ):
        assert w not in hidden, w


def test_ocr_noise_still_found(sealer: OcrSealer) -> None:
    ws = page(
        "Quand0ng Electrlcal Pty Ltd",
        "Contact Brlndle Ashcornbe",
        "Mob: O433 2l0 554",
        "corvina©larkspur.net.au",
        "Larkspur Wholesa1e Supplies",
    )
    hits = sealer.scan(ws)
    hidden = covered(ws, hits)
    for w in (
        "Quand0ng",
        "Electrlcal",
        "Brlndle",
        "Ashcornbe",
        "O433",
        "2l0",
        "554",
        "corvina©larkspur.net.au",
        "Wholesa1e",
    ):
        assert w in hidden, w
    assert fold("Brlndle Ashcornbe") == fold("brindleashcombe")


def test_numbers_that_are_not_phones_stay(sealer: OcrSealer) -> None:
    ws = page("Order 0412 Qty 10 Total $1,234.50", "Invoice 20261203 Ref 7350-1 DO76083", "Item HPCX10WIN5 Qty 3")
    assert sealer.scan(ws) == []


def test_unknown_phone_after_a_label_and_known_phone_without_one(sealer: OcrSealer) -> None:
    ws = page("Fax: 9123 4567 8", "call 0412 778 903 today")
    hidden = covered(ws, sealer.scan(ws))
    assert {"9123", "4567", "8", "0412", "778", "903"} <= hidden


def test_plan_has_boxes_and_tags_never_text(sealer: OcrSealer) -> None:
    ws = page(*PO)
    plan, labels, _kinds = sealer.plan(ws)
    assert plan and all(set(b) == {"x", "y", "w", "h", "label"} for b in plan)
    tags = {b["label"] for b in plan if b["label"]}
    assert tags == set(labels) and all(t[0] == "[" and t[-1] == "]" and len(t) <= 5 for t in tags)
    blob = json.dumps(plan)
    assert "Quandong" not in blob and "Brindle" not in blob and "5443" not in blob
    # same value twice on a page -> one tag
    ws2 = page("Brindle Ashcombe", "Regards Brindle Ashcombe")
    _plan2, labels2, _ = sealer.plan(ws2)
    assert len([t for t in labels2 if t.startswith("[P")]) == 1


def test_leak_check_ignores_tags_and_finds_leftovers(sealer: OcrSealer) -> None:
    painted = page(
        "PURCHASE ORDER PO-55210",
        "[C1] ABN [B1]",
        "Attn: [P1] Ph: [T1]",
        "[E1]",
        "Deliver to: [A1] Noosaville QLD 4566",
    )
    assert sealer.leaks(painted) == {}
    left = page("PURCHASE ORDER PO-55210", "[C1]", "Attn: Brindle Ashcombe")
    assert sealer.leaks(left).get("PERSON_NAME", 0) >= 1


def test_unseal_tolerates_reader_noise() -> None:
    labels = {
        "[C1]": ("[CUSTOMER_NAME_x]", "CUSTOMER_NAME", "Quandong Electrical Pty Ltd"),
        "[P1]": ("t", "PERSON_NAME", "Brindle Ashcombe"),
        "[T1]": ("t", "PHONE", "07 5443 9182"),
        "[A1]": ("t", "ADDRESS", "88 Kookaburra Parade"),
    }
    text = "(C1)\nAttn: [Pl] Ph: [T 1]\nDeliver to: A1] Noosaville\nGrade C1 cable [Z9]"
    out, n, missing = unseal_text(text, labels)
    assert out == (
        "Quandong Electrical Pty Ltd\nAttn: Brindle Ashcombe Ph: 07 5443 9182\nDeliver to: 88 Kookaburra Parade "
        "Noosaville\nGrade C1 cable [Z9]"
    )
    assert n == 4 and missing == []
    assert unseal_text("[C1] only", labels)[2] == ["[A1]", "[P1]", "[T1]"]


def test_lines_from_boxes_when_no_line_ids() -> None:
    ws = [Word("b", 0.5, 0.1, 0.1, 0.03), Word("a", 0.1, 0.105, 0.1, 0.03), Word("c", 0.1, 0.3, 0.1, 0.03)]
    assert group_lines(ws) == [[1, 0], [2]]
    with pytest.raises(ValueError):
        parse_words([{"t": "x", "x": 5, "y": 0, "w": 0, "h": 0}])


def test_paint_covers_boxes() -> None:
    pil = pytest.importorskip("PIL.Image")
    img = pil.new("RGB", (400, 200), (0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, "PNG")
    out = paint_pil(buf.getvalue(), [{"x": 0.1, "y": 0.1, "w": 0.5, "h": 0.3, "label": "[C1]"}])
    im = pil.open(io.BytesIO(out)).convert("RGB")
    assert im.getpixel((45, 25)) == (255, 255, 255) or sum(im.getpixel((45, 25))) > 600  # white box (JPEG noise)
    assert sum(im.getpixel((300, 150))) < 60  # outside untouched


# ------------------------------------------------------------------ server routes
class Reader:
    """Fake cloud reader: answers with the tags it was told to 'see' and records what it got."""

    def __init__(self, answer: str) -> None:
        self.bodies: list[dict[str, Any]] = []
        me = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                return

            def do_POST(self) -> None:
                me.bodies.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
                data = json.dumps(
                    {
                        "id": "r1",
                        "object": "chat.completion",
                        "model": "gpt-4o",
                        "choices": [
                            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": answer}}
                        ],
                        "usage": {"prompt_tokens": 1000, "completion_tokens": 50},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


def start(tmp: Path, vdict: Path, answer: str, **kw: Any) -> tuple[Any, Any, Reader, int]:
    up = Reader(answer)
    (tmp / "openai.key").write_text("sk-test-openai")
    cfg = GatewayConfig(
        port=0,
        openai_base=f"http://127.0.0.1:{up.port}",
        jev_base=f"http://127.0.0.1:{up.port}",
        openai_key_file=str(tmp / "openai.key"),
        token_key_file=str(tmp / "token.key"),
        dict_db=str(vdict),
        capture_db=str(tmp / "calls.duckdb"),
        log_file=str(tmp / "gw.log"),
        reload_every_s=0,
        **kw,
    )
    httpd, g = serve(cfg)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, g, up, httpd.server_address[1]


def ocr_body(img: bytes) -> dict[str, Any]:
    url = "data:image/jpeg;base64," + base64.b64encode(img).decode()
    return {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Transcribe"},
                    {"type": "image_url", "image_url": {"url": url, "detail": "high"}},
                ],
            }
        ],
    }


def wjson(ws: list[Word]) -> list[dict[str, Any]]:
    return [{"t": w.t, "x": w.x, "y": w.y, "w": w.w, "h": w.h, "l": w.line} for w in ws]


def test_seal_check_send_unseal_end_to_end(tmp_path: Path, vdict: Path) -> None:
    httpd, g, up, port = start(
        tmp_path, vdict, "PURCHASE ORDER PO-55210\n[C1]\nAttn: [P1] Ph: [Tl]", ocr_require_seal=True
    )
    try:
        st, ans, _ = post(port, "/ocr/v1/seal", {"words": wjson(page(*PO))}, {"x-nexus-caller": "app:ocr"})
        assert st == 200 and ans["tags"] >= 5 and "Quandong" not in json.dumps(ans)
        sid = ans["sealId"]
        painted = b"painted-picture-bytes"
        sha = hashlib.sha256(painted).hexdigest()
        reread = page(
            "PURCHASE ORDER PO-55210 Date 12/03/2026",
            "[C1] ABN [B1]",
            "Attn: [P1] Ph: [T1]",
            "[E1]",
            "Deliver to: [A1] Noosaville QLD 4566",
            "Qty Code Description Unit Total",
            "4 SL-DL10W-TRI LED Downlight Kit 10W $12.50 $50.00",
        )
        st, chk, _ = post(port, "/ocr/v1/seal/check", {"sealId": sid, "words": wjson(reread), "imageSha256": sha})
        assert st == 200 and chk["ok"] is True
        # another picture under this seal is refused, and nothing reaches the reader
        st, ans, _ = post(port, "/ocr/v1/chat/completions", ocr_body(b"other"), {"x-nexus-seal": sid})
        assert st == 409 and ans["error"]["code"] in ("seal_invalid", "seal_mismatch")
        assert up.bodies == []
    finally:
        httpd.shutdown()
        g.close()
        up.httpd.shutdown()


def test_sealed_picture_goes_out_once_and_comes_back_unsealed(tmp_path: Path, vdict: Path) -> None:
    httpd, g, up, port = start(
        tmp_path, vdict, "PURCHASE ORDER PO-55210\n[C1]\nAttn: [P1] Ph: [Tl]", ocr_require_seal=True
    )
    try:
        ans = post(port, "/ocr/v1/seal", {"words": wjson(page(*PO))})[1]
        sid = ans["sealId"]
        painted = b"painted-picture-bytes"
        reread = page(
            "PURCHASE ORDER PO-55210",
            "[C1] ABN [B1]",
            "Attn: [P1] Ph: [T1]",
            "[E1]",
            "Deliver to: [A1] QLD 4566",
            "4 SL-DL10W-TRI LED Downlight Kit 10W $12.50 $50.00",
        )
        assert post(
            port,
            "/ocr/v1/seal/check",
            {"sealId": sid, "words": wjson(reread), "imageSha256": hashlib.sha256(painted).hexdigest()},
        )[1]["ok"]
        st, out, _ = post(
            port, "/ocr/v1/chat/completions", ocr_body(painted), {"x-nexus-seal": sid, "x-nexus-caller": "app:ocr"}
        )
        assert st == 200, out
        text = out["choices"][0]["message"]["content"]
        assert (
            "Quandong Electrical Pty Ltd" in text and "Brindle Ashcombe" in text and "9182" in text and "[" not in text
        )
        assert out["nexus_seal"]["restored"] == 3 and len(up.bodies) == 1
        # the seal is spent: the same picture cannot go again under it
        st, ans2, _ = post(port, "/ocr/v1/chat/completions", ocr_body(painted), {"x-nexus-seal": sid})
        assert st == 409 and ans2["error"]["code"] == "seal_invalid" and len(up.bodies) == 1
        # with ocr_require_seal an unsealed picture is refused
        st, ans3, _ = post(port, "/ocr/v1/chat/completions", ocr_body(painted))
        assert st == 428 and ans3["error"]["code"] == "seal_required" and len(up.bodies) == 1
        g.capture.flush()
        stored = (tmp_path / "gw.log").read_text()
        assert "Quandong" not in stored and "Brindle" not in stored
    finally:
        httpd.shutdown()
        g.close()
        up.httpd.shutdown()


def test_check_with_a_leftover_value_fails_closed(tmp_path: Path, vdict: Path) -> None:
    httpd, g, up, port = start(tmp_path, vdict, "x")
    try:
        sid = post(port, "/ocr/v1/seal", {"words": wjson(page(*PO))})[1]["sealId"]
        left = page("PURCHASE ORDER PO-55210", "Quandong Electrical Pty Ltd", "Attn: [P1]", "a b c d e f g h i j")
        st, chk, _ = post(port, "/ocr/v1/seal/check", {"sealId": sid, "words": wjson(left), "imageSha256": "0" * 64})
        assert (
            st == 200
            and chk["ok"] is False
            and chk["leaks"].get("CUSTOMER_NAME", 0) >= 1
            and "Quandong" not in json.dumps(chk)
        )
        st, ans, _ = post(port, "/ocr/v1/chat/completions", ocr_body(b"p"), {"x-nexus-seal": sid})
        assert st == 409 and up.bodies == []
        # too little read: no seal
        st, ans, _ = post(port, "/ocr/v1/seal", {"words": wjson(page("one two three"))})
        assert st == 422 and ans["error"]["code"] == "too_few_words"
        # unsealed pictures still pass when the switch is off (today's behaviour)
        assert post(port, "/ocr/v1/chat/completions", ocr_body(b"p"))[0] == 200
    finally:
        httpd.shutdown()
        g.close()
        up.httpd.shutdown()


def test_each_hit_covers_exactly_its_own_words(sealer: OcrSealer) -> None:
    ws = page(
        "Quandong Electrical Pty Ltd",
        "14 Wattlebird Crescent",
        "Maroochydore QLD 4558",
        "Attn: Brindle Ashcombe 0412 778 903",
    )
    by = {h.kind: [ws[i].t for i in h.words] for h in sealer.scan(ws)}
    assert by["CUSTOMER_NAME"] == ["Quandong", "Electrical", "Pty", "Ltd"]
    assert by["ADDRESS"] == ["14", "Wattlebird", "Crescent"]
    assert by["PERSON_NAME"] == ["Brindle", "Ashcombe"]
    assert by["PHONE"] == ["0412", "778", "903"]
    plan, _labels, _ = sealer.plan(ws)
    rows = sorted({round(b["y"], 3) for b in plan})
    assert len(rows) == 3  # customer, street, Attn line: no box spans two lines


def test_check_asks_for_another_round_then_holds(tmp_path: Path, vdict: Path) -> None:
    httpd, g, up, port = start(tmp_path, vdict, "x", seal_rounds=1)
    try:
        sid = post(port, "/ocr/v1/seal", {"words": wjson(page(*PO))})[1]["sealId"]
        left = page("PURCHASE ORDER PO-55210", "[C1] ABN [B1]", "Attn: Brindle Ashcombe", "a b c d e f g h i j")
        st, chk, _ = post(port, "/ocr/v1/seal/check", {"sealId": sid, "words": wjson(left), "imageSha256": "0" * 64})
        assert st == 200 and chk["ok"] is False and chk["retry"] is True
        tags = {b["label"] for b in chk["plan"] if b["label"]}
        assert tags == {"[P1]"}  # the same person keeps the tag it had in the first plan
        assert "Brindle" not in json.dumps(chk)
        st, chk2, _ = post(port, "/ocr/v1/seal/check", {"sealId": sid, "words": wjson(left), "imageSha256": "0" * 64})
        assert chk2["ok"] is False and "retry" not in chk2  # out of rounds: held, the seal is spent
        assert post(port, "/ocr/v1/chat/completions", ocr_body(b"p"), {"x-nexus-seal": sid})[0] == 409
        assert up.bodies == []
    finally:
        httpd.shutdown()
        g.close()
        up.httpd.shutdown()


def test_windows_ocr_reads_of_tags_are_not_leaks(sealer: OcrSealer) -> None:
    # what Windows OCR made of painted tags on the VM smoke picture
    painted = page(
        "PURCHASE ORDER 11 Maroochydore QLD 4558", "Ph (Til [Ell", "Attn: [PII", "Deliver to: [All", "Regards,"
    )
    assert sealer.leaks(painted) == {}
    labels = {"[T1]": ("t", "PHONE", "07 5443 9182"), "[P1]": ("t", "PERSON_NAME", "Brindle Ashcombe")}
    assert unseal_text("Ph (Ti) Attn: [Pi]", labels)[0] == "Ph 07 5443 9182 Attn: Brindle Ashcombe"
