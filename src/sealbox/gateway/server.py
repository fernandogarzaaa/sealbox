"""The gateway HTTP server (loopback only). OpenAI-compatible and Jev-compatible routes:

    POST /v1/chat/completions        -> {openai}/v1/chat/completions   text only (images refused)
    POST /v1/responses               -> {openai}/v1/responses          text only
    POST /v1/embeddings              -> {openai}/v1/embeddings
    POST /ocr/v1/chat/completions    -> {openai}/v1/chat/completions   images allowed (cloud OCR), own daily caps
    POST /jev/v1/systemone           -> {jev}/v1/systemone
    GET  /healthz                    -> counts only, never values or keys

Callers send no key: the gateway adds its own (read from files in the private folder; never logged, never echoed).
``x-nexus-caller`` names the caller in the record (e.g. ``app:e2d``, ``job:intel-refresh``). A ``stream: true`` chat
request is answered upstream in one piece and returned as a single SSE event (tokens must be whole to be turned back).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ..nexus.tokens import TypedTokenizer
from .capture import Capture
from .dictionary import Dictionary
from .scanner import Masker, MaskResult, ScanError

ROUTES: dict[str, tuple[str, str, str]] = {
    "/v1/chat/completions": ("openai", "/v1/chat/completions", "text"),
    "/v1/responses": ("openai", "/v1/responses", "text"),
    "/v1/embeddings": ("openai", "/v1/embeddings", "text"),
    "/ocr/v1/chat/completions": ("openai", "/v1/chat/completions", "ocr"),
    "/jev/v1/systemone": ("jev", "/v1/systemone", "jev"),
}
# USD per 1M tokens (input, output). Unknown models are priced as gpt-4o (the dearest we use), never as free.
PRICES: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-nano": (0.10, 0.40),
    "text-embedding-3-small": (0.02, 0.0),
    "text-embedding-3-large": (0.13, 0.0),
    "jev": (0.042, 0.0),
}
CALLER_RE = re.compile(r"[^a-z0-9._:\-]")


@dataclass
class GatewayConfig:
    port: int = 18790
    host: str = "127.0.0.1"
    openai_base: str = "https://api.openai.com"
    jev_base: str = "https://api.typesafe.ai"
    openai_key_file: str = ""
    jev_key_file: str = ""
    token_key_file: str = ""
    dict_db: str = ""
    capture_db: str = "gateway-calls.duckdb"
    log_file: str = ""
    daily_usd: float = 1.00
    ocr_daily_images: int = 50
    ocr_daily_usd: float = 0.20
    upstream_timeout_s: float = 90.0
    max_body_bytes: int = 4_000_000
    ocr_max_body_bytes: int = 25_000_000
    reload_every_s: float = 60.0
    fuzzy: bool = True
    allow_hosts: list[str] = field(default_factory=lambda: ["api.openai.com", "api.typesafe.ai"])

    @classmethod
    def load(cls, path: Path) -> GatewayConfig:
        raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__}
        return cls(**known)


def business_day(ts: float | None = None) -> str:
    """Brisbane day (UTC+10, no daylight saving), the same day boundary the NeXus caps use."""
    return time.strftime("%Y-%m-%d", time.gmtime((time.time() if ts is None else ts) + 10 * 3600))


def cost_usd(model: str, usage: dict[str, Any] | None, route: str) -> float:
    if not isinstance(usage, dict):
        return 0.0
    if route == "jev":
        p_in, p_out = PRICES["jev"]
    else:
        m = str(model or "")
        key = next((k for k in sorted(PRICES, key=len, reverse=True) if m.startswith(k)), None)
        p_in, p_out = PRICES[key] if key else PRICES["gpt-4o"]
    tin = usage.get("prompt_tokens", usage.get("input_tokens", 0)) or 0
    tout = usage.get("completion_tokens", usage.get("output_tokens", 0)) or 0
    return round((float(tin) * p_in + float(tout) * p_out) / 1e6, 8)


def read_secret(path: str) -> str:
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8-sig").strip()
    except OSError:
        return ""


def load_token_key(path: str) -> bytes:
    if not path:
        raise RuntimeError("token_key_file is required")
    p = Path(path)
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(secrets.token_hex(32), encoding="utf-8")
    k = bytes.fromhex(p.read_text(encoding="utf-8").strip())
    if len(k) < 32:
        raise RuntimeError("token key too short")
    return k


class Gateway:
    def __init__(self, cfg: GatewayConfig) -> None:
        self.cfg = cfg
        for base in (cfg.openai_base, cfg.jev_base):
            if not base.startswith(("https://", "http://127.0.0.1", "http://localhost")):
                raise RuntimeError("upstream must be https (or a loopback test server)")
            host = re.sub(r"^[a-z]+://", "", base).split("/")[0].split(":")[0].lower()
            if host not in cfg.allow_hosts and host not in ("127.0.0.1", "localhost"):
                raise RuntimeError(f"upstream host not allowed: {host}")
        self.tok = TypedTokenizer(load_token_key(cfg.token_key_file), hex_chars=10)
        self._dict_mtime = 0.0
        self.dict_error: str | None = None
        self.masker = Masker(self._load_dict())
        self.capture = Capture(cfg.capture_db)
        self._stop = threading.Event()
        self._log_lock = threading.Lock()
        if cfg.dict_db and cfg.reload_every_s > 0:
            threading.Thread(target=self._reloader, name="gateway-dict-reload", daemon=True).start()

    # ------------------------------------------------------------------ dictionary
    def _load_dict(self) -> Dictionary:
        p = Path(self.cfg.dict_db) if self.cfg.dict_db else None
        if p is not None and not p.exists():
            raise RuntimeError("dictionary file missing; build it first (sealbox-gateway build-dict)")
        self._dict_mtime = p.stat().st_mtime if p else 0.0
        return Dictionary.load(p, self.tok, fuzzy=self.cfg.fuzzy)

    def _reloader(self) -> None:
        while not self._stop.wait(self.cfg.reload_every_s):
            try:
                p = Path(self.cfg.dict_db)
                if p.exists() and p.stat().st_mtime > self._dict_mtime:
                    self.masker = Masker(self._load_dict())  # atomic swap; old one keeps serving until then
                    self.dict_error = None
                    self.log(f"dictionary reloaded version={self.masker.d.version}")
            except Exception as e:  # keep the last good dictionary
                self.dict_error = f"reload failed: {type(e).__name__}"
                self.log(self.dict_error)

    def log(self, line: str) -> None:
        if not self.cfg.log_file:
            return
        with self._log_lock, open(self.cfg.log_file, "a", encoding="utf-8") as fh:
            fh.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + line + "\n")

    def health(self) -> dict[str, Any]:
        day = business_day()
        return {
            "ok": self.capture.healthy and self.dict_error is None,
            "dictionary": {**self.masker.d.stats, "error": self.dict_error},
            "capture": {"healthy": self.capture.healthy, "error": self.capture.error, "written": self.capture.written},
            "spend_today_usd": round(self.capture.spent(day), 6),
            "cap_usd": self.cfg.daily_usd,
            "ocr_images_today": self.capture.images(day, "ocr"),
            "keys": {
                "openai": bool(read_secret(self.cfg.openai_key_file)),
                "jev": bool(read_secret(self.cfg.jev_key_file)),
            },
        }

    # ------------------------------------------------------------------ one call
    def handle(self, path: str, raw: bytes, caller: str) -> tuple[int, dict[str, str], bytes]:
        t0 = time.time()
        route_def = ROUTES.get(path)
        caller = CALLER_RE.sub("", (caller or "unknown").lower())[:64] or "unknown"
        rec: dict[str, Any] = {
            "call_id": uuid.uuid4().hex,
            "ts": t0,
            "day": business_day(t0),
            "caller": caller,
            "path": path,
            "route": route_def[2] if route_def else "none",
            "images": 0,
            "dict_version": self.masker.d.version,
        }

        def done(
            status: int,
            outcome: str,
            payload: Any,
            error: str | None = None,
            headers: dict[str, str] | None = None,
            body_bytes: bytes | None = None,
        ) -> tuple[int, dict[str, str], bytes]:
            rec.update(status=status, outcome=outcome, error=error, latency_ms=round((time.time() - t0) * 1000, 1))
            self.capture.record(rec)
            self.log(
                f"{rec['call_id'][:12]} {caller} {path} {status} {outcome} masked={rec.get('masked_values', 0)} "
                f"cost={rec.get('cost_usd', 0)}"
            )
            if body_bytes is not None:
                return status, headers or {"content-type": "application/json"}, body_bytes
            return status, {"content-type": "application/json"}, json.dumps(payload, ensure_ascii=False).encode()

        def refuse(status: int, outcome: str, msg: str) -> tuple[int, dict[str, str], bytes]:
            return done(status, outcome, {"error": {"message": msg, "type": "nexus_gateway", "code": outcome}}, msg)

        if route_def is None:
            return refuse(
                404,
                "no_route",
                "Unknown route. Use /v1/chat/completions, /v1/responses, /v1/embeddings, "
                "/ocr/v1/chat/completions or /jev/v1/systemone.",
            )
        upstream_name, upstream_path, route = route_def
        if not self.capture.healthy:
            return refuse(503, "capture_down", "The call record could not be written, so nothing is sent.")
        limit = self.cfg.ocr_max_body_bytes if route == "ocr" else self.cfg.max_body_bytes
        if len(raw) > limit:
            return refuse(413, "too_large", "Request too large.")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return refuse(400, "bad_json", "Body must be JSON.")
        rec["model"] = str(body.get("model", "")) if isinstance(body, dict) else ""
        day = rec["day"]
        if self.capture.spent(day) >= self.cfg.daily_usd:
            return refuse(
                429,
                "daily_cap",
                f"Today's model budget (${self.cfg.daily_usd:.2f}) is used up; a person decides until tomorrow.",
            )
        if route == "ocr" and self.capture.spent(day, "ocr") >= self.cfg.ocr_daily_usd:
            return refuse(429, "ocr_daily_cap", "Today's picture-reading budget is used up.")

        # ---- scan (fail closed only when the scan itself fails)
        ts = time.time()
        try:
            res: MaskResult = self.masker.mask_json(body)
        except ScanError as e:
            rec["scan_ms"] = round((time.time() - ts) * 1000, 1)
            return refuse(503, "scan_error", f"The privacy scan failed ({e}); nothing was sent.")
        rec.update(
            scan_ms=round((time.time() - ts) * 1000, 1), masked_values=res.masked, hits=res.hits, images=res.media
        )
        if res.media and route != "ocr":
            return refuse(
                400, "media_refused", "Pictures and files can't be masked, so they go only through the OCR route."
            )
        if route == "ocr" and res.media:
            if self.capture.images(day, "ocr") + res.media > self.cfg.ocr_daily_images:
                return refuse(429, "ocr_image_cap", "Today's picture limit is reached.")
            self.log(
                f"{rec['call_id'][:12]} OCR route: {res.media} picture(s) sent unmasked by design (cloud OCR fallback)"
            )
        out_body = res.body
        want_stream = isinstance(out_body, dict) and bool(out_body.get("stream")) and route in ("text", "ocr")
        if want_stream:
            out_body = {k: v for k, v in out_body.items() if k not in ("stream", "stream_options")}
        rec["request_body"] = out_body
        data = json.dumps(out_body, ensure_ascii=False).encode()
        rec["request_sha256"] = hashlib.sha256(data).hexdigest()

        # ---- forward
        base = self.cfg.openai_base if upstream_name == "openai" else self.cfg.jev_base
        key = read_secret(self.cfg.openai_key_file if upstream_name == "openai" else self.cfg.jev_key_file)
        if not key:
            return refuse(503, "no_key", f"The gateway has no {upstream_name} key set up.")
        rec["upstream"] = re.sub(r"^[a-z]+://", "", base).split("/")[0]
        req = urllib.request.Request(  # noqa: S310 - https allow-listed hosts (or a loopback test server)
            base.rstrip("/") + upstream_path,
            data=data,
            method="POST",
            headers={"content-type": "application/json", "authorization": f"Bearer {key}"},
        )
        del key
        tu = time.time()
        try:
            with _NO_REDIRECT.open(req, timeout=self.cfg.upstream_timeout_s) as r:
                status, rbytes = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, rbytes = e.code, e.read()
        except Exception as e:
            rec["upstream_ms"] = round((time.time() - tu) * 1000, 1)
            return refuse(502, "upstream_unreachable", f"{upstream_name} could not be reached ({type(e).__name__}).")
        rec["upstream_ms"] = round((time.time() - tu) * 1000, 1)
        try:
            answer = json.loads(rbytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            rec["response_body"] = {"non_json_bytes": len(rbytes)}
            return done(
                502 if status < 400 else status,
                "upstream_bad_json",
                {"error": {"message": f"{upstream_name} answered something that is not JSON (HTTP {status})."}},
            )
        rec["response_body"] = answer  # tokenized: exactly what the model saw/answered
        usage = answer.get("usage") if isinstance(answer, dict) else None
        if isinstance(usage, dict):
            rec["prompt_tokens"] = usage.get("prompt_tokens", usage.get("input_tokens"))
            rec["completion_tokens"] = usage.get("completion_tokens", usage.get("output_tokens"))
        rec["cost_usd"] = cost_usd(
            str(answer.get("model") or rec["model"]) if isinstance(answer, dict) else rec["model"], usage, route
        )
        clear, n = Masker.unmask_json(answer, res.reverse)
        rec["unmasked_values"] = n
        if status >= 400:
            return done(status, "upstream_error", clear)
        if want_stream:
            return done(
                status, "forwarded", None, headers={"content-type": "text/event-stream"}, body_bytes=_sse(clear)
            )
        return done(status, "forwarded", clear)

    def close(self) -> None:
        self._stop.set()
        self.capture.flush()
        self.capture.close()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:  # never follow a redirect off the allowed host
        return None


_NO_REDIRECT = urllib.request.build_opener(_NoRedirect)


def _sse(answer: dict[str, Any]) -> bytes:
    """One chat.completion.chunk carrying the whole answer, then [DONE]."""
    choices: list[dict[str, Any]] = []
    chunk: dict[str, Any] = {
        "id": answer.get("id"),
        "object": "chat.completion.chunk",
        "created": answer.get("created"),
        "model": answer.get("model"),
        "choices": choices,
    }
    for c in answer.get("choices") or []:
        m = c.get("message") or {}
        delta = {k: v for k, v in m.items() if k in ("role", "content", "tool_calls", "refusal")}
        for i, tc in enumerate(delta.get("tool_calls") or []):
            tc.setdefault("index", i)
        choices.append({"index": c.get("index", 0), "delta": delta, "finish_reason": c.get("finish_reason")})
    if answer.get("usage"):
        chunk["usage"] = answer["usage"]
    return f"data: {json.dumps(chunk, ensure_ascii=False)}\n\ndata: [DONE]\n\n".encode()


def make_handler(gw: Gateway) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "nexus-gateway/1"
        protocol_version = "HTTP/1.1"

        def log_message(self, *a: Any) -> None:  # no request lines with paths/queries in stderr
            return

        def _send(self, status: int, headers: dict[str, str], body: bytes) -> None:
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.client_address[0] not in ("127.0.0.1", "::1"):
                return self._send(403, {}, b"")
            if self.path.split("?")[0] == "/healthz":
                return self._send(200, {"content-type": "application/json"}, json.dumps(gw.health()).encode())
            self._send(404, {"content-type": "application/json"}, b'{"error":{"message":"not found"}}')

        def do_POST(self) -> None:
            if self.client_address[0] not in ("127.0.0.1", "::1"):
                return self._send(403, {}, b"")
            n = int(self.headers.get("content-length") or 0)
            if n > gw.cfg.ocr_max_body_bytes:
                return self._send(413, {"content-type": "application/json"}, b'{"error":{"message":"too large"}}')
            raw = self.rfile.read(n) if n else b""
            try:
                status, headers, body = gw.handle(self.path.split("?")[0], raw, self.headers.get("x-nexus-caller", ""))
            except Exception as e:  # never crash the server; never echo payloads
                status, headers = 500, {"content-type": "application/json"}
                body = json.dumps({"error": {"message": f"gateway error ({type(e).__name__})"}}).encode()
            self._send(status, headers, body)

    return Handler


def serve(cfg: GatewayConfig, ready: threading.Event | None = None) -> tuple[ThreadingHTTPServer, Gateway]:
    if cfg.host not in ("127.0.0.1", "::1", "localhost"):
        raise RuntimeError("the gateway listens on loopback only")
    gw = Gateway(cfg)
    httpd = ThreadingHTTPServer((cfg.host, cfg.port), make_handler(gw))
    httpd.daemon_threads = True
    if ready:
        ready.set()
    return httpd, gw


def env_or(name: str, default: str) -> str:
    return os.environ.get(name, default)
