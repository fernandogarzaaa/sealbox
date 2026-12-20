"""The gateway HTTP server (loopback only). OpenAI-compatible and Jev-compatible routes:

    POST /v1/chat/completions        -> {openai}/v1/chat/completions   text only (images refused)
    POST /v1/responses               -> {openai}/v1/responses          text only
    POST /v1/embeddings              -> {openai}/v1/embeddings
    POST /ocr/v1/chat/completions    -> {openai}/v1/chat/completions   images allowed (cloud OCR), own daily caps
    POST /jev/v1/systemone           -> {jev}/v1/systemone
    POST /ocr/v1/seal                -> sealbox vision: word boxes in, paint plan (boxes + placeholder tags) out
    POST /ocr/v1/seal/check          -> the painted picture's re-read: verified (by SHA-256) only with 0 values left
    GET  /healthz                    -> counts only, never values or keys
    GET  /audit/summary?day=         -> calls, cost, masked values by route/caller/outcome (counts only)
    GET  /audit/leak-check?day=      -> the independent leak checker over that day's stored outbound payloads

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

from ..nexus.tokens import TYPED_TOKEN_RE, TypedTokenizer
from .capture import Capture
from .dictionary import Dictionary
from .leakcheck import LeakChecker
from .scanner import Hit, Masker, MaskResult, ScanError
from .vision import OcrSealer, SealRegistry, image_sha, parse_words, unseal_text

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
# USD per 1M cached input tokens (OpenAI prompt caching; usage.prompt_tokens_details.cached_tokens). Models not listed
# here are priced at the full input rate for every token.
CACHED_INPUT_PRICES: dict[str, float] = {
    "gpt-4o-mini": 0.075,
    "gpt-4o": 1.25,
    "gpt-4.1-mini": 0.10,
    "gpt-4.1": 0.50,
    "gpt-4.1-nano": 0.025,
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
    # sealbox vision (cloud OCR): with ocr_require_seal, a picture goes out on the OCR route only when it was sealed
    # and its painted re-read was checked (x-nexus-seal); without it, unsealed pictures still pass as before.
    ocr_require_seal: bool = False
    seal_ttl_s: float = 900.0
    seal_min_words: int = 12
    seal_rounds: int = 2  # extra paint rounds a check may ask for before the picture is held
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
        p_cached = CACHED_INPUT_PRICES.get(key or "", p_in)
    tin = float(usage.get("prompt_tokens", usage.get("input_tokens", 0)) or 0)
    tout = float(usage.get("completion_tokens", usage.get("output_tokens", 0)) or 0)
    cached = 0.0
    if route != "jev":
        details = usage.get("prompt_tokens_details") or usage.get("input_tokens_details") or {}
        try:
            cached = float(details.get("cached_tokens", 0) or 0) if isinstance(details, dict) else 0.0
        except (TypeError, ValueError):
            cached = 0.0
        cached = min(max(cached, 0.0), tin)
        return round(((tin - cached) * p_in + cached * p_cached + tout * p_out) / 1e6, 8)
    return round((tin * p_in + tout * p_out) / 1e6, 8)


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
        self.lock2: LeakChecker | None = None
        self.masker = Masker(self._load_dict())
        self.capture = Capture(cfg.capture_db)
        self.seals = SealRegistry(cfg.seal_ttl_s)
        self._sealer: OcrSealer | None = None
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
        d = Dictionary.load(p, self.tok, fuzzy=self.cfg.fuzzy)
        # second lock: the independent checker re-reads every outbound string; anything it still finds is masked too
        self.lock2 = LeakChecker(p) if p is not None else None
        return d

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
    def sealer(self) -> OcrSealer:
        m = self.masker
        if self._sealer is None or self._sealer.masker is not m:  # rebuilt after a dictionary reload
            self._sealer = OcrSealer(m.d, m)
        return self._sealer

    def seal(self, path: str, raw: bytes, caller: str) -> tuple[int, dict[str, str], bytes]:
        """/ocr/v1/seal and /ocr/v1/seal/check. Counts only in the log; the plan holds boxes and tags, never text."""
        js = {"content-type": "application/json"}

        def out(status: int, obj: Any) -> tuple[int, dict[str, str], bytes]:
            return status, js, json.dumps(obj).encode()

        if len(raw) > self.cfg.max_body_bytes:
            return out(413, {"error": {"message": "Request too large.", "code": "too_large"}})
        try:
            body = json.loads(raw.decode("utf-8"))
            ws = parse_words(body.get("words"))
        except (ValueError, UnicodeDecodeError, AttributeError, TypeError) as e:
            return out(400, {"error": {"message": f"bad seal request ({type(e).__name__})", "code": "bad_request"}})
        n_words = sum(1 for w in ws if w.t.strip())
        try:
            if path == "/ocr/v1/seal":
                if n_words < self.cfg.seal_min_words:
                    self.log(f"seal refused {caller} words={n_words}")
                    return out(
                        422,
                        {
                            "error": {
                                "message": "Too little was read on this machine to seal the picture, "
                                "so it is not sent.",
                                "code": "too_few_words",
                            }
                        },
                    )
                plan, labels, kinds = self.sealer().plan(ws)
                s = self.seals.open(labels, plan)
                self.log(
                    f"seal {s.seal_id[:8]} {caller} words={n_words} boxes={len(plan)} tags={len(labels)} kinds={kinds}"
                )
                return out(
                    200, {"sealId": s.seal_id, "plan": plan, "tags": len(labels), "kinds": kinds, "words": n_words}
                )
            sid = str(body.get("sealId", ""))
            sha = str(body.get("imageSha256", "")).lower()
            s = self.seals.get(sid)
            if s is None:
                return out(404, {"ok": False, "error": {"message": "Unknown or expired seal.", "code": "seal_unknown"}})
            leaks = self.sealer().leaks(ws)
            if leaks and n_words >= min(self.cfg.seal_min_words, 3) and s.rounds < self.cfg.seal_rounds:
                # another round: boxes for what the re-read still shows (same tags for the same values)
                extra, labels, _k = self.sealer().plan(ws, existing=s.labels, skip_tags=True)
                if extra:
                    s.labels.update(labels)
                    s.rounds += 1
                    self.log(f"seal {sid[:8]} check round {s.rounds}: {len(extra)} more box(es) leaks={leaks}")
                    return out(200, {"ok": False, "retry": True, "plan": extra, "leaks": leaks, "words": n_words})
            if leaks or n_words < min(self.cfg.seal_min_words, 3):
                self.seals.take(sid)  # spent: nothing goes out for this picture
                self.log(f"seal {sid[:8]} check FAILED leaks={leaks} words={n_words}")
                return out(200, {"ok": False, "leaks": leaks, "words": n_words})
            if not self.seals.verify(sid, sha):
                return out(
                    400,
                    {
                        "ok": False,
                        "error": {"message": "imageSha256 must be the painted picture's SHA-256.", "code": "bad_sha"},
                    },
                )
            self.log(f"seal {sid[:8]} check ok words={n_words}")
            return out(200, {"ok": True, "leaks": {}, "words": n_words})
        except Exception as e:  # fail closed, never echo values
            return out(
                503,
                {"error": {"message": f"sealing failed ({type(e).__name__}); nothing is sent", "code": "seal_error"}},
            )

    def handle(self, path: str, raw: bytes, caller: str, seal: str = "") -> tuple[int, dict[str, str], bytes]:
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
        try:
            n2 = self.second_lock(res)
        except Exception as e:
            rec["scan_ms"] = round((time.time() - ts) * 1000, 1)
            return refuse(503, "scan_error", f"The privacy re-check failed ({type(e).__name__}); nothing was sent.")
        if n2:
            self.log(f"{rec['call_id'][:12]} second lock masked {n2} value(s) the first scan missed")
        rec.update(
            scan_ms=round((time.time() - ts) * 1000, 1),
            masked_values=res.masked,
            hits=res.hits,
            images=res.media,
            second_lock_hits=n2,
        )
        if res.media and route != "ocr":
            return refuse(
                400, "media_refused", "Pictures and files can't be masked, so they go only through the OCR route."
            )
        sealed = None
        if route == "ocr" and res.media:
            if self.capture.images(day, "ocr") + res.media > self.cfg.ocr_daily_images:
                return refuse(429, "ocr_image_cap", "Today's picture limit is reached.")
            if seal:
                sealed = self.seals.take(seal)
                if sealed is None:
                    return refuse(
                        409,
                        "seal_invalid",
                        "The picture's seal is unknown, unchecked, used or expired; nothing was sent.",
                    )
                shas = _image_shas(body)
                if not shas or any(x != sealed.image_sha for x in shas):
                    return refuse(
                        409,
                        "seal_mismatch",
                        "The picture is not the one that was sealed and checked; nothing was sent.",
                    )
                rec["sealed_tags"] = len(sealed.labels)
                self.log(f"{rec['call_id'][:12]} OCR route: {res.media} sealed picture(s), {len(sealed.labels)} tag(s)")
            elif self.cfg.ocr_require_seal:
                return refuse(428, "seal_required", "Pictures go out only sealed (sealbox vision); nothing was sent.")
            else:
                self.log(
                    f"{rec['call_id'][:12]} OCR route: {res.media} picture(s) sent unmasked by design "
                    "(cloud OCR fallback)"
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
        if sealed is not None and isinstance(clear, dict):
            back = 0
            for c in clear.get("choices") or []:
                m = c.get("message") if isinstance(c, dict) else None
                if isinstance(m, dict) and isinstance(m.get("content"), str):
                    m["content"], k, _missing = unseal_text(m["content"], sealed.labels)
                    back += k
            rec["unsealed_tags"] = back
            clear["nexus_seal"] = {"tags": len(sealed.labels), "restored": back}
        if status >= 400:
            return done(status, "upstream_error", clear)
        if want_stream:
            return done(
                status, "forwarded", None, headers={"content-type": "text/event-stream"}, body_bytes=_sse(clear)
            )
        return done(status, "forwarded", clear)

    def second_lock(self, res: MaskResult) -> int:
        """Re-check every outbound string with the independent leak checker; mask whatever it still finds."""
        lc = self.lock2
        if lc is None:
            return 0
        n = 0

        def fix(s: str, path: str) -> str:
            nonlocal n
            hits = lc.raw_hits(s)
            for kind, words_ in hits:
                rx = re.compile(
                    r"(?<![A-Za-z0-9])" + r"[^A-Za-z0-9]+".join(map(re.escape, words_.split())) + r"(?![A-Za-z0-9])",
                    re.I,
                )
                spans = [m.span() for m in TYPED_TOKEN_RE.finditer(s)]
                for m in reversed(list(rx.finditer(s))):
                    if any(a < m.end() and m.start() < b for a, b in spans):
                        continue
                    t = self.masker.d.token_for(kind, words_)
                    res.reverse.setdefault(t, m.group(0))
                    res.hits.append(Hit(path, kind, t, "second_lock"))
                    s = s[: m.start()] + t + s[m.end() :]
                    n += 1
            return s

        def walk(v: Any, path: str, key: str) -> Any:
            if isinstance(v, str):
                if key == "arguments":
                    try:
                        parsed = json.loads(v)
                    except (ValueError, TypeError):
                        return fix(v, path)
                    w = walk(parsed, path, "args")
                    return v if w == parsed else json.dumps(w, ensure_ascii=False)
                if v.startswith("data:") and ";base64," in v[:100]:
                    return v
                return fix(v, path)
            if isinstance(v, list):
                return [walk(x, f"{path}[{i}]", key) for i, x in enumerate(v)]
            if isinstance(v, dict):
                out: dict[str, Any] = {}
                for k, x in v.items():
                    if k in ("model", "role", "type", "tool_call_id", "id", "response_format", "name"):
                        out[k] = x
                        continue
                    nk = fix(k, f"{path}.<key>") if key in ("criteria", "options", "probabilities") else k
                    out[nk] = walk(x, f"{path}.{k}", k)
                return out
            return v

        res.body = walk(res.body, "", "")
        return n

    def audit_summary(self, day: str) -> dict[str, Any]:
        rows = self.capture.query(
            "SELECT route, caller, outcome, count(*), round(coalesce(sum(cost_usd),0),6), "
            "coalesce(sum(masked_values),0), "
            "coalesce(sum(second_lock_hits),0), round(median(latency_ms),1), round(median(scan_ms),2) "
            "FROM calls WHERE day = ? GROUP BY ALL ORDER BY ALL",
            [day],
        )
        cols = [
            "route",
            "caller",
            "outcome",
            "calls",
            "cost_usd",
            "masked",
            "second_lock",
            "latency_ms_median",
            "scan_ms_median",
        ]
        kinds = dict(
            self.capture.query(
                "SELECT f.kind, count(*) FROM fields f JOIN calls c USING (call_id) "
                "WHERE c.day = ? GROUP BY 1 ORDER BY 2 DESC",
                [day],
            )
        )
        return {"day": day, "rows": [dict(zip(cols, r, strict=True)) for r in rows], "masked_by_kind": kinds}

    def audit_leak_check(self, day: str) -> dict[str, Any]:
        if self.lock2 is None:
            return {"day": day, "error": "no dictionary"}
        bodies = [
            r[0]
            for r in self.capture.query(
                "SELECT p.body FROM payloads p JOIN calls c USING (call_id) WHERE p.direction='request' AND c.day = ?",
                [day],
            )
        ]
        rep = self.lock2.check(bodies)
        return {
            "day": day,
            "bodies": rep.bodies,
            "values_checked": rep.values_checked,
            "leaks": dict(rep.leaks),
            "total": rep.total,
            "excluded": rep.excluded,
        }

    def close(self) -> None:
        self._stop.set()
        self.capture.flush()
        self.capture.close()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:  # never follow a redirect off the allowed host
        return None


_NO_REDIRECT = urllib.request.build_opener(_NoRedirect)


def _image_shas(body: Any) -> list[str]:
    """SHA-256 of every inline picture in a chat body (data: URLs)."""
    out: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                if k == "url" and isinstance(x, str) and x.startswith("data:"):
                    out.append(image_sha(x))
                else:
                    walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)

    walk(body)
    return out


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
            path, _, qs = self.path.partition("?")
            if path == "/healthz":
                return self._send(200, {"content-type": "application/json"}, json.dumps(gw.health()).encode())
            if path in ("/audit/summary", "/audit/leak-check"):
                m = re.search(r"(?:^|&)day=(\d{4}-\d{2}-\d{2})(?:&|$)", qs)
                day = m.group(1) if m else business_day()
                fn = gw.audit_summary if path == "/audit/summary" else gw.audit_leak_check
                try:
                    body = json.dumps(fn(day)).encode()
                except Exception as e:
                    return self._send(
                        500, {"content-type": "application/json"}, json.dumps({"error": type(e).__name__}).encode()
                    )
                return self._send(200, {"content-type": "application/json"}, body)
            self._send(404, {"content-type": "application/json"}, b'{"error":{"message":"not found"}}')

        def do_POST(self) -> None:
            if self.client_address[0] not in ("127.0.0.1", "::1"):
                return self._send(403, {}, b"")
            n = int(self.headers.get("content-length") or 0)
            if n > gw.cfg.ocr_max_body_bytes:
                return self._send(413, {"content-type": "application/json"}, b'{"error":{"message":"too large"}}')
            raw = self.rfile.read(n) if n else b""
            try:
                path = self.path.split("?")[0]
                if path in ("/ocr/v1/seal", "/ocr/v1/seal/check"):
                    status, headers, body = gw.seal(path, raw, self.headers.get("x-nexus-caller", ""))
                else:
                    status, headers, body = gw.handle(
                        path, raw, self.headers.get("x-nexus-caller", ""), self.headers.get("x-nexus-seal", "")
                    )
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
