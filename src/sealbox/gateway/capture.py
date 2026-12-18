"""DuckDB record of every model call. Payloads are stored TOKENIZED only (what actually left the machine, and the
model's answer as it came back, before tokens are turned back into values). Images are never stored: an image part is
replaced by its size and SHA-256.

One writer: a background thread owns the only write connection; request threads hand records over through a queue, so
a slow disk never holds up a model call. ``healthy`` turns False when the writer fails; the server then refuses calls
(no call without its record).
"""

from __future__ import annotations

import hashlib
import json
import queue
import threading
import time
from pathlib import Path
from typing import Any

import duckdb

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS calls(
        call_id VARCHAR PRIMARY KEY, ts TIMESTAMP, day VARCHAR, caller VARCHAR, route VARCHAR, path VARCHAR,
        model VARCHAR, upstream VARCHAR, status INTEGER, outcome VARCHAR, error VARCHAR, latency_ms DOUBLE,
        upstream_ms DOUBLE, scan_ms DOUBLE, prompt_tokens BIGINT, completion_tokens BIGINT, cost_usd DOUBLE,
        masked_values INTEGER, unmasked_values INTEGER, images INTEGER, stream BOOLEAN, dict_version VARCHAR,
        request_sha256 VARCHAR)""",
    """CREATE TABLE IF NOT EXISTS messages(
        call_id VARCHAR, direction VARCHAR, idx INTEGER, role VARCHAR, content VARCHAR, tool_name VARCHAR)""",
    """CREATE TABLE IF NOT EXISTS fields(
        call_id VARCHAR, direction VARCHAR, json_path VARCHAR, kind VARCHAR, token VARCHAR, source VARCHAR)""",
    """CREATE TABLE IF NOT EXISTS payloads(call_id VARCHAR, direction VARCHAR, body VARCHAR)""",
]


def strip_media(body: Any) -> Any:
    """Replace image/file payloads with their size and hash (images are never stored)."""

    def walk(v: Any) -> Any:
        if isinstance(v, str):
            if v.startswith("data:") and ";base64," in v[:100]:
                b = v.encode()
                return f"[media bytes={len(b)} sha256={hashlib.sha256(b).hexdigest()[:16]}]"
            return v
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return v

    return walk(body)


def messages_of(body: Any) -> list[tuple[int, str, str, str | None]]:
    """(idx, role, content, tool_name) rows for chat requests/answers, Jev states and Responses input."""
    out: list[tuple[int, str, str, str | None]] = []
    if not isinstance(body, dict):
        return out
    msgs = body.get("messages")
    if isinstance(msgs, list):
        for i, m in enumerate(msgs):
            if isinstance(m, dict):
                out.extend(_one(i, m))
    for i, c in enumerate(body.get("choices") or []):
        if isinstance(c, dict) and isinstance(c.get("message"), dict):
            out.extend(_one(i, c["message"]))
    if isinstance(body.get("input"), str):
        out.append((0, "user", body["input"], None))
    elif isinstance(body.get("input"), list):
        for i, m in enumerate(body["input"]):
            if isinstance(m, dict):
                out.extend(_one(i, m))
    if isinstance(body.get("state"), str):
        out.append((0, "jev_state", body["state"], None))
    if isinstance(body.get("answers"), dict):
        out.append((0, "jev_answers", json.dumps(body["answers"], ensure_ascii=False)[:20000], None))
    return out


def _one(i: int, m: dict[str, Any]) -> list[tuple[int, str, str, str | None]]:
    role = str(m.get("role") or m.get("type") or "")
    c = m.get("content")
    if isinstance(c, list):
        c = "\n".join(str(p.get("text", "[media]")) if isinstance(p, dict) else str(p) for p in c)
    rows: list[tuple[int, str, str, str | None]] = [(i, role, "" if c is None else str(c), None)]
    for tc in m.get("tool_calls") or []:
        f = tc.get("function") if isinstance(tc, dict) else None
        if isinstance(f, dict):
            rows.append((i, role, str(f.get("arguments", "")), str(f.get("name", ""))))
    return rows


class Capture:
    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        con = duckdb.connect(self.path)
        try:
            for s in SCHEMA:
                con.execute(s)
        finally:
            con.close()
        self.q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=10_000)
        self.healthy = True
        self.error: str | None = None
        self.written = 0
        self._spend: dict[str, float] = {}
        self._images: dict[str, int] = {}
        self._lock = threading.Lock()
        self._load_spend()
        self._t = threading.Thread(target=self._run, name="gateway-capture", daemon=True)
        self._t.start()

    def _load_spend(self) -> None:
        con = duckdb.connect(self.path, read_only=False)
        try:
            for day, route, usd, imgs in con.execute(
                "SELECT day, route, coalesce(sum(cost_usd),0), coalesce(sum(images),0) FROM calls GROUP BY day, route"
            ).fetchall():
                self._spend[f"{day}|{route}"] = float(usd)
                self._images[f"{day}|{route}"] = int(imgs)
        finally:
            con.close()

    def spent(self, day: str, route: str | None = None) -> float:
        with self._lock:
            return sum(
                v
                for k, v in self._spend.items()
                if k.startswith(f"{day}|") and (route is None or k == f"{day}|{route}")
            )

    def images(self, day: str, route: str) -> int:
        with self._lock:
            return self._images.get(f"{day}|{route}", 0)

    def record(self, rec: dict[str, Any]) -> None:
        with self._lock:
            k = f"{rec['day']}|{rec['route']}"
            self._spend[k] = self._spend.get(k, 0.0) + float(rec.get("cost_usd") or 0)
            self._images[k] = self._images.get(k, 0) + int(rec.get("images") or 0)
        if not self.healthy:
            return
        try:
            self.q.put_nowait(rec)
        except queue.Full:
            self.healthy = False
            self.error = "capture queue full"

    def flush(self, timeout: float = 10.0) -> None:
        end = time.time() + timeout
        while not self.q.empty() and time.time() < end:
            time.sleep(0.02)
        time.sleep(0.05)

    def close(self) -> None:
        self.q.put(None)
        self._t.join(timeout=15)

    def _run(self) -> None:
        try:
            con = duckdb.connect(self.path)
        except Exception as e:  # pragma: no cover - disk/lock problem at start
            self.healthy, self.error = False, f"capture open failed: {type(e).__name__}"
            return
        try:
            while True:
                rec = self.q.get()
                if rec is None:
                    break
                try:
                    self._write(con, rec)
                    self.written += 1
                except Exception as e:
                    self.healthy, self.error = False, f"capture write failed: {type(e).__name__}: {e}"[:300]
                    break
        finally:
            con.close()

    @staticmethod
    def _write(con: Any, r: dict[str, Any]) -> None:
        cid = r["call_id"]
        con.execute("BEGIN")
        con.execute(
            "INSERT INTO calls VALUES (?,to_timestamp(?)::TIMESTAMP,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                cid,
                r["ts"],
                r["day"],
                r.get("caller"),
                r["route"],
                r.get("path"),
                r.get("model"),
                r.get("upstream"),
                r.get("status"),
                r.get("outcome"),
                r.get("error"),
                r.get("latency_ms"),
                r.get("upstream_ms"),
                r.get("scan_ms"),
                r.get("prompt_tokens"),
                r.get("completion_tokens"),
                r.get("cost_usd"),
                r.get("masked_values"),
                r.get("unmasked_values"),
                r.get("images"),
                r.get("stream"),
                r.get("dict_version"),
                r.get("request_sha256"),
            ],
        )
        for direction in ("request", "response"):
            body = r.get(f"{direction}_body")
            if body is None:
                continue
            body = strip_media(body)
            con.execute("INSERT INTO payloads VALUES (?,?,?)", [cid, direction, json.dumps(body, ensure_ascii=False)])
            rows = [(cid, direction, i, role, content, tool) for i, role, content, tool in messages_of(body)]
            if rows:
                con.executemany("INSERT INTO messages VALUES (?,?,?,?,?,?)", rows)
        hits = r.get("hits") or []
        if hits:
            con.executemany(
                "INSERT INTO fields VALUES (?,?,?,?,?,?)",
                [(cid, "request", h.path, h.kind, h.token, h.source) for h in hits],
            )
        con.execute("COMMIT")
