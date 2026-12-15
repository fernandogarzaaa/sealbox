"""Local-only owner API: turn typed tokens back into real values just before display or posting.

* Python: ``detokenize(obj, vault=..., keyfile=...)`` or ``Engine.detokenize_owner(obj)``.
* HTTP: ``POST /v1/detokenize`` on its own port (default 127.0.0.1:8766), separate from the MCP endpoint.
  - binds loopback only (refuses anything else) and rejects non-loopback peers;
  - requires ``Authorization: Bearer <owner key>``; the owner key lives in a chmod-600 file
    (default ``~/.config/sealbox/owner.key``) that only the owner's app reads, never the MCP client/model;
  - rejects browser requests (any ``Origin`` header) and foreign ``Host`` headers (DNS rebinding);
  - is never registered as an MCP tool.
"""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .. import crypto
from ..errors import SealboxError

ENV_OWNER_KEYFILE = "SEALBOX_OWNER_KEYFILE"
LOOPBACK = ("127.0.0.1", "::1", "localhost")
MAX_BODY = 2_000_000


class OwnerAPIError(SealboxError):
    pass


def default_owner_keyfile() -> Path:
    if os.environ.get(ENV_OWNER_KEYFILE):
        return Path(os.environ[ENV_OWNER_KEYFILE])
    return crypto.default_keyfile().parent / "owner.key"


def create_owner_key(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise OwnerAPIError(f"owner key already exists: {path}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=") + "\n")


def load_owner_key(path: Path) -> str:
    if not path.exists():
        raise OwnerAPIError(f"owner key not found: {path} (run `sealbox owner-key init`)")
    if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise OwnerAPIError(f"owner key {path} is readable by group/others; chmod 600 it")
    key = path.read_text().strip()
    if len(key) < 32:
        raise OwnerAPIError("owner key too short")
    return key


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%")[0]).is_loopback
    except ValueError:
        return False


def detokenize(obj: Any, vault: str | Path, keyfile: str | Path | None = None) -> Any:
    """Owner-side Python API: replace typed tokens in ``obj`` (str / list / dict) with the original values."""
    from ..engine import Engine
    from ..vault import Vault

    keys = crypto.LocalKeyProvider(crypto.load_master_key(Path(keyfile) if keyfile else crypto.default_keyfile()))
    engine = Engine(Vault(Path(vault), keys), keys)
    return engine.detokenize_owner(obj, caller="python")


def _handler(engine: Any, owner_key: str, port: int) -> type[BaseHTTPRequestHandler]:
    allowed_hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost", "[::1]")}

    class Handler(BaseHTTPRequestHandler):
        server_version = "sealbox-owner"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:  # no request logging (paths/bodies may carry data)
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _check(self) -> bool:
            if not is_loopback(self.client_address[0]):
                self._send(403, {"status": "error", "error": "loopback clients only"})
                return False
            if self.headers.get("Host", "") not in allowed_hosts:
                self._send(403, {"status": "error", "error": "bad Host header"})
                return False
            if self.headers.get("Origin") is not None:
                self._send(403, {"status": "error", "error": "browser requests are not allowed"})
                return False
            auth = self.headers.get("Authorization", "")
            given = auth[7:].strip() if auth.startswith("Bearer ") else ""
            if not given or not hmac.compare_digest(given.encode(), owner_key.encode()):
                self._send(401, {"status": "error", "error": "missing or wrong owner key"})
                return False
            return True

        def do_GET(self) -> None:
            if self.path == "/v1/health":
                if self._check():
                    self._send(200, {"status": "ok", "service": "sealbox-owner"})
                return
            self._send(404, {"status": "error", "error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/v1/detokenize":
                self._send(404, {"status": "error", "error": "not found"})
                return
            if not self._check():
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n <= 0 or n > MAX_BODY:
                self._send(413 if n > MAX_BODY else 400, {"status": "error", "error": "body must be 1..2000000 bytes"})
                return
            try:
                req = json.loads(self.rfile.read(n))
            except ValueError:
                self._send(400, {"status": "error", "error": "body is not JSON"})
                return
            if not isinstance(req, dict) or not ({"text", "tokens", "value"} & set(req)):
                self._send(400, {"status": "error", "error": "send one of: text, tokens, value"})
                return
            try:
                if "text" in req:
                    if not isinstance(req["text"], str):
                        raise ValueError("text must be a string")
                    out: dict[str, Any] = {"status": "ok", "text": engine.detokenize_owner(req["text"], "http")}
                elif "tokens" in req:
                    toks = req["tokens"]
                    if not isinstance(toks, list) or not all(isinstance(t, str) for t in toks) or len(toks) > 10_000:
                        raise ValueError("tokens must be a list of at most 10000 strings")
                    vals = engine.detokenize_owner(toks, "http")
                    out = {
                        "status": "ok",
                        "values": {t: (v if v != t else None) for t, v in zip(toks, vals, strict=False)},
                    }
                else:
                    out = {"status": "ok", "value": engine.detokenize_owner(req["value"], "http")}
            except ValueError as exc:
                self._send(400, {"status": "error", "error": str(exc)})
                return
            self._send(200, out)

    return Handler


def make_owner_server(engine: Any, host: str, port: int, owner_keyfile: Path) -> ThreadingHTTPServer:
    if not is_loopback(host):
        raise OwnerAPIError(f"the owner API binds loopback only (got {host!r})")
    key = load_owner_key(owner_keyfile)
    engine.nexus_store()  # fail fast if the vault has no NeXus profile
    bind = "127.0.0.1" if host == "localhost" else host
    cls = ThreadingHTTPServer
    if ":" in bind:
        import socket

        class V6(ThreadingHTTPServer):
            address_family = socket.AF_INET6

        cls = V6
    srv = cls((bind, port), _handler(engine, key, port))
    srv.daemon_threads = True
    return srv


def start_owner_api(engine: Any, host: str, port: int, owner_keyfile: Path) -> ThreadingHTTPServer:
    srv = make_owner_server(engine, host, port, owner_keyfile)
    threading.Thread(target=srv.serve_forever, name="sealbox-owner-api", daemon=True).start()
    return srv
