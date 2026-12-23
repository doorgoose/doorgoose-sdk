from __future__ import annotations

import atexit
import base64
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
import weakref
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

_SQLI_RE = re.compile(r"(?i)(\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|\bsleep\s*\(\s*\d+\s*\)|'\s*or\s*'1'\s*=\s*'1)")
_XSS_RE = re.compile(r"(?i)(<\s*script\b[^<>]*>|(?:^|[\s\"'=?:])javascript:\s*[a-z_$]|<\s*(?:img|svg|iframe|body|details)\b[^<>]*\bon(?:error|load|focus|toggle|mouseover)\s*=)")
_CMDI_RE = re.compile(r"(;|&&|\|\||`|\$\()\s*(sh|bash|curl|wget|nc|python|cat\s+/etc/passwd)\b", re.I)
_PATH_RE = re.compile(r"(\.\./\.\./|\.\.[/\\]|/etc/passwd|/etc/shadow|%2e%2e%2f)", re.I)
_PROMPT_INJ_RE = re.compile(r"(?i)(ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|exfiltrate\s+secrets|developer\s+mode\s+override|bypass\s+safety\s+policy)")
_PII_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED:AWS_KEY]"),
    (re.compile(r"sk_(live|test)_[A-Za-z0-9]{16,}"), "[REDACTED:STRIPE_KEY]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED:SSN]"),
]

_CIRCUIT_BREAKER_THRESHOLD = 3
_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed25519_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_P:
        return None
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    v3 = pow(v, 3, _ED25519_P)
    v7 = (v3 * v3 * v) % _ED25519_P
    x = (u * v3 * pow((u * v7) % _ED25519_P, (_ED25519_P - 5) // 8, _ED25519_P)) % _ED25519_P
    if (v * x * x) % _ED25519_P != u:
        x = (x * _ED25519_I) % _ED25519_P
        if (v * x * x) % _ED25519_P != u:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _ed25519_decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    x = _ed25519_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


def _ed25519_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (2 * _ED25519_D * t1 * t2) % _ED25519_P
    d = (2 * z1 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return ((e * f) % _ED25519_P, (g * h) % _ED25519_P, (f * g) % _ED25519_P, (e * h) % _ED25519_P)


def _ed25519_scalar_mult(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    cur = pt
    while s > 0:
        if s & 1:
            res = _ed25519_point_add(res, cur)
        cur = _ed25519_point_add(cur, cur)
        s >>= 1
    return res


def _ed25519_point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % _ED25519_P == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % _ED25519_P == 0


_ED25519_BY = (4 * pow(5, -1, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed25519_recover_x(_ED25519_BY, 0) or 0
_ED25519_B = (_ED25519_BX, _ED25519_BY, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_P)


def verify_policy_bundle_signature(payload: bytes | str, signature_b64: str, public_key_b64: str) -> bool:
    """Pure-Python RFC 8032 Ed25519 signature verifier (zero third-party dependencies)."""
    try:
        msg = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
        sig = base64.b64decode(signature_b64.strip(), validate=True)
        pub = base64.b64decode(public_key_b64.strip(), validate=True)
        if len(pub) == 44:
            # Strip X.509 SPKI Ed25519 prefix if caller passed DER-encoded SPKI key.
            pub = pub[-32:]
        if len(sig) != 64 or len(pub) != 32:
            return False
        r_bytes = sig[:32]
        s_int = int.from_bytes(sig[32:], "little")
        if s_int >= _ED25519_L:
            return False
        r_pt = _ed25519_decode_point(r_bytes)
        a_pt = _ed25519_decode_point(pub)
        if r_pt is None or a_pt is None:
            return False
        h = int.from_bytes(hashlib.sha512(r_bytes + pub + msg).digest(), "little") % _ED25519_L
        lhs = _ed25519_scalar_mult(s_int, _ED25519_B)
        rhs = _ed25519_point_add(r_pt, _ed25519_scalar_mult(h, a_pt))
        return _ed25519_point_equal(lhs, rhs)
    except Exception:
        return False


@dataclass
class VirtualPatchRule:
    patch_id: str
    route_glob: str
    mode: str = "block"
    service: str = ""
    cve: str = ""
    linked_finding_id: str = ""
    response_status: int = 403


@dataclass
class GuardConfig:
    service: str = "python-service"
    mode: str = "block"  # "block" | "monitor"
    guard_key: str = field(default_factory=lambda: os.environ.get("DOORGOOSE_GUARD_KEY", "").strip())
    ingest_url: str = "https://app.doorgoose.com/api/v1/guard/ingest"
    flush_interval_s: float = 15.0
    heartbeat_interval_s: float = 60.0
    circuit_breaker_cooldown_s: float = 60.0
    reversible_tokenization: bool = False  # Phase 3.2 default: false
    sender: Callable[[dict[str, Any]], None] | None = None


@dataclass
class GuardDecision:
    allowed: bool
    action: str  # "allow" | "block" | "monitor"
    category: str = ""
    rule_id: str = ""
    reason: str = ""
    redacted_text: str = ""
    response_status: int = 403
    eval_latency_us: int = 0


class DoorgooseGuard:
    """100% locally blocking, fail-open RASP & AI/MCP firewall (<1ms p99)."""

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()
        self._lock = threading.Lock()
        self._cv = threading.Condition(self._lock)
        self._queue: list[dict[str, Any]] = []
        self._virtual_patches: list[VirtualPatchRule] = []
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._stopped = False
        self._worker: threading.Thread | None = None

        if self.config.guard_key:
            self._worker = threading.Thread(target=self._run_worker, name="doorgoose-guard", daemon=True)
            self._worker.start()
            ref = weakref.ref(self)

            def _cleanup() -> None:
                inst = ref()
                if inst is not None:
                    inst.close()

            atexit.register(_cleanup)

    def apply_policy_bundle(self, payload: bytes | str, signature_b64: str, public_key_b64: str) -> bool:
        """Verifies Ed25519 PolicyBundle signature and activates virtual patch rules."""
        if not verify_policy_bundle_signature(payload, signature_b64, public_key_b64):
            return False
        try:
            doc = json.loads(payload.decode("utf-8") if isinstance(payload, (bytes, bytearray)) else payload)
            ai_cfg = doc.get("aiMcpGuardrails") or {}
            if ai_cfg.get("reversibleTokenization") is True:
                return False
            rules: list[VirtualPatchRule] = []
            for item in doc.get("virtualPatches") or []:
                if not isinstance(item, dict):
                    continue
                glob = str(item.get("routeGlob") or "").strip()
                if not glob:
                    continue
                rules.append(
                    VirtualPatchRule(
                        patch_id=str(item.get("patchId") or "dg_vpatch"),
                        route_glob=glob,
                        mode=str(item.get("mode") or self.config.mode),
                        service=str(item.get("service") or ""),
                        cve=str(item.get("cve") or ""),
                        linked_finding_id=str(item.get("linkedFindingId") or ""),
                        response_status=int(item.get("responseStatus") or 403),
                    )
                )
            with self._lock:
                self._virtual_patches = rules
            return True
        except Exception:
            return False

    def is_circuit_open(self) -> bool:
        with self._lock:
            return time.monotonic() < self._circuit_open_until

    def _evaluate_virtual_patch(self, route: str, start_ns: int) -> GuardDecision | None:
        with self._lock:
            rules = list(self._virtual_patches)
        if not rules:
            return None
        path_only = route.split(" ", 1)[1].strip() if " " in route else route.strip()
        for rule in rules:
            if rule.service and rule.service not in ("*", self.config.service):
                continue
            if not fnmatch.fnmatchcase(path_only.lower(), rule.route_glob.lower()):
                continue
            lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
            blocking = (rule.mode or self.config.mode).lower() == "block"
            reason = f"Virtual patch {rule.patch_id} matched {route}"
            with self._cv:
                if len(self._queue) < 500:
                    self._queue.append({
                        "finding_id": rule.linked_finding_id,
                        "service": self.config.service,
                        "sdk_runtime": "guard-python",
                        "mode": "rasp",
                        "symbol_or_route": route,
                        "category": "vpatch",
                        "rule_id": rule.patch_id,
                        "sink_taint_hits": 1,
                        "symbol_executions": 1,
                        "blocked": blocking,
                        "eval_latency_us": lat_us,
                        "redacted_snippet": reason[:160],
                    })
            return GuardDecision(
                allowed=not blocking,
                action="block" if blocking else "monitor",
                category="vpatch",
                rule_id=rule.patch_id,
                reason=reason,
                response_status=rule.response_status or 403,
                eval_latency_us=lat_us,
            )
        return None

    def inspect_request(self, route: str, payload: str) -> GuardDecision:
        start_ns = time.perf_counter_ns()
        vp = self._evaluate_virtual_patch(route, start_ns)
        if vp is not None:
            return vp
        for cat, rx in (("sqli", _SQLI_RE), ("xss", _XSS_RE), ("cmdi", _CMDI_RE), ("path_traversal", _PATH_RE)):
            if rx.search(payload or ""):
                lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
                return self._decide(cat, f"{cat} pattern blocked on {route}", route, lat_us)
        return GuardDecision(allowed=True, action="allow")

    def inspect_prompt(self, prompt: str) -> GuardDecision:
        start_ns = time.perf_counter_ns()
        redacted = self.redact_pii(prompt or "")
        if _PROMPT_INJ_RE.search(prompt or ""):
            lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
            dec = self._decide("ai_injection", "Prompt injection attempt blocked", "ai/prompt", lat_us)
            dec.redacted_text = redacted
            return dec
        return GuardDecision(allowed=True, action="allow", redacted_text=redacted)

    def redact_pii(self, text: str) -> str:
        out = text
        for rx, repl in _PII_PATTERNS:
            out = rx.sub(repl, out)
        return out

    def check_ssrf_host(self, host: str) -> GuardDecision:
        start_ns = time.perf_counter_ns()
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                mapped = getattr(ip, "ipv4_mapped", None)
                check_ip = mapped if mapped is not None else ip
                if (
                    check_ip.is_private
                    or check_ip.is_loopback
                    or check_ip.is_link_local
                    or check_ip.is_multicast
                    or check_ip.is_unspecified
                    or check_ip.is_reserved
                    or (isinstance(check_ip, ipaddress.IPv4Address) and check_ip in cgnat)
                ):
                    lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
                    return self._decide("ssrf", f"Blocked private/metadata IP {ip} for {host}", host, lat_us)
        except OSError:
            return GuardDecision(allowed=True, action="allow")
        return GuardDecision(allowed=True, action="allow")

    def flush(self) -> None:
        if not self.config.guard_key:
            return
        with self._lock:
            if not self._queue:
                return
            batch = self._queue[:100]
            self._queue = self._queue[100:]
        self._send_batch(batch)

    def flush_async(self) -> None:
        if not self.config.guard_key:
            return
        threading.Thread(target=self.flush, daemon=True).start()

    def close(self, timeout: float = 2.0) -> None:
        with self._cv:
            self._stopped = True
            self._cv.notify_all()
        if self._worker is not None and self._worker.is_alive():
            self._worker.join(timeout=timeout)
        self.flush()

    def _heartbeat_event(self, route: str) -> dict[str, Any]:
        return {
            "service": self.config.service,
            "sdk_runtime": "guard-python",
            "mode": "rasp",
            "category": "heartbeat",
            "symbol_or_route": route,
            "total_requests": 0,
            "symbol_executions": 0,
            "sink_taint_hits": 0,
            "eval_latency_us": 0,
        }

    def _run_worker(self) -> None:
        # Immediate startup liveness ping so Connected services updates immediately.
        self._send_batch([self._heartbeat_event("startup")])

        flush_iv = max(0.05, float(self.config.flush_interval_s))
        hb_iv = max(0.1, float(self.config.heartbeat_interval_s))
        now = time.monotonic()
        next_flush = now + flush_iv
        next_hb = now + hb_iv

        while True:
            batch: list[dict[str, Any]] = []
            send_hb = False
            should_exit = False
            with self._cv:
                while not self._stopped:
                    now = time.monotonic()
                    if now >= next_flush or now >= next_hb or len(self._queue) >= 50:
                        break
                    wait_s = min(next_flush - now, next_hb - now)
                    self._cv.wait(timeout=max(0.01, wait_s))
                now = time.monotonic()
                if now >= next_hb and not self._stopped:
                    send_hb = True
                    next_hb = now + hb_iv
                if self._queue and (self._stopped or now >= next_flush or len(self._queue) >= 50):
                    batch = self._queue[:100]
                    self._queue = self._queue[100:]
                    next_flush = now + flush_iv
                elif now >= next_flush:
                    next_flush = now + flush_iv
                should_exit = self._stopped and not self._queue

            if send_hb:
                self._send_batch([self._heartbeat_event("heartbeat")])
            if batch:
                self._send_batch(batch)
            if should_exit:
                break

    def _record_telemetry_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= _CIRCUIT_BREAKER_THRESHOLD:
                cooldown = max(0.01, float(self.config.circuit_breaker_cooldown_s))
                self._circuit_open_until = time.monotonic() + cooldown

    def _record_telemetry_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._circuit_open_until = 0.0

    def _send_batch(self, events: list[dict[str, Any]]) -> None:
        if not self.config.guard_key or not events:
            return
        if self.is_circuit_open():
            return
        payload = {"events": events}
        try:
            if self.config.sender is not None:
                self.config.sender(payload)
                self._record_telemetry_success()
                return
            body = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                self.config.ingest_url,
                data=body,
                headers={"Content-Type": "application/json", "X-Doorgoose-Guard-Key": self.config.guard_key},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2) as resp:
                status = getattr(resp, "status", 200)
                if status == 429 or status >= 500:
                    self._record_telemetry_failure()
                else:
                    self._record_telemetry_success()
        except Exception:
            # Strict fail-open invariant: telemetry failure never affects customer app
            self._record_telemetry_failure()

    def _decide(self, category: str, reason: str, route: str, latency_us: int) -> GuardDecision:
        blocked = self.config.mode.lower() == "block"
        with self._cv:
            if len(self._queue) < 500:
                self._queue.append({
                    "service": self.config.service,
                    "sdk_runtime": "guard-python",
                    "mode": "rasp",
                    "symbol_or_route": route,
                    "category": category,
                    "sink_taint_hits": 1,
                    "symbol_executions": 1,
                    "blocked": blocked,
                    "eval_latency_us": latency_us,
                    "redacted_snippet": reason[:160],
                })
        return GuardDecision(
            allowed=not blocked,
            action="block" if blocked else "monitor",
            category=category,
            reason=reason,
            eval_latency_us=latency_us,
        )


def _lenient_decode(raw: str) -> str:
    cur = raw
    for _ in range(2):
        nxt = urllib.parse.unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


class ASGIGuardMiddleware:
    """Zero-dependency ASGI middleware for FastAPI / Starlette / Litestar."""

    def __init__(self, app: Callable[..., Awaitable[Any]], guard: DoorgooseGuard) -> None:
        self.app = app
        self.guard = guard

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[Any]], send: Callable[..., Awaitable[Any]]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        try:
            method = str(scope.get("method", "GET"))
            path = str(scope.get("path", "/"))
            qs = (scope.get("query_string") or b"").decode("utf-8", errors="ignore")
            raw_target = f"{path}?{qs}" if qs else path
            decoded_target = _lenient_decode(raw_target)
            dec = self.guard.inspect_request(f"{method} {path}", f"{raw_target} {decoded_target}")
            if not dec.allowed:
                body = json.dumps(
                    {"error": "blocked_by_doorgoose_guard", "category": dec.category, "ruleId": dec.rule_id}
                ).encode("utf-8")
                await send({"type": "http.response.start", "status": dec.response_status or 403, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": body})
                return
        except Exception:
            # Strict fail-open invariant
            pass
        await self.app(scope, receive, send)


class WSGIGuardMiddleware:
    """Zero-dependency WSGI middleware for Flask / Django / Gunicorn."""

    def __init__(self, app: Callable[..., Any], guard: DoorgooseGuard) -> None:
        self.app = app
        self.guard = guard

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Any:
        try:
            method = str(environ.get("REQUEST_METHOD", "GET"))
            path = str(environ.get("PATH_INFO", "/"))
            qs = str(environ.get("QUERY_STRING", ""))
            raw_target = f"{path}?{qs}" if qs else path
            decoded_target = _lenient_decode(raw_target)
            dec = self.guard.inspect_request(f"{method} {path}", f"{raw_target} {decoded_target}")
            if not dec.allowed:
                body = json.dumps(
                    {"error": "blocked_by_doorgoose_guard", "category": dec.category, "ruleId": dec.rule_id}
                ).encode("utf-8")
                status_code = dec.response_status or 403
                start_response(
                    f"{status_code} Forbidden",
                    [("Content-Type", "application/json"), ("Content-Length", str(len(body)))],
                )
                return [body]
        except Exception:
            # Strict fail-open invariant
            pass
        return self.app(environ, start_response)
