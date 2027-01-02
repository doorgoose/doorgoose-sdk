from __future__ import annotations

import atexit
import base64
import hashlib
import ipaddress
import json
import logging
import os
import random
import re
import socket
import threading
import time
import urllib.error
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

_DEFAULT_INGEST_URL = "https://app.doorgoose.com/api/v1/guard/ingest"
_CIRCUIT_BREAKER_THRESHOLD = 3
_DEFAULT_BUNDLE_INTERVAL_S = 60.0
_DEFAULT_BUNDLE_TIMEOUT_S = 5.0
_DEFAULT_BUNDLE_JITTER_S = 5.0
_MAX_RULE_PATTERN_LENGTH = 128
_MAX_RULE_PATH_LENGTH = 200
_MAX_RULE_WILDCARDS = 4
_DEFAULT_MAX_INSPECT_BYTES = 16384
_MAX_BODY_CONTENT_LENGTH = 65536
_MAX_BUNDLE_RESPONSE_BYTES = 4 * 1024 * 1024
_UNSAFE_WILDCARD_CHARS = set("(){}[\\]+?|^$")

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
    mode: str = "monitor"
    service: str = ""
    cve: str = ""
    linked_finding_id: str = ""
    response_status: int = 403
    method: str = ""
    target: str | None = None
    pattern: str = ""


def _is_safe_wildcard_value(value: str, max_len: int) -> bool:
    if len(value) > max_len or "**" in value:
        return False
    wildcards = 0
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            return False
        if ch == "*":
            wildcards += 1
            if wildcards > _MAX_RULE_WILDCARDS:
                return False
        elif ch in _UNSAFE_WILDCARD_CHARS:
            return False
    return True


def _match_safe_wildcard(pattern: str, text_in: str, anchored: bool) -> bool:
    pat = pattern.strip().lower()
    if not pat:
        return True
    max_len = _MAX_RULE_PATH_LENGTH if anchored else _MAX_RULE_PATTERN_LENGTH
    if not _is_safe_wildcard_value(pat, max_len):
        return False
    text = text_in.lower()
    parts = pat.split("*")
    if len(parts) == 1:
        return text == pat if anchored else (pat in text)
    pos = 0
    last = len(parts) - 1
    for i, part in enumerate(parts):
        if not part:
            continue
        if anchored and i == 0:
            if not text.startswith(part):
                return False
            pos = len(part)
        elif anchored and i == last:
            return len(text) >= pos + len(part) and text.endswith(part)
        else:
            idx = text.find(part, pos)
            if idx < 0:
                return False
            pos = idx + len(part)
    return True


def _match_route_glob(glob: str, path: str) -> bool:
    clean_glob = glob.strip()
    if not clean_glob:
        return False
    path_only = path.strip()
    if " " in path_only:
        path_only = path_only.split(" ", 1)[1].strip()
    if "?" in path_only:
        path_only = path_only.split("?", 1)[0]
    return _match_safe_wildcard(clean_glob, path_only, True)


def _bundle_url_from_ingest(ingest_url: str) -> str:
    clean = (ingest_url or _DEFAULT_INGEST_URL).strip().rstrip("/")
    if not clean:
        clean = _DEFAULT_INGEST_URL
    if clean.endswith("/api/v1/guard/ingest"):
        return clean[: -len("/api/v1/guard/ingest")] + "/api/v1/guard/bundle"
    if clean.endswith("/api/v1/guard/bundle"):
        return clean
    return clean + "/api/v1/guard/bundle"


def _is_inspectable_body_content_type(ct: str) -> bool:
    lower = (ct or "").lower()
    return (
        "application/json" in lower
        or "application/x-www-form-urlencoded" in lower
        or "text/plain" in lower
    )


@dataclass
class GuardConfig:
    service: str = "python-service"
    mode: str = "block"  # "block" | "monitor"
    guard_key: str = field(default_factory=lambda: os.environ.get("DOORGOOSE_GUARD_KEY", "").strip())
    public_key: str = field(default_factory=lambda: os.environ.get("DOORGOOSE_GUARD_PUBLIC_KEY", "").strip())
    workspace_id: str = ""  # optional; when set, a signed rule set for another workspace is refused
    ingest_url: str = _DEFAULT_INGEST_URL
    flush_interval_s: float = 15.0
    heartbeat_interval_s: float = 60.0
    bundle_refresh_interval_s: float = _DEFAULT_BUNDLE_INTERVAL_S
    bundle_timeout_s: float = _DEFAULT_BUNDLE_TIMEOUT_S
    bundle_jitter_s: float = _DEFAULT_BUNDLE_JITTER_S
    max_inspect_bytes: int = _DEFAULT_MAX_INSPECT_BYTES
    circuit_breaker_cooldown_s: float = 60.0
    reversible_tokenization: bool = False  # Phase 3.2 default: false
    sender: Callable[[dict[str, Any]], None] | None = None
    bundle_fetcher: Callable[[str, dict[str, str], float], tuple[int, dict[str, str], bytes]] | None = None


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
        self._has_bundle = False
        self._bundle_revision = 0
        self._bundle_etag = ""
        self._configured_public_key = (self.config.public_key or "").strip()
        self._workspace_id = (self.config.workspace_id or "").strip()
        self._no_key_warned = False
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

    def _inspect_limit(self) -> int:
        return max(512, int(self.config.max_inspect_bytes or _DEFAULT_MAX_INSPECT_BYTES))

    def _warn_missing_public_key_once(self) -> None:
        with self._lock:
            if self._no_key_warned:
                return
            self._no_key_warned = True
        _LOG.warning(
            "doorgoose guard: no valid public_key configured (GuardConfig.public_key or DOORGOOSE_GUARD_PUBLIC_KEY); "
            "server rule sets are not applied"
        )

    def _should_poll_bundle(self) -> bool:
        if not self.config.guard_key or self.config.bundle_refresh_interval_s <= 0:
            return False
        # Skip live internet bundle fetch only when unit tests mock telemetry without an explicit feed endpoint.
        if (
            self.config.sender is not None
            and self.config.bundle_fetcher is None
            and self.config.ingest_url.strip().rstrip("/") == _DEFAULT_INGEST_URL
        ):
            return False
        return True

    def apply_policy_bundle(self, payload: bytes | str, signature_b64: str, public_key_b64: str) -> bool:
        """Verifies Ed25519 PolicyBundle signature and activates virtual patch rules."""
        return self._apply_verified_bundle(payload, signature_b64, public_key_b64, new_etag="")

    def _apply_verified_bundle(
        self,
        payload: bytes | str,
        signature_b64: str,
        public_key_b64: str,
        *,
        new_etag: str,
    ) -> bool:
        if not verify_policy_bundle_signature(payload, signature_b64, public_key_b64):
            return False
        try:
            doc = json.loads(payload.decode("utf-8") if isinstance(payload, (bytes, bytearray)) else payload)
            if not isinstance(doc, dict):
                return False
            if self._workspace_id:
                ws_value = doc.get("workspaceId")
                if not isinstance(ws_value, str) or ws_value.strip() != self._workspace_id:
                    return False
            ai_cfg = doc.get("aiMcpGuardrails") or {}
            if isinstance(ai_cfg, dict) and ai_cfg.get("reversibleTokenization") is True:
                return False
            revision = int(doc.get("revision") or 0)
            if revision < 0:
                return False
            rules: list[VirtualPatchRule] = []
            for item in doc.get("virtualPatches") or []:
                if not isinstance(item, dict):
                    continue
                raw_glob = item.get("routeGlob")
                if not isinstance(raw_glob, str) or not raw_glob.strip():
                    continue
                glob = raw_glob.strip()
                raw_method = item.get("method")
                method = raw_method.strip() if isinstance(raw_method, str) else ""
                raw_pattern = item.get("pattern")
                pattern = raw_pattern.strip() if isinstance(raw_pattern, str) else ""
                raw_target = item.get("target")
                target = raw_target.strip().lower() if isinstance(raw_target, str) else None
                raw_mode = item.get("mode")
                mode = raw_mode.strip().lower() if isinstance(raw_mode, str) else ""
                raw_service = item.get("service")
                service = raw_service if isinstance(raw_service, str) else ""
                raw_patch_id = item.get("patchId")
                patch_id = raw_patch_id if isinstance(raw_patch_id, str) and raw_patch_id else "dg_guard_vpatch"
                raw_status = item.get("responseStatus")
                status = _rule_response_status(raw_status)
                rules.append(
                    VirtualPatchRule(
                        patch_id=patch_id,
                        route_glob=glob,
                        mode=mode,
                        service=service,
                        cve=str(item.get("cve") or ""),
                        linked_finding_id=str(item.get("linkedFindingId") or ""),
                        response_status=status,
                        method=method,
                        target=target,
                        pattern=pattern,
                    )
                )
            with self._lock:
                if self._has_bundle and revision < self._bundle_revision:
                    return False
                self._virtual_patches = rules
                self._has_bundle = True
                self._bundle_revision = revision
                if new_etag:
                    self._bundle_etag = new_etag
            return True
        except Exception:
            return False

    def refresh_bundle(self) -> bool:
        """Fetches GET {base}/api/v1/guard/bundle. Signed rule sets are checked only against the configured public_key."""
        if not self.config.guard_key:
            return False
        if not self._configured_public_key:
            self._warn_missing_public_key_once()
            return False
        url = _bundle_url_from_ingest(self.config.ingest_url)
        with self._lock:
            etag = self._bundle_etag
        headers = {"X-Doorgoose-Guard-Key": self.config.guard_key}
        if etag:
            headers["If-None-Match"] = etag
        timeout_s = max(0.05, float(self.config.bundle_timeout_s or _DEFAULT_BUNDLE_TIMEOUT_S))
        deadline = time.monotonic() + timeout_s

        try:
            if self.config.bundle_fetcher is not None:
                status, resp_headers, raw_body = self.config.bundle_fetcher(url, headers, timeout_s)
                if len(raw_body) > _MAX_BUNDLE_RESPONSE_BYTES:
                    return False
            else:
                req = urllib.request.Request(url, headers=headers, method="GET")
                try:
                    with _NO_REDIRECT_OPENER.open(req, timeout=max(0.05, deadline - time.monotonic())) as resp:
                        status = int(getattr(resp, "status", 200))
                        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                        raw_body = _read_capped(resp, _MAX_BUNDLE_RESPONSE_BYTES, deadline)
                except urllib.error.HTTPError as err:
                    status = int(err.code)
                    resp_headers = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
                    raw_body = b""

            if status == 304:
                return True
            if status != 200:
                return False

            feed = json.loads(raw_body.decode("utf-8"))
            if not isinstance(feed, dict):
                return False
            payload_b64 = str(feed.get("payload") or "").strip()
            sig_b64 = str(feed.get("signature") or "").strip()
            if not payload_b64 or not sig_b64:
                return False
            payload_bytes = base64.b64decode(payload_b64, validate=True)
            if not payload_bytes:
                return False

            lower_headers = {str(k).lower(): str(v).strip() for k, v in (resp_headers or {}).items()}
            new_etag = lower_headers.get("etag", "")
            return self._apply_verified_bundle(
                payload_bytes,
                sig_b64,
                self._configured_public_key,
                new_etag=new_etag,
            )
        except Exception:
            return False

    def is_circuit_open(self) -> bool:
        with self._lock:
            return time.monotonic() < self._circuit_open_until

    def evaluate_virtual_patch(
        self,
        route: str,
        *,
        method: str = "",
        path: str = "",
        query: str = "",
        headers: str | dict[str, str] = "",
        body: str = "",
        only_body_rules: bool = False,
    ) -> GuardDecision | None:
        return self._evaluate_virtual_patch(
            route,
            time.perf_counter_ns(),
            method=method,
            path=path,
            query=query,
            headers=headers,
            body=body,
            only_body_rules=only_body_rules,
        )

    def _evaluate_virtual_patch(
        self,
        route: str,
        start_ns: int,
        *,
        method: str = "",
        path: str = "",
        query: str = "",
        headers: str | dict[str, str] = "",
        body: str = "",
        only_body_rules: bool = False,
    ) -> GuardDecision | None:
        with self._lock:
            rules = list(self._virtual_patches)
        if not rules:
            return None

        raw_route = (route or "").strip()
        if " " in raw_route:
            parsed_method, parsed_path = raw_route.split(" ", 1)
        else:
            parsed_method, parsed_path = "", raw_route

        parsed_query = ""
        if "?" in parsed_path:
            parsed_path, parsed_query = parsed_path.split("?", 1)

        route_method = (method or parsed_method).strip()
        route_path = (path or parsed_path).strip()
        if "?" in route_path:
            route_path, q_from_path = route_path.split("?", 1)
            if not query:
                query = q_from_path
        effective_query = query if query else parsed_query

        if isinstance(headers, dict):
            headers_text = "\n".join(f"{k}: {v}" for k, v in headers.items())
        else:
            headers_text = headers or ""

        for rule in rules:
            if not rule.route_glob.strip():
                continue
            if rule.service and rule.service not in ("*", self.config.service):
                continue
            rule_method = rule.method.strip()
            if rule_method and rule_method != "*" and (not route_method or rule_method.upper() != route_method.upper()):
                continue
            rule_pattern = rule.pattern.strip()
            target = "path" if rule.target is None else rule.target.strip().lower()
            if only_body_rules and (not rule_pattern or target != "body"):
                continue
            if not _match_route_glob(rule.route_glob, route_path):
                continue
            if rule_pattern:
                if not _is_safe_wildcard_value(rule_pattern, _MAX_RULE_PATTERN_LENGTH):
                    continue
                surface = ""
                if target == "path":
                    surface = f"{route_path}\n{_lenient_decode(route_path)}"
                elif target == "query":
                    if effective_query:
                        surface = f"{effective_query}\n{_lenient_decode(effective_query)}"
                elif target == "header":
                    surface = headers_text
                elif target == "body":
                    if body:
                        surface = f"{body}\n{_lenient_decode(body)}"
                surface = _cap_inspect_text(surface, self._inspect_limit())
                if not surface or not _match_safe_wildcard(rule_pattern, surface, False):
                    continue

            lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
            blocking = rule.mode.strip().lower() == "block"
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
            if blocking:
                return GuardDecision(
                    allowed=False,
                    action="block",
                    category="vpatch",
                    rule_id=rule.patch_id,
                    reason=reason,
                    response_status=_rule_response_status(rule.response_status),
                    eval_latency_us=lat_us,
                )
        return None

    def inspect_request(
        self,
        route: str,
        payload: str = "",
        *,
        method: str = "",
        path: str = "",
        query: str = "",
        headers: str | dict[str, str] = "",
        body: str = "",
        only_body_rules: bool = False,
    ) -> GuardDecision:
        start_ns = time.perf_counter_ns()
        try:
            vp = self._evaluate_virtual_patch(
                route,
                start_ns,
                method=method,
                path=path,
                query=query,
                headers=headers,
                body=body,
                only_body_rules=only_body_rules,
            )
            if vp is not None:
                return vp
            inspected = payload or ""
            if not inspected and (query or body):
                inspected = f"{query} {_lenient_decode(query)} {body} {_lenient_decode(body)}"
            inspected = _cap_inspect_text(inspected, self._inspect_limit())
            for cat, rx in (("sqli", _SQLI_RE), ("xss", _XSS_RE), ("cmdi", _CMDI_RE), ("path_traversal", _PATH_RE)):
                if rx.search(inspected):
                    lat_us = max(1, (time.perf_counter_ns() - start_ns) // 1000)
                    return self._decide(cat, f"{cat} pattern blocked on {route}", route, lat_us)
            return GuardDecision(allowed=True, action="allow")
        except Exception:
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

    def _next_bundle_delay(self) -> float:
        base = max(0.01, float(self.config.bundle_refresh_interval_s or _DEFAULT_BUNDLE_INTERVAL_S))
        jitter = max(0.0, float(self.config.bundle_jitter_s or 0.0))
        return base + random.uniform(0.0, jitter)

    def _run_worker(self) -> None:
        # Fetch protection rules and emit startup liveness ping without blocking constructor or app requests.
        if self._should_poll_bundle():
            self.refresh_bundle()
        self._send_batch([self._heartbeat_event("startup")])

        flush_iv = max(0.05, float(self.config.flush_interval_s))
        hb_iv = max(0.1, float(self.config.heartbeat_interval_s))
        poll_bundle = self._should_poll_bundle()
        now = time.monotonic()
        next_flush = now + flush_iv
        next_hb = now + hb_iv
        next_bundle = (now + self._next_bundle_delay()) if poll_bundle else float("inf")

        while True:
            batch: list[dict[str, Any]] = []
            send_hb = False
            do_bundle = False
            should_exit = False
            with self._cv:
                while not self._stopped:
                    now = time.monotonic()
                    if now >= next_flush or now >= next_hb or now >= next_bundle or len(self._queue) >= 50:
                        break
                    wait_s = min(next_flush - now, next_hb - now, next_bundle - now)
                    self._cv.wait(timeout=max(0.01, wait_s))
                now = time.monotonic()
                if now >= next_hb and not self._stopped:
                    send_hb = True
                    next_hb = now + hb_iv
                if poll_bundle and now >= next_bundle and not self._stopped:
                    do_bundle = True
                    next_bundle = now + self._next_bundle_delay()
                if self._queue and (self._stopped or now >= next_flush or len(self._queue) >= 50):
                    batch = self._queue[:100]
                    self._queue = self._queue[100:]
                    next_flush = now + flush_iv
                elif now >= next_flush:
                    next_flush = now + flush_iv
                should_exit = self._stopped and not self._queue

            if do_bundle:
                self.refresh_bundle()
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
            deadline = time.monotonic() + 2.0
            with _NO_REDIRECT_OPENER.open(req, timeout=2) as resp:
                status = getattr(resp, "status", 200)
                _read_capped(resp, _MAX_INGEST_RESPONSE_BYTES, deadline)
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


def _format_asgi_headers(raw_headers: Any) -> tuple[str, str, int]:
    lines: list[str] = []
    content_type = ""
    content_len = 0
    for pair in raw_headers or []:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            continue
        k = pair[0].decode("latin1") if isinstance(pair[0], (bytes, bytearray)) else str(pair[0])
        v = pair[1].decode("latin1") if isinstance(pair[1], (bytes, bytearray)) else str(pair[1])
        lines.append(f"{k}: {v}")
        lk = k.lower()
        if lk == "content-type":
            content_type = v
        elif lk == "content-length":
            try:
                content_len = int(v)
            except ValueError:
                content_len = 0
    return "\n".join(lines), content_type, content_len


def _format_wsgi_headers(environ: dict[str, Any]) -> tuple[str, str, int]:
    lines: list[str] = []
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            hdr_name = k[5:].replace("_", "-").lower()
            lines.append(f"{hdr_name}: {v}")
        elif k == "CONTENT_TYPE" and v:
            lines.append(f"content-type: {v}")
        elif k == "CONTENT_LENGTH" and v:
            lines.append(f"content-length: {v}")
    content_type = str(environ.get("CONTENT_TYPE") or "")
    try:
        content_len = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        content_len = 0
    return "\n".join(lines), content_type, content_len


class ASGIGuardMiddleware:
    """Zero-dependency ASGI middleware for FastAPI / Starlette / Litestar."""

    def __init__(self, app: Callable[..., Awaitable[Any]], guard: DoorgooseGuard) -> None:
        self.app = app
        self.guard = guard

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[Any]], send: Callable[..., Awaitable[Any]]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        replay_receive = receive
        try:
            method = str(scope.get("method", "GET")).upper()
            path = str(scope.get("path", "/"))
            qs = (scope.get("query_string") or b"").decode("utf-8", errors="ignore")
            raw_target = f"{path}?{qs}" if qs else path
            decoded_target = _lenient_decode(raw_target)
            headers_text, content_type, content_len = _format_asgi_headers(scope.get("headers"))
            route = f"{method} {path}"
            dec = self.guard.inspect_request(
                route,
                f"{raw_target} {decoded_target}",
                method=method,
                path=path,
                query=qs,
                headers=headers_text,
            )
            if dec.allowed and method in ("POST", "PUT", "PATCH") and _is_inspectable_body_content_type(content_type) and content_len <= _MAX_BODY_CONTENT_LENGTH:
                buffered: list[dict[str, Any]] = []
                max_bytes = self.guard._inspect_limit()
                chunks: list[bytes] = []
                total = 0
                more_body = True
                while more_body and total < max_bytes and len(buffered) < _MAX_BODY_READ_MESSAGES:
                    msg = await receive()
                    buffered.append(msg)
                    if msg.get("type") != "http.request":
                        break
                    chunk = msg.get("body") or b""
                    if chunk:
                        rem = max_bytes - total
                        chunks.append(chunk[:rem])
                        total += min(len(chunk), rem)
                    more_body = bool(msg.get("more_body", False))

                async def _replay() -> dict[str, Any]:
                    if buffered:
                        return buffered.pop(0)
                    return await receive()

                replay_receive = _replay
                body_snippet = b"".join(chunks).decode("utf-8", errors="ignore")
                if body_snippet:
                    dec = self.guard.inspect_request(
                        route,
                        f"{body_snippet} {_lenient_decode(body_snippet)}",
                        method=method,
                        path=path,
                        query=qs,
                        headers=headers_text,
                        body=body_snippet,
                        only_body_rules=True,
                    )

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
        await self.app(scope, replay_receive, send)


class WSGIGuardMiddleware:
    """Zero-dependency WSGI middleware for Flask / Django / Gunicorn."""

    def __init__(self, app: Callable[..., Any], guard: DoorgooseGuard) -> None:
        self.app = app
        self.guard = guard

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Any:
        try:
            method = str(environ.get("REQUEST_METHOD", "GET")).upper()
            path = str(environ.get("PATH_INFO", "/"))
            qs = str(environ.get("QUERY_STRING", ""))
            raw_target = f"{path}?{qs}" if qs else path
            decoded_target = _lenient_decode(raw_target)
            headers_text, content_type, content_len = _format_wsgi_headers(environ)
            route = f"{method} {path}"
            dec = self.guard.inspect_request(
                route,
                f"{raw_target} {decoded_target}",
                method=method,
                path=path,
                query=qs,
                headers=headers_text,
            )
            if dec.allowed and method in ("POST", "PUT", "PATCH") and _is_inspectable_body_content_type(content_type) and content_len <= _MAX_BODY_CONTENT_LENGTH:
                wsgi_in = environ.get("wsgi.input")
                if wsgi_in is not None:
                    max_bytes = self.guard._inspect_limit()
                    to_read = min(content_len, max_bytes) if content_len > 0 else max_bytes
                    raw_body = wsgi_in.read(to_read)
                    if isinstance(raw_body, str):
                        raw_body = raw_body.encode("utf-8", errors="ignore")
                    if raw_body:
                        environ["wsgi.input"] = _ReplayedBodyInput(raw_body, wsgi_in)
                        body_snippet = raw_body.decode("utf-8", errors="ignore")
                        dec = self.guard.inspect_request(
                            route,
                            f"{body_snippet} {_lenient_decode(body_snippet)}",
                            method=method,
                            path=path,
                            query=qs,
                            headers=headers_text,
                            body=body_snippet,
                            only_body_rules=True,
                        )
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


_LOG = logging.getLogger("doorgoose_guard")
_BUNDLE_READ_CHUNK = 64 * 1024
_MAX_INGEST_RESPONSE_BYTES = 64 * 1024
_MAX_BODY_READ_MESSAGES = 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect, so the guard key never follows a 3xx to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _read_capped(resp: Any, limit: int, deadline: float) -> bytes:
    """Reads a response in pieces. Raises ValueError past limit bytes and TimeoutError past deadline."""
    read1 = getattr(resp, "read1", None) or resp.read
    out = bytearray()
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError("guard response read exceeded its time limit")
        piece = read1(min(_BUNDLE_READ_CHUNK, limit + 1 - len(out)))
        if not piece:
            return bytes(out)
        out.extend(piece)
        if len(out) > limit:
            raise ValueError("guard response is larger than its limit")


def _rule_response_status(value: Any) -> int:
    """A rule's HTTP status is used only from 400 to 599. Anything else becomes 403."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 403
    try:
        status = int(value)
    except (OverflowError, ValueError):
        return 403
    return status if 400 <= status <= 599 else 403


def _cap_inspect_text(text: str, limit: int) -> str:
    """Keeps at most limit UTF-8 bytes of text, so a pattern never scans more than that."""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= limit:
        return text
    return raw[:limit].decode("utf-8", errors="ignore")


class _ReplayedBodyInput:
    """A WSGI input that serves the bytes already read, then the rest of the original stream."""

    def __init__(self, head: bytes, rest: Any) -> None:
        self._head = head
        self._pos = 0
        self._rest = rest

    def read(self, size: int | None = -1) -> bytes:
        left = len(self._head) - self._pos
        if left > 0:
            if size is None or size < 0:
                out = self._head[self._pos:]
                self._pos = len(self._head)
                return out + (self._rest.read() or b"")
            take = min(size, left)
            out = self._head[self._pos:self._pos + take]
            self._pos += take
            return out
        if size is None or size < 0:
            return self._rest.read() or b""
        return self._rest.read(size) or b""

    def readline(self, size: int | None = -1) -> bytes:
        left = len(self._head) - self._pos
        if left > 0:
            nl = self._head.find(b"\n", self._pos)
            end = len(self._head) if nl < 0 else nl + 1
            take = end - self._pos
            if size is not None and 0 <= size < take:
                take = size
            out = self._head[self._pos:self._pos + take]
            self._pos += take
            return out
        if size is None or size < 0:
            return self._rest.readline()
        return self._rest.readline(size)

    def readlines(self, hint: int = -1) -> list[bytes]:
        lines: list[bytes] = []
        while True:
            line = self.readline()
            if not line:
                return lines
            lines.append(line)

    def __iter__(self):
        while True:
            line = self.readline()
            if not line:
                return
            yield line

    def close(self) -> None:
        close = getattr(self._rest, "close", None)
        if close is not None:
            close()


