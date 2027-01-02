from __future__ import annotations

import atexit
import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import logging
import math
import os
import random
import re
import secrets
import socket
import stat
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
_RULE_CHECK_MIN_BYTES = 1048576
_BODY_RULE_READ_BYTES = 8 * 1024 * 1024
_MAX_BODY_CONTENT_LENGTH = 65536
_MAX_BUNDLE_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_STATE_FILE_BYTES = 64 * 1024
_ED25519_SPKI_PREFIX = bytes([0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00])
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


def _clean_route_path(path: str, drop_params: bool = False, cut_query: bool = True) -> str:
    """Normalizes a route path: drops scheme and host, percent-decodes up to 3 times, joins slashes, resolves dot segments."""
    import re
    from urllib.parse import unquote as _unquote
    p = (path or "").strip()
    if cut_query and "?" in p:
        p = p.split("?", 1)[0]
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/]*", p)
    if m:
        p = p[m.end():] or "/"
    for _ in range(3):
        nxt = _unquote(p)
        if nxt == p:
            break
        p = nxt
    trailing = p.endswith("/") and len(p) > 1
    stack: list[str] = []
    for seg in p.split("/"):
        if drop_params:
            seg = seg.split(";", 1)[0]
        if seg in ("", "."):
            continue
        if seg == "..":
            if stack:
                stack.pop()
            continue
        stack.append(seg)
    out = "/" + "/".join(stack)
    if trailing and stack:
        out += "/"
    return out


def _drop_path_params(path: str) -> str:
    """Removes the ';...' parts from every segment of a raw route path."""
    return "/".join(seg.split(";", 1)[0] for seg in path.split("/"))


def _cut_raw_route_path(path: str) -> str:
    """Drops a leading method (only when the text does not start with '/') and the query from a raw route path. Done before any decoding."""
    p = (path or "").strip()
    if not p.startswith("/") and " " in p:
        p = p.split(" ", 1)[1].strip()
    if "?" in p:
        p = p.split("?", 1)[0]
    return p


def _route_path_forms(path: str, raw: bool = True) -> list[str]:
    """Copies of a route path that route globs are matched against: raw, cleaned, each with ';...' parts dropped, and each also without a final slash."""
    # raw=True: a raw route string, cut at the method and the query. raw=False: a path the caller already gave as a path, never cut.
    base_in = _cut_raw_route_path(path) if raw else (path or "").strip()
    bases = [base_in, _clean_route_path(base_in, cut_query=raw), _drop_path_params(base_in), _clean_route_path(base_in, drop_params=True, cut_query=raw)]
    forms: list[str] = []
    for base in bases:
        for form in (base, base[:-1] if len(base) > 1 and base.endswith("/") else ""):
            if form and form not in forms:
                forms.append(form)
    return forms


def _utf8_size_exceeds(text: str, limit: int) -> bool:
    """True when the UTF-8 size of text is over limit. Encodes only when the size is not already known from the length."""
    if len(text) > limit:
        return True
    if 4 * len(text) <= limit:
        return False
    return len(text.encode("utf-8", errors="replace")) > limit


def _rule_check_texts(text: str, limit: int) -> list[str]:
    """Returns the text itself when it fits, else its first and last half-limit bytes as two texts. Encodes only the two ends."""
    if not _utf8_size_exceeds(text, limit):
        return [text]
    half = max(1, limit // 2)
    # Every character is at least one byte, so the first and last half characters hold the first and last half bytes.
    head = text[:half].encode("utf-8", errors="replace")[:half]
    tail = text[-half:].encode("utf-8", errors="replace")[-half:]
    return [head.decode("utf-8", errors="ignore"), tail.decode("utf-8", errors="ignore")]


def _match_route_glob(glob: str, path: str) -> bool:
    clean_glob = glob.strip()
    if not clean_glob:
        return False
    # The path is already cut at the method and the query. Decoded text is never cut again.
    return _match_safe_wildcard(clean_glob, path, True)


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


def _normalize_public_key_b64(public_key_b64: str) -> str:
    clean = public_key_b64.strip()
    try:
        pub = base64.b64decode(clean, validate=True)
    except Exception:
        return clean
    if len(pub) == 44 and pub.startswith(_ED25519_SPKI_PREFIX):
        pub = pub[len(_ED25519_SPKI_PREFIX) :]
    return base64.b64encode(pub).decode("ascii")


def _state_file_name(scope_workspace: str, scope_public_key: str) -> str:
    raw = json.dumps(["v1", scope_workspace, scope_public_key], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    hex_prefix = hashlib.sha256(raw).hexdigest()[:32]
    return f"guard-revision-{hex_prefix}.json"


def _parse_bundle_revision(raw_rev: Any) -> tuple[bool, int | None]:
    if raw_rev is None:
        return True, None
    if isinstance(raw_rev, float) and math.isfinite(raw_rev) and raw_rev.is_integer():
        raw_rev = int(raw_rev)
    if isinstance(raw_rev, bool) or not isinstance(raw_rev, int) or raw_rev < 0:
        return False, None
    return True, raw_rev


def _parse_published_at_ms(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ms = int(round(dt.timestamp() * 1000))
        return ms if ms >= 0 else None
    except ValueError:
        return None


def _parse_persisted_revision_text(raw: str) -> tuple[int | None, int | float | None] | None:
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        return None
    ok_rev, revision = _parse_bundle_revision(parsed.get("revision"))
    if not ok_rev:
        return None
    raw_pub = parsed.get("publishedAtMs")
    pub_ms: int | float | None = None
    if raw_pub is not None:
        if isinstance(raw_pub, bool) or not isinstance(raw_pub, (int, float)) or not math.isfinite(raw_pub) or raw_pub < 0:
            return None
        pub_ms = int(raw_pub) if isinstance(raw_pub, float) and raw_pub.is_integer() else raw_pub
    if revision is None and pub_ms is None:
        return None
    return revision, pub_ms


def _is_bundle_older_than(
    incoming_rev: int | None,
    incoming_pub_ms: int | float | None,
    base_rev: int | None,
    base_pub_ms: int | float | None,
) -> bool:
    if base_rev is not None:
        if incoming_rev is None or incoming_rev < base_rev:
            return True
        if incoming_rev > base_rev:
            return False
        return base_pub_ms is not None and incoming_pub_ms is not None and incoming_pub_ms < base_pub_ms
    return base_pub_ms is not None and incoming_pub_ms is not None and incoming_pub_ms < base_pub_ms


@dataclass
class GuardConfig:
    service: str = "python-service"
    mode: str = "block"  # "block" | "monitor"
    guard_key: str = field(default_factory=lambda: os.environ.get("DOORGOOSE_GUARD_KEY", "").strip())
    public_key: str = field(default_factory=lambda: os.environ.get("DOORGOOSE_GUARD_PUBLIC_KEY", "").strip())
    workspace_id: str = ""  # optional; when set, a signed rule set for another workspace is refused
    state_dir: str = field(default_factory=lambda: os.environ.get("DOORGOOSE_GUARD_STATE_DIR", "").strip())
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
        self._bundle_apply_lock = threading.Lock()
        self._cv = threading.Condition(self._lock)
        self._queue: list[dict[str, Any]] = []
        self._virtual_patches: list[VirtualPatchRule] = []
        self._has_bundle = False
        self._bundle_revision: int | None = None
        self._bundle_published_at_ms: int | float | None = None
        self._bundle_etag = ""
        self._configured_public_key = (self.config.public_key or "").strip()
        self._workspace_id = (self.config.workspace_id or "").strip()
        self._state_dir = (self.config.state_dir or "").strip()
        self._no_key_warned = False
        self._rule_partial_count = 0
        self._state_warned_keys: set[str] = set()
        self._persisted_revisions: dict[str, tuple[int | None, int | float | None] | None] = {}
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

    def _rule_in_scope(self, rule: VirtualPatchRule, route_method: str, paths: list[str]) -> bool:
        """Service, method and route glob checks. Shared by the rule loop and the body-read decision."""
        if not rule.route_glob.strip():
            return False
        if rule.service and rule.service not in ("*", self.config.service):
            return False
        rule_method = rule.method.strip()
        if rule_method and rule_method != "*" and (not route_method or rule_method.upper() != route_method.upper()):
            return False
        return any(_match_route_glob(rule.route_glob, p) for p in paths)

    def _body_rules_apply(self, method: str, path: str) -> bool:
        """True when a body rule with a non-empty pattern is in scope for this method and path."""
        route_path = (path or "").strip()
        paths = _route_path_forms(route_path, raw=False)
        route_method = (method or "").strip()
        with self._lock:
            rules = list(self._virtual_patches)
        for rule in rules:
            if not rule.pattern.strip() or (rule.target or "").strip().lower() != "body":
                continue
            if self._rule_in_scope(rule, route_method, paths):
                return True
        return False

    def _body_read_limit(self, method: str = "", path: str = "") -> int:
        if self._body_rules_apply(method, path):
            return max(_BODY_RULE_READ_BYTES, self._inspect_limit())
        return self._inspect_limit()

    def rule_not_fully_checked_count(self) -> int:
        return getattr(self, "_rule_partial_count", 0)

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
            ok_rev, incoming_rev = _parse_bundle_revision(doc.get("revision"))
            if not ok_rev:
                return False
            incoming_pub_ms = _parse_published_at_ms(doc.get("publishedAt"))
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
            with self._bundle_apply_lock:
                state_key = ""
                persisted: tuple[int | None, int | float | None] | None = None
                if self._state_dir:
                    state_key = self._resolve_state_key(doc, public_key_b64)
                    persisted = self._load_persisted_revision(state_key)
                if self._is_older_bundle(incoming_rev, incoming_pub_ms, persisted):
                    return False
                with self._lock:
                    self._virtual_patches = rules
                    self._has_bundle = True
                    if incoming_rev is not None:
                        self._bundle_revision = incoming_rev
                    if incoming_pub_ms is not None:
                        self._bundle_published_at_ms = incoming_pub_ms
                    if new_etag:
                        self._bundle_etag = new_etag
                if self._state_dir and state_key:
                    self._save_persisted_revision(state_key, incoming_rev, incoming_pub_ms, persisted)
            return True
        except Exception:
            return False

    def _warn_state_once(self, warn_key: str, message: str) -> None:
        if warn_key in self._state_warned_keys:
            return
        self._state_warned_keys.add(warn_key)
        try:
            _LOG.warning(message)
        except Exception:
            pass

    def _resolve_state_key(self, doc: dict[str, Any], public_key_b64: str) -> str:
        raw_ws = doc.get("workspaceId")
        bundle_ws = raw_ws.strip() if isinstance(raw_ws, str) else ""
        scope_workspace = self._workspace_id or bundle_ws or (self.config.guard_key or "").strip()
        scope_key = _normalize_public_key_b64(public_key_b64)
        return _state_file_name(scope_workspace, scope_key)

    def _is_older_bundle(
        self,
        incoming_rev: int | None,
        incoming_pub_ms: int | float | None,
        persisted: tuple[int | None, int | float | None] | None,
    ) -> bool:
        with self._lock:
            has_bundle = self._has_bundle
            cur_rev = self._bundle_revision
            cur_pub_ms = self._bundle_published_at_ms
        if has_bundle and _is_bundle_older_than(incoming_rev, incoming_pub_ms, cur_rev, cur_pub_ms):
            return True
        if persisted is not None and _is_bundle_older_than(incoming_rev, incoming_pub_ms, persisted[0], persisted[1]):
            return True
        return False

    def _load_persisted_revision(self, state_key: str) -> tuple[int | None, int | float | None] | None:
        if state_key in self._persisted_revisions:
            return self._persisted_revisions[state_key]
        file_path = os.path.join(self._state_dir, state_key)
        fd: int | None = None
        parsed: tuple[int | None, int | float | None] | None = None
        warn_msg = ""
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(file_path, flags)
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_size <= _MAX_STATE_FILE_BYTES:
                with os.fdopen(fd, "r", encoding="utf-8") as fh:
                    fd = None
                    text = fh.read(_MAX_STATE_FILE_BYTES + 1)
                if len(text.encode("utf-8", errors="replace")) <= _MAX_STATE_FILE_BYTES:
                    parsed = _parse_persisted_revision_text(text)
            if parsed is None:
                warn_msg = f"doorgoose guard: ignoring broken revision file in {self._state_dir}"
        except FileNotFoundError:
            parsed = None
        except Exception:
            warn_msg = f"doorgoose guard: could not read revision file in {self._state_dir}; ignoring saved state"
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if warn_msg:
            self._warn_state_once(f"read:{state_key}", warn_msg)
        self._persisted_revisions[state_key] = parsed
        return parsed

    def _save_persisted_revision(
        self,
        state_key: str,
        incoming_rev: int | None,
        incoming_pub_ms: int | float | None,
        prior: tuple[int | None, int | float | None] | None,
    ) -> None:
        if incoming_rev is None and incoming_pub_ms is None:
            return
        if (
            prior is not None
            and prior[0] == incoming_rev
            and (incoming_pub_ms is None or (prior[1] is not None and prior[1] >= incoming_pub_ms))
        ):
            return
        file_path = os.path.join(self._state_dir, state_key)
        tmp_name = f".{state_key}.tmp-{os.getpid()}-{threading.get_ident()}-{secrets.token_hex(6)}"
        tmp_path = os.path.join(self._state_dir, tmp_name)
        payload_obj: dict[str, Any] = {"version": 1, "revision": incoming_rev}
        if incoming_pub_ms is not None:
            payload_obj["publishedAtMs"] = incoming_pub_ms
        body = json.dumps(payload_obj, separators=(",", ":")) + "\n"
        fd: int | None = None
        try:
            os.makedirs(self._state_dir, mode=0o700, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(tmp_path, flags, 0o600)
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = None
                fh.write(body)
                fh.flush()
            os.replace(tmp_path, file_path)
            self._persisted_revisions[state_key] = (incoming_rev, incoming_pub_ms)
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            self._warn_state_once(
                f"write:{state_key}",
                f"doorgoose guard: could not write revision file in {self._state_dir}; continuing without saving",
            )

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
        path_given = bool(path)
        route_path = (path or parsed_path).strip()
        effective_query = query if query else parsed_query

        if isinstance(headers, dict):
            headers_text = "\n".join(f"{k}: {v}" for k, v in headers.items())
        else:
            headers_text = headers or ""

        rule_limit = max(_RULE_CHECK_MIN_BYTES, self._inspect_limit())
        clean_route_path = _clean_route_path(route_path, cut_query=not path_given)
        partial_counted = False
        paths = _route_path_forms(route_path, raw=not path_given)
        for rule in rules:
            rule_pattern = rule.pattern.strip()
            target = "path" if rule.target is None else rule.target.strip().lower()
            if only_body_rules and (not rule_pattern or target != "body"):
                continue
            if not self._rule_in_scope(rule, route_method, paths):
                continue
            if rule_pattern:
                if not _is_safe_wildcard_value(rule_pattern, _MAX_RULE_PATTERN_LENGTH):
                    continue
                source = ""
                if target == "path":
                    source = route_path
                elif target == "query":
                    source = effective_query
                elif target == "header":
                    source = headers_text
                elif target == "body":
                    source = body
                if not source:
                    continue
                if _utf8_size_exceeds(source, rule_limit) and not partial_counted:
                    self._rule_partial_count += 1
                    partial_counted = True
                texts = []
                for part in _rule_check_texts(source, rule_limit):
                    texts.append(part)
                    # Decoding can only change text that has a % or a +. Unchanged text is not copied again.
                    if "%" in part or "+" in part:
                        decoded = _lenient_decode(part)
                        if decoded != part:
                            texts.append(decoded)
                if target == "path":
                    texts.append(clean_route_path)
                    # Path patterns also match the path without ';...' parts, raw and cleaned.
                    texts.append(_drop_path_params(route_path))
                    texts.append(_clean_route_path(route_path, drop_params=True, cut_query=not path_given))
                if not any(_match_safe_wildcard(rule_pattern, x, False) for x in texts if x):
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


def _builtin_body_text(body: str, content_len: int, limit: int) -> str:
    """What the built-in checks see of a body. A large body is for signed rules only."""
    if content_len > _MAX_BODY_CONTENT_LENGTH:
        return " "
    head = body[:limit]
    return f"{head} {_lenient_decode(head)}"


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
            if dec.allowed and method in ("POST", "PUT", "PATCH") and _is_inspectable_body_content_type(content_type) and (content_len <= _MAX_BODY_CONTENT_LENGTH or self.guard._body_rules_apply(method, path)):
                max_bytes = self.guard._body_read_limit(method, path)
                body_buf = bytearray()
                requests_read = 0
                ended_with: dict[str, Any] | None = None
                more_body = True
                while more_body and len(body_buf) < max_bytes:
                    msg = await receive()
                    if msg.get("type") != "http.request":
                        ended_with = msg
                        break
                    requests_read += 1
                    chunk = msg.get("body") or b""
                    body_buf.extend(chunk)
                    more_body = bool(msg.get("more_body", False))

                # The app must still get every byte, so the joined body replays in full. Only the inspected part is capped.
                replay: list[dict[str, Any]] = []
                if requests_read:
                    replay.append({"type": "http.request", "body": bytes(body_buf), "more_body": more_body})
                if ended_with is not None:
                    replay.append(ended_with)

                async def _replay() -> dict[str, Any]:
                    if replay:
                        return replay.pop(0)
                    return await receive()

                replay_receive = _replay
                body_snippet = bytes(body_buf[:max_bytes]).decode("utf-8", errors="ignore")
                if body_snippet:
                    dec = self.guard.inspect_request(
                        route,
                        _builtin_body_text(body_snippet, content_len, self.guard._inspect_limit()),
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
            if dec.allowed and method in ("POST", "PUT", "PATCH") and _is_inspectable_body_content_type(content_type) and (content_len <= _MAX_BODY_CONTENT_LENGTH or self.guard._body_rules_apply(method, path)):
                wsgi_in = environ.get("wsgi.input")
                if wsgi_in is not None:
                    max_bytes = self.guard._body_read_limit(method, path)
                    # Read in 64 KB pieces up to the limit. Never reserve the whole Content-Length up front.
                    cap = min(content_len, max_bytes) if content_len > 0 else max_bytes
                    pieces: list[bytes] = []
                    got = 0
                    while got < cap:
                        piece = wsgi_in.read(min(_BUNDLE_READ_CHUNK, cap - got))
                        if isinstance(piece, str):
                            piece = piece.encode("utf-8", errors="ignore")
                        if not piece:
                            break
                        pieces.append(piece)
                        got += len(piece)
                    raw_body = b"".join(pieces)
                    if raw_body:
                        environ["wsgi.input"] = _ReplayedBodyInput(raw_body, wsgi_in)
                        body_snippet = raw_body.decode("utf-8", errors="ignore")
                        dec = self.guard.inspect_request(
                            route,
                            _builtin_body_text(body_snippet, content_len, self.guard._inspect_limit()),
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


