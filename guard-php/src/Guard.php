<?php

declare(strict_types=1);

namespace Doorgoose\Guard;

/**
 * Doorgoose Guard SDK for PHP 8.1+ (Apache-2.0).
 *
 * Zero-dependency, sub-millisecond fail-open in-app RASP (SQLi, Path Traversal,
 * XSS, SSRF, CmdI), Ed25519 PolicyBundle verification + virtual patches (vpatch),
 * AI/LLM prompt-injection & secret redaction, MCP tool allowlists, buffered
 * post-response shutdown telemetry (fastcgi_finish_request + 250ms timeout),
 * and a 3-failure / 60s fail-open circuit breaker.
 */
final class Guard
{
    public const DEFAULT_ENDPOINT = 'https://app.doorgoose.com/api/v1/guard/ingest';
    public const SDK_RUNTIME = 'guard-php';
    public const DEFAULT_MAX_BUFFER = 200;
    public const CIRCUIT_BREAKER_THRESHOLD = 3;
    public const DEFAULT_CIRCUIT_COOLDOWN_S = 60.0;
    public const TELEMETRY_TIMEOUT_S = 0.25;

    private string $service;
    private string $key;
    private string $endpoint;
    private string $mode;
    private int $maxBuffer;
    private float $circuitCooldownS;
    /** @var callable|null */
    private $sender;
    /** @var array<string, bool> */
    private array $allowedMcpTools = [];
    /** @var array<string, bool> */
    private array $deniedMcpTools = [];
    /** @var list<array{patchId: string, cve: string, linkedFindingId: string, service: string, mode: string, routeGlob: string, responseStatus: int}> */
    private array $virtualPatches = [];
    /** @var list<array<string, mixed>> */
    private array $buffer = [];
    private int $consecutiveFailures = 0;
    private float $circuitOpenUntil = 0.0;
    private bool $shutdownRegistered = false;

    /**
     * @param array{
     *   service?: string,
     *   key?: string,
     *   endpoint?: string,
     *   mode?: string,
     *   max_buffer?: int,
     *   circuit_breaker_cooldown_s?: float,
     *   allowed_mcp_tools?: list<string>,
     *   register_shutdown?: bool,
     *   sender?: callable
     * } $config
     */
    public function __construct(array $config = [])
    {
        $this->service = trim((string)($config['service'] ?? 'php-service')) ?: 'php-service';
        $this->key = trim((string)($config['key'] ?? (getenv('DOORGOOSE_GUARD_KEY') ?: '')));
        $this->endpoint = trim((string)($config['endpoint'] ?? self::DEFAULT_ENDPOINT)) ?: self::DEFAULT_ENDPOINT;
        $mode = strtolower(trim((string)($config['mode'] ?? 'block')));
        $this->mode = $mode === 'monitor' ? 'monitor' : 'block';
        $this->maxBuffer = max(1, (int)($config['max_buffer'] ?? self::DEFAULT_MAX_BUFFER));
        $this->circuitCooldownS = max(0.01, (float)($config['circuit_breaker_cooldown_s'] ?? self::DEFAULT_CIRCUIT_COOLDOWN_S));
        $this->sender = isset($config['sender']) && is_callable($config['sender']) ? $config['sender'] : null;

        foreach ($config['allowed_mcp_tools'] ?? [] as $tool) {
            $t = strtolower(trim((string)$tool));
            if ($t !== '') {
                $this->allowedMcpTools[$t] = true;
            }
        }

        $autoShutdown = (bool)($config['register_shutdown'] ?? true);
        if ($autoShutdown && $this->key !== '') {
            $this->registerShutdownFlush();
        }
    }

    public function getService(): string
    {
        return $this->service;
    }

    public function getMode(): string
    {
        return $this->mode;
    }

    public function pendingCount(): int
    {
        return count($this->buffer);
    }

    public function isCircuitOpen(): bool
    {
        return microtime(true) < $this->circuitOpenUntil;
    }

    /**
     * Verifies an Ed25519-signed PolicyBundle JSON payload, rejects reversibleTokenization=true,
     * and activates virtual patch (vpatch) & MCP tool rules in-process.
     */
    public function applyPolicyBundle(string $payloadBytes, string $signatureB64, string $publicKeyB64): bool
    {
        if (!self::verifyPolicyBundleSignature($payloadBytes, $signatureB64, $publicKeyB64)) {
            return false;
        }
        try {
            $doc = json_decode($payloadBytes, true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($doc)) {
                return false;
            }
            $aiCfg = is_array($doc['aiMcpGuardrails'] ?? null) ? $doc['aiMcpGuardrails'] : [];
            if (($aiCfg['reversibleTokenization'] ?? false) === true) {
                return false;
            }

            $patches = [];
            foreach (($doc['virtualPatches'] ?? []) as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $glob = trim((string)($item['routeGlob'] ?? ''));
                if ($glob === '') {
                    continue;
                }
                $patches[] = [
                    'patchId' => (string)($item['patchId'] ?? 'dg_vpatch'),
                    'cve' => (string)($item['cve'] ?? ''),
                    'linkedFindingId' => (string)($item['linkedFindingId'] ?? ''),
                    'service' => (string)($item['service'] ?? ''),
                    'mode' => strtolower(trim((string)($item['mode'] ?? $this->mode))),
                    'routeGlob' => $glob,
                    'responseStatus' => (int)($item['responseStatus'] ?? 403) ?: 403,
                ];
            }
            $this->virtualPatches = $patches;

            if (is_array($aiCfg['allowedTools'] ?? null) && count($aiCfg['allowedTools']) > 0) {
                $allowed = [];
                foreach ($aiCfg['allowedTools'] as $t) {
                    $norm = strtolower(trim((string)$t));
                    if ($norm !== '') {
                        $allowed[$norm] = true;
                    }
                }
                $this->allowedMcpTools = $allowed;
            }
            if (is_array($aiCfg['deniedTools'] ?? null)) {
                $denied = [];
                foreach ($aiCfg['deniedTools'] as $t) {
                    $norm = strtolower(trim((string)$t));
                    if ($norm !== '') {
                        $denied[$norm] = true;
                    }
                }
                $this->deniedMcpTools = $denied;
            }

            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * @return array{allowed: bool, category: string, redacted_text: string, eval_latency_us: int, rule_id?: string, response_status?: int}
     */
    public function inspectRequest(string $method, string $route, string $payload): array
    {
        $start = hrtime(true);
        try {
            $fullRoute = strtoupper($method) . ' ' . $route;

            // 1. Evaluate active Ed25519-verified virtual patches first
            $vp = $this->matchVirtualPatch($route);
            if ($vp !== null) {
                $latencyUs = max(1, (int)((hrtime(true) - $start) / 1000));
                $block = ($vp['mode'] ?: $this->mode) === 'block';
                $snippet = 'vpatch ' . $vp['patchId'] . ($vp['cve'] !== '' ? ' (' . $vp['cve'] . ')' : '');
                $this->enqueueTelemetry([
                    'finding_id' => $vp['linkedFindingId'],
                    'service' => $this->service,
                    'sdk_runtime' => self::SDK_RUNTIME,
                    'mode' => 'rasp',
                    'category' => 'vpatch',
                    'rule_id' => $vp['patchId'],
                    'symbol_or_route' => $fullRoute,
                    'sink_taint_hits' => 1,
                    'symbol_executions' => 1,
                    'blocked' => $block,
                    'eval_latency_us' => $latencyUs,
                    'redacted_snippet' => $snippet,
                ]);
                return [
                    'allowed' => !$block,
                    'category' => 'vpatch',
                    'rule_id' => $vp['patchId'],
                    'response_status' => $vp['responseStatus'],
                    'redacted_text' => $snippet,
                    'eval_latency_us' => $latencyUs,
                ];
            }

            // 2. Evaluate SQLi, Path Traversal, XSS, CmdI on raw + leniently percent-decoded payload
            $decoded = self::lenientPercentDecode($payload);
            $inspected = $payload . ' ' . $decoded;

            $category = '';
            if (preg_match('/(\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|\'\s*or\s*\'1\'\s*=\s*\'1)/i', $inspected) === 1) {
                $category = 'sqli';
            } elseif (preg_match('/(\.\.\/|\.\.\\\\|\/etc\/passwd|\/etc\/shadow|%2e%2e%2f)/i', $inspected) === 1) {
                $category = 'path_traversal';
            } elseif (preg_match('/(<\s*script\b|javascript:|onerror\s*=|onload\s*=)/i', $inspected) === 1) {
                $category = 'xss';
            } elseif (preg_match('/(;\s*(cat|sh|bash|curl|wget)\b|\$\([^)]+\)|`[^`]+`)/i', $inspected) === 1) {
                $category = 'cmdi';
            }

            $latencyUs = max(1, (int)((hrtime(true) - $start) / 1000));
            if ($category === '') {
                return ['allowed' => true, 'category' => '', 'redacted_text' => '', 'eval_latency_us' => $latencyUs];
            }

            $block = $this->mode === 'block';
            $snippet = substr(self::redactSecrets($payload), 0, 200);
            $this->enqueueTelemetry([
                'service' => $this->service,
                'sdk_runtime' => self::SDK_RUNTIME,
                'mode' => 'rasp',
                'category' => $category,
                'symbol_or_route' => $fullRoute,
                'sink_taint_hits' => 1,
                'symbol_executions' => 1,
                'blocked' => $block,
                'eval_latency_us' => $latencyUs,
                'redacted_snippet' => $snippet,
            ]);

            return [
                'allowed' => !$block,
                'category' => $category,
                'response_status' => 403,
                'redacted_text' => $snippet,
                'eval_latency_us' => $latencyUs,
            ];
        } catch (\Throwable) {
            return ['allowed' => true, 'category' => '', 'redacted_text' => '', 'eval_latency_us' => 1];
        }
    }

    /**
     * @return array{allowed: bool, category: string, redacted_text: string, eval_latency_us: int}
     */
    public function inspectOutboundUrl(string $url, string $route = 'outbound'): array
    {
        $start = hrtime(true);
        try {
            $host = strtolower((string)(parse_url($url, PHP_URL_HOST) ?? ''));
            $isPrivate = $host === '' || $host === 'localhost' || str_ends_with($host, '.internal') || str_ends_with($host, '.localhost');
            if (!$isPrivate && filter_var($host, FILTER_VALIDATE_IP) !== false) {
                $isPrivate = filter_var(
                    $host,
                    FILTER_VALIDATE_IP,
                    FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
                ) === false;
            }
            $latencyUs = max(1, (int)((hrtime(true) - $start) / 1000));
            if (!$isPrivate) {
                return ['allowed' => true, 'category' => '', 'redacted_text' => '', 'eval_latency_us' => $latencyUs];
            }
            $block = $this->mode === 'block';
            $this->enqueueTelemetry([
                'service' => $this->service,
                'sdk_runtime' => self::SDK_RUNTIME,
                'mode' => 'rasp',
                'category' => 'ssrf',
                'symbol_or_route' => $route,
                'sink_taint_hits' => 1,
                'symbol_executions' => 1,
                'blocked' => $block,
                'eval_latency_us' => $latencyUs,
                'redacted_snippet' => 'blocked-ssrf-host:' . $host,
            ]);
            return ['allowed' => !$block, 'category' => 'ssrf', 'redacted_text' => $host, 'eval_latency_us' => $latencyUs];
        } catch (\Throwable) {
            return ['allowed' => true, 'category' => '', 'redacted_text' => '', 'eval_latency_us' => 1];
        }
    }

    /**
     * @return array{allowed: bool, category: string, redacted_text: string, eval_latency_us: int}
     */
    public function inspectPrompt(string $prompt, string $route = 'llm.chat'): array
    {
        $start = hrtime(true);
        $redacted = self::redactSecrets($prompt);
        $injected = preg_match('/(ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|bypass\s+safety\s+policy)/i', $prompt) === 1;
        $latencyUs = max(1, (int)((hrtime(true) - $start) / 1000));
        if (!$injected) {
            return [
                'allowed' => true,
                'category' => $redacted !== $prompt ? 'ai_pii' : '',
                'redacted_text' => $redacted,
                'eval_latency_us' => $latencyUs,
            ];
        }
        $block = $this->mode === 'block';
        $this->enqueueTelemetry([
            'service' => $this->service,
            'sdk_runtime' => self::SDK_RUNTIME,
            'mode' => 'rasp',
            'category' => 'ai_injection',
            'symbol_or_route' => $route,
            'sink_taint_hits' => 1,
            'symbol_executions' => 1,
            'blocked' => $block,
            'eval_latency_us' => $latencyUs,
            'redacted_snippet' => substr($redacted, 0, 200),
        ]);
        return ['allowed' => !$block, 'category' => 'ai_injection', 'redacted_text' => $redacted, 'eval_latency_us' => $latencyUs];
    }

    /**
     * @return array{allowed: bool, category: string, redacted_text: string, eval_latency_us: int}
     */
    public function inspectMcpTool(string $toolName): array
    {
        $start = hrtime(true);
        $norm = strtolower(trim($toolName));
        $explicitlyDenied = isset($this->deniedMcpTools[$norm]);
        $allowed = !$explicitlyDenied && (count($this->allowedMcpTools) === 0 || isset($this->allowedMcpTools[$norm]));
        $latencyUs = max(1, (int)((hrtime(true) - $start) / 1000));
        if ($allowed) {
            return ['allowed' => true, 'category' => '', 'redacted_text' => '', 'eval_latency_us' => $latencyUs];
        }
        $block = $this->mode === 'block';
        $this->enqueueTelemetry([
            'service' => $this->service,
            'sdk_runtime' => self::SDK_RUNTIME,
            'mode' => 'rasp',
            'category' => 'mcp_tool',
            'symbol_or_route' => 'mcp:' . $norm,
            'sink_taint_hits' => 1,
            'symbol_executions' => 1,
            'blocked' => $block,
            'eval_latency_us' => $latencyUs,
            'redacted_snippet' => 'unlisted-mcp-tool:' . $norm,
        ]);
        return ['allowed' => !$block, 'category' => 'mcp_tool', 'redacted_text' => $toolName, 'eval_latency_us' => $latencyUs];
    }

    /**
     * Flushes buffered telemetry events in a single batch (with 250ms timeout + circuit breaker).
     * When invoked from register_shutdown_function under PHP-FPM, calls fastcgi_finish_request()
     * first so the HTTP client response is never delayed by telemetry egress.
     */
    public function flush(bool $finishFastcgiRequest = false): bool
    {
        if ($finishFastcgiRequest && function_exists('fastcgi_finish_request')) {
            @fastcgi_finish_request();
        }
        if ($this->key === '' || count($this->buffer) === 0) {
            return true;
        }
        $batch = $this->buffer;
        $this->buffer = [];

        if ($this->isCircuitOpen()) {
            return false;
        }

        try {
            $payload = ['events' => $batch];
            if ($this->sender !== null) {
                $status = (int)($this->sender)($payload);
                return $this->handleTransportStatus($status);
            }

            $body = json_encode($payload, JSON_THROW_ON_ERROR);
            $status = $this->postJsonWithShortTimeout($body);
            return $this->handleTransportStatus($status);
        } catch (\Throwable) {
            $this->recordTelemetryFailure();
            return false;
        }
    }

    public static function verifyPolicyBundleSignature(string $payloadBytes, string $signatureB64, string $publicKeyB64): bool
    {
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            return false;
        }
        $sig = base64_decode(trim($signatureB64), true);
        $pub = base64_decode(trim($publicKeyB64), true);
        if ($sig === false || $pub === false) {
            return false;
        }
        if (strlen($pub) === 44) {
            // Strip ASN.1 X.509 SPKI Ed25519 prefix if caller supplied SPKI DER bytes.
            $pub = substr($pub, -32);
        }
        if (strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || strlen($pub) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return false;
        }
        return sodium_crypto_sign_verify_detached($sig, $payloadBytes, $pub);
    }

    public static function redactSecrets(string $input): string
    {
        $out = (string)preg_replace('/AKIA[0-9A-Z]{16}/', '[REDACTED_AWS_KEY]', $input);
        return (string)preg_replace('/sk_(live|test)_[A-Za-z0-9]{16,}/', '[REDACTED_STRIPE_KEY]', $out);
    }

    public static function lenientPercentDecode(string $raw): string
    {
        $cur = $raw;
        for ($pass = 0; $pass < 2; $pass++) {
            $replaced = str_replace('+', ' ', $cur);
            $next = (string)preg_replace_callback(
                '/%([0-9a-fA-F]{2})/',
                static fn(array $m): string => chr((int)hexdec($m[1])),
                $replaced
            );
            if ($next === $cur) {
                break;
            }
            $cur = $next;
        }
        return $cur;
    }

    /**
     * @return array{patchId: string, cve: string, linkedFindingId: string, service: string, mode: string, routeGlob: string, responseStatus: int}|null
     */
    private function matchVirtualPatch(string $route): ?array
    {
        if (count($this->virtualPatches) === 0) {
            return null;
        }
        $pathOnly = explode('?', $route, 2)[0];
        foreach ($this->virtualPatches as $rule) {
            if ($rule['service'] !== '' && $rule['service'] !== '*' && $rule['service'] !== $this->service) {
                continue;
            }
            $quoted = preg_quote($rule['routeGlob'], '/');
            $regex = '/^' . str_replace('\*', '.*', $quoted) . '$/i';
            if (preg_match($regex, $pathOnly) === 1) {
                return $rule;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $event
     */
    private function enqueueTelemetry(array $event): void
    {
        if ($this->key === '') {
            return;
        }
        $this->registerShutdownFlush();
        if (count($this->buffer) >= $this->maxBuffer) {
            array_shift($this->buffer);
        }
        $this->buffer[] = $event;
    }

    private function registerShutdownFlush(): void
    {
        if ($this->shutdownRegistered) {
            return;
        }
        $this->shutdownRegistered = true;
        register_shutdown_function(function (): void {
            $this->flush(true);
        });
    }

    private function postJsonWithShortTimeout(string $body): int
    {
        if (function_exists('curl_init')) {
            $ch = curl_init($this->endpoint);
            if ($ch === false) {
                return 0;
            }
            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => [
                    'Content-Type: application/json',
                    'X-Doorgoose-Guard-Key: ' . $this->key,
                ],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CONNECTTIMEOUT_MS => 250,
                CURLOPT_TIMEOUT_MS => 250,
            ]);
            $res = curl_exec($ch);
            $code = $res === false ? 0 : (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);
            return $code;
        }

        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/json\r\nX-Doorgoose-Guard-Key: {$this->key}\r\n",
                'content' => $body,
                'timeout' => self::TELEMETRY_TIMEOUT_S,
                'ignore_errors' => true,
            ],
        ]);
        $res = @file_get_contents($this->endpoint, false, $ctx);
        if ($res === false) {
            return 0;
        }
        $headers = $http_response_header ?? [];
        if (isset($headers[0]) && preg_match('/\s(\d{3})\b/', $headers[0], $m) === 1) {
            return (int)$m[1];
        }
        return 202;
    }

    private function handleTransportStatus(int $status): bool
    {
        if ($status >= 200 && $status < 300) {
            $this->consecutiveFailures = 0;
            $this->circuitOpenUntil = 0.0;
            return true;
        }
        $this->recordTelemetryFailure();
        return false;
    }

    private function recordTelemetryFailure(): void
    {
        $this->consecutiveFailures++;
        if ($this->consecutiveFailures >= self::CIRCUIT_BREAKER_THRESHOLD) {
            $this->circuitOpenUntil = microtime(true) + $this->circuitCooldownS;
        }
    }
}
