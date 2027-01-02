<?php

declare(strict_types=1);

namespace Doorgoose\Guard;

/**
 * Doorgoose Guard SDK for PHP 8.1+ (Apache-2.0).
 *
 * Zero-dependency, sub-millisecond fail-open in-app RASP (SQLi, Path Traversal,
 * XSS, SSRF, CmdI), Ed25519 PolicyBundle verification + workspace protection rules
 * (with GET /api/v1/guard/bundle polling, ETag/If-None-Match, the configured public key only,
 * and post-response fastcgi_finish_request refresh), AI/LLM prompt-injection & secret
 * redaction, MCP tool allowlists, buffered shutdown telemetry, and a 3-failure / 60s
 * fail-open circuit breaker.
 */
final class Guard
{
    public const DEFAULT_ENDPOINT = 'https://app.doorgoose.com/api/v1/guard/ingest';
    public const SDK_RUNTIME = 'guard-php';
    public const DEFAULT_MAX_BUFFER = 200;
    public const CIRCUIT_BREAKER_THRESHOLD = 3;
    public const DEFAULT_CIRCUIT_COOLDOWN_S = 60.0;
    public const TELEMETRY_TIMEOUT_S = 0.25;
    public const DEFAULT_BUNDLE_INTERVAL_S = 60.0;
    public const DEFAULT_BUNDLE_TIMEOUT_S = 5.0;
    public const DEFAULT_BUNDLE_JITTER_S = 5.0;
    public const MAX_RULE_PATTERN_LENGTH = 128;
    public const MAX_RULE_PATH_LENGTH = 200;
    public const MAX_RULE_WILDCARDS = 4;
    public const DEFAULT_MAX_INSPECT_BYTES = 16384;
    public const MAX_BODY_CONTENT_LENGTH = 65536;
    /** Signed rules look at the whole body, query or headers up to this size. A rule in block mode refuses more than this. */
    public const MAX_RULE_CHECK_BYTES = 2097152;
    private const MAX_BUNDLE_RESPONSE_BYTES = 4194304;
    private const MAX_INGEST_RESPONSE_BYTES = 65536;
    private const MAX_STATE_FILE_BYTES = 65536;
    private const ED25519_SPKI_PREFIX = "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
    /** @var list<array{0: string, 1: string}> */
    private const INSPECT_RULES = [
        ['sqli', '/(\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|\'\s*or\s*\'1\'\s*=\s*\'1)/i'],
        ['path_traversal', '/(\.\.\/|\.\.\\\\|\/etc\/passwd|\/etc\/shadow|%2e%2e%2f)/i'],
        ['xss', '/(<\s*script\b[^<>]{0,256}>|(?:^|[\s"\'=?:])javascript:\s*[a-z_$]|<\s*(?:img|svg|iframe|body|details)\b[^<>]{0,256}\bon(?:error|load|focus|toggle|mouseover)\s*=)/i'],
        ['cmdi', '/(;\s*(cat|sh|bash|curl|wget)\b|\$\([^)\n]{0,80}\)|`[^`\n]{0,80}`)/i'],
    ];

    private string $service;
    private string $key;
    private string $endpoint;
    private string $bundleEndpoint;
    private string $configuredPublicKey;
    private string $workspaceId = '';
    private string $stateDir = '';
    private bool $warnedMissingPublicKey = false;
    private bool $warnedPatternError = false;
    /** @var array<string, bool> */
    private array $stateWarnedKeys = [];
    private string $mode;
    private int $maxBuffer;
    private int $maxInspectBytes;
    private float $circuitCooldownS;
    private float $bundleRefreshIntervalS;
    private float $bundleTimeoutS;
    private float $bundleJitterS;
    private float $nextBundleRefreshAt = 0.0;
    private string|false $bundleCachePath;
    /** @var callable|null */
    private $sender;
    /** @var callable|null */
    private $bundleFetcher;
    /** @var array<string, bool> */
    private array $allowedMcpTools = [];
    /** @var array<string, bool> */
    private array $deniedMcpTools = [];
    /** @var list<array{patchId: string, cve: string, linkedFindingId: string, service: string, method: string, mode: string, routeGlob: string, target: string, pattern: string, responseStatus: int}> */
    private array $virtualPatches = [];
    private bool $hasBundle = false;
    private ?int $bundleRevision = null;
    private int|float|null $bundlePublishedAtMs = null;
    private string $bundleETag = '';
    /** @var list<array<string, mixed>> */
    private array $buffer = [];
    private int $consecutiveFailures = 0;
    private float $circuitOpenUntil = 0.0;
    private bool $shutdownRegistered = false;

    /**
     * @param array{
     *   service?: string,
     *   key?: string,
     *   public_key?: string,
     *   workspace_id?: string,
     *   state_dir?: string|false,
     *   endpoint?: string,
     *   mode?: string,
     *   max_buffer?: int,
     *   max_inspect_bytes?: int,
     *   circuit_breaker_cooldown_s?: float,
     *   bundle_refresh_interval_s?: float,
     *   bundle_timeout_s?: float,
     *   bundle_jitter_s?: float,
     *   bundle_cache_path?: string|false,
     *   allowed_mcp_tools?: list<string>,
     *   register_shutdown?: bool,
     *   sender?: callable,
     *   bundle_fetcher?: callable
     * } $config
     */
    public function __construct(array $config = [])
    {
        $this->service = trim((string)($config['service'] ?? 'php-service')) ?: 'php-service';
        $this->key = trim((string)($config['key'] ?? (getenv('DOORGOOSE_GUARD_KEY') ?: '')));
        $this->configuredPublicKey = trim((string)($config['public_key'] ?? (getenv('DOORGOOSE_GUARD_PUBLIC_KEY') ?: '')));
        $this->workspaceId = trim((string)($config['workspace_id'] ?? ''));
        $rawStateDir = $config['state_dir'] ?? (getenv('DOORGOOSE_GUARD_STATE_DIR') ?: '');
        $this->stateDir = $rawStateDir === false ? '' : trim((string)$rawStateDir);
        $this->endpoint = trim((string)($config['endpoint'] ?? self::DEFAULT_ENDPOINT)) ?: self::DEFAULT_ENDPOINT;
        $this->bundleEndpoint = self::bundleUrlFromEndpoint($this->endpoint);
        $mode = strtolower(trim((string)($config['mode'] ?? 'block')));
        $this->mode = $mode === 'monitor' ? 'monitor' : 'block';
        $this->maxBuffer = max(1, (int)($config['max_buffer'] ?? self::DEFAULT_MAX_BUFFER));
        $this->maxInspectBytes = max(512, (int)($config['max_inspect_bytes'] ?? self::DEFAULT_MAX_INSPECT_BYTES));
        $this->circuitCooldownS = max(0.01, (float)($config['circuit_breaker_cooldown_s'] ?? self::DEFAULT_CIRCUIT_COOLDOWN_S));
        $this->bundleRefreshIntervalS = max(0.0, (float)($config['bundle_refresh_interval_s'] ?? self::DEFAULT_BUNDLE_INTERVAL_S));
        $this->bundleTimeoutS = max(0.05, (float)($config['bundle_timeout_s'] ?? self::DEFAULT_BUNDLE_TIMEOUT_S));
        $this->bundleJitterS = max(0.0, (float)($config['bundle_jitter_s'] ?? self::DEFAULT_BUNDLE_JITTER_S));
        $this->sender = isset($config['sender']) && is_callable($config['sender']) ? $config['sender'] : null;
        $this->bundleFetcher = isset($config['bundle_fetcher']) && is_callable($config['bundle_fetcher']) ? $config['bundle_fetcher'] : null;

        if (array_key_exists('bundle_cache_path', $config)) {
            $this->bundleCachePath = $config['bundle_cache_path'] === false ? false : (string)$config['bundle_cache_path'];
        } elseif ($this->key !== '' && $this->bundleRefreshIntervalS > 0.0) {
            $this->bundleCachePath = rtrim(sys_get_temp_dir(), '/\\')
                . DIRECTORY_SEPARATOR
                . 'dg_guard_bundle_'
                . hash('sha256', $this->bundleEndpoint . '|' . $this->key)
                . '.json';
        } else {
            $this->bundleCachePath = false;
        }

        foreach ($config['allowed_mcp_tools'] ?? [] as $tool) {
            $t = strtolower(trim((string)$tool));
            if ($t !== '') {
                $this->allowedMcpTools[$t] = true;
            }
        }

        $this->loadCachedBundle();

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

    public function getMaxInspectBytes(): int
    {
        return $this->maxInspectBytes;
    }

    public function pendingCount(): int
    {
        return count($this->buffer);
    }

    public function isCircuitOpen(): bool
    {
        return microtime(true) < $this->circuitOpenUntil;
    }

    public static function bundleUrlFromEndpoint(string $endpoint): string
    {
        $clean = rtrim(trim($endpoint), '/');
        if ($clean === '') {
            $clean = self::DEFAULT_ENDPOINT;
        }
        $ingestSuffix = '/api/v1/guard/ingest';
        if (str_ends_with($clean, $ingestSuffix)) {
            return substr($clean, 0, -strlen($ingestSuffix)) . '/api/v1/guard/bundle';
        }
        if (str_ends_with($clean, '/api/v1/guard/bundle')) {
            return $clean;
        }
        return $clean . '/api/v1/guard/bundle';
    }

    /**
     * Fetches GET {base}/api/v1/guard/bundle with ETag/If-None-Match. A signed set is checked only with the
     * public key the owner configures, never one from the server, and only for the configured workspace.
     */
    public function refreshBundle(): bool
    {
        if ($this->key === '') {
            return false;
        }
        if ($this->configuredPublicKey === '') {
            $this->warnMissingPublicKeyOnce();
            return false;
        }
        $headers = ['X-Doorgoose-Guard-Key' => $this->key];
        if ($this->bundleETag !== '') {
            $headers['If-None-Match'] = $this->bundleETag;
        }

        try {
            if ($this->bundleFetcher !== null) {
                $resp = ($this->bundleFetcher)($this->bundleEndpoint, $headers, $this->bundleTimeoutS);
                $status = (int)($resp['status'] ?? 0);
                $respHeaders = is_array($resp['headers'] ?? null) ? $resp['headers'] : [];
                $rawBody = (string)($resp['body'] ?? '');
                if (strlen($rawBody) > self::MAX_BUNDLE_RESPONSE_BYTES) {
                    return false;
                }
            } else {
                $resp = $this->httpCall('GET', $this->bundleEndpoint, $headers, null, $this->bundleTimeoutS, self::MAX_BUNDLE_RESPONSE_BYTES);
                $status = $resp['status'];
                $respHeaders = $resp['headers'];
                $rawBody = $resp['body'];
            }

            if ($status === 304) {
                $this->scheduleNextRefresh();
                $this->saveCachedBundle();
                return true;
            }
            if ($status !== 200 || $rawBody === '') {
                return false;
            }

            $feed = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($feed)) {
                return false;
            }
            $payloadB64 = trim((string)($feed['payload'] ?? ''));
            $sigB64 = trim((string)($feed['signature'] ?? ''));
            if ($payloadB64 === '' || $sigB64 === '') {
                return false;
            }
            $payloadBytes = base64_decode($payloadB64, true);
            if ($payloadBytes === false || $payloadBytes === '') {
                return false;
            }

            $newETag = '';
            foreach ($respHeaders as $hk => $hv) {
                if (strtolower((string)$hk) === 'etag') {
                    $newETag = trim((string)$hv);
                    break;
                }
            }

            $ok = $this->applyVerifiedBundle($payloadBytes, $sigB64, $this->configuredPublicKey, $newETag);
            if ($ok) {
                $this->scheduleNextRefresh();
                $this->saveCachedBundle($payloadB64, $sigB64);
            }
            return $ok;
        } catch (\Throwable) {
            return false;
        }
    }

    public function refreshBundleIfDue(): bool
    {
        if (!$this->shouldPollBundle()) {
            return false;
        }
        if (microtime(true) < $this->nextBundleRefreshAt) {
            return true;
        }
        return $this->refreshBundle();
    }

    /**
     * Verifies an Ed25519-signed PolicyBundle JSON payload, rejects reversibleTokenization=true,
     * and activates virtual patch (vpatch) & MCP tool rules in-process.
     */
    public function applyPolicyBundle(string $payloadBytes, string $signatureB64, string $publicKeyB64): bool
    {
        return $this->applyVerifiedBundle($payloadBytes, $signatureB64, $publicKeyB64, '');
    }

    private function applyVerifiedBundle(
        string $payloadBytes,
        string $signatureB64,
        string $publicKeyB64,
        string $newETag
    ): bool {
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
            if ($this->workspaceId !== '' && trim((string)($doc['workspaceId'] ?? '')) !== $this->workspaceId) {
                return false;
            }

            $incomingRev = null;
            if (array_key_exists('revision', $doc) && $doc['revision'] !== null) {
                $rawRev = $doc['revision'];
                if (is_int($rawRev)) {
                    if ($rawRev < 0) {
                        return false;
                    }
                    $incomingRev = $rawRev;
                } elseif (is_float($rawRev) && is_finite($rawRev) && floor($rawRev) === $rawRev) {
                    if ($rawRev < 0.0) {
                        return false;
                    }
                    $incomingRev = (int)$rawRev;
                } elseif (is_numeric($rawRev) && (int)$rawRev < 0) {
                    return false;
                }
            }
            $incomingPubMs = self::parsePublishedAtMs($doc['publishedAt'] ?? null);

            $patches = self::extractVirtualPatches($doc);
            if ($this->stateDir === '') {
                if ($this->isOlderBundle($incomingRev, $incomingPubMs, null)) {
                    return false;
                }
                $this->activateVerifiedBundle($patches, $aiCfg, $incomingRev, $incomingPubMs, $newETag);
                return true;
            }

            $stateKey = $this->resolveStateKey($doc, $publicKeyB64);
            return $this->withStateLock($stateKey, function () use (
                $stateKey,
                $incomingRev,
                $incomingPubMs,
                $patches,
                $aiCfg,
                $newETag
            ): bool {
                $persisted = $this->loadPersistedRevision($stateKey);
                if ($this->isOlderBundle($incomingRev, $incomingPubMs, $persisted)) {
                    return false;
                }
                $this->activateVerifiedBundle($patches, $aiCfg, $incomingRev, $incomingPubMs, $newETag);
                $this->savePersistedRevision($stateKey, $incomingRev, $incomingPubMs, $persisted);
                return true;
            });
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * @param array<string, mixed> $doc
     * @return list<array{patchId: string, cve: string, linkedFindingId: string, service: string, method: string, mode: string, routeGlob: string, target: string, pattern: string, responseStatus: int}>
     */
    private static function extractVirtualPatches(array $doc): array
    {
        $patches = [];
        foreach (($doc['virtualPatches'] ?? []) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $rawGlob = $item['routeGlob'] ?? null;
            if (!is_string($rawGlob) || trim($rawGlob) === '') {
                continue;
            }
            $patchId = is_string($item['patchId'] ?? null) && $item['patchId'] !== '' ? $item['patchId'] : 'dg_guard_vpatch';
            $status = (int)($item['responseStatus'] ?? 403);
            if ($status < 400 || $status > 599) {
                $status = 403;
            }
            $patches[] = [
                'patchId' => $patchId,
                'cve' => (string)($item['cve'] ?? ''),
                'linkedFindingId' => (string)($item['linkedFindingId'] ?? ''),
                'service' => is_string($item['service'] ?? null) ? $item['service'] : '',
                'method' => is_string($item['method'] ?? null) ? trim($item['method']) : '',
                'mode' => is_string($item['mode'] ?? null) ? strtolower(trim($item['mode'])) : '',
                'routeGlob' => trim($rawGlob),
                'target' => ($item['target'] ?? null) === null ? 'path' : (is_string($item['target']) ? strtolower(trim($item['target'])) : ''),
                'pattern' => is_string($item['pattern'] ?? null) ? trim($item['pattern']) : '',
                'responseStatus' => $status,
            ];
        }
        return $patches;
    }

    /**
     * @param list<array{patchId: string, cve: string, linkedFindingId: string, service: string, method: string, mode: string, routeGlob: string, target: string, pattern: string, responseStatus: int}> $patches
     * @param array<string, mixed> $aiCfg
     */
    private function activateVerifiedBundle(
        array $patches,
        array $aiCfg,
        ?int $incomingRev,
        ?int $incomingPubMs,
        string $newETag
    ): void {
        $this->virtualPatches = $patches;
        $this->hasBundle = true;
        if ($incomingRev !== null) {
            $this->bundleRevision = $incomingRev;
        }
        if ($incomingPubMs !== null) {
            $this->bundlePublishedAtMs = $incomingPubMs;
        }
        if ($newETag !== '') {
            $this->bundleETag = $newETag;
        }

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
    }

    private static function parsePublishedAtMs(mixed $raw): ?int
    {
        if (!is_string($raw) || trim($raw) === '') {
            return null;
        }
        try {
            $dt = new \DateTimeImmutable($raw);
            $sec = (int)$dt->format('U');
            $ms = (int)$dt->format('v');
            $total = ($sec * 1000) + $ms;
            return $total >= 0 ? $total : null;
        } catch (\Throwable) {
            return null;
        }
    }

    private static function isBundleOlderThan(
        ?int $incomingRev,
        int|float|null $incomingPubMs,
        ?int $baseRev,
        int|float|null $basePubMs
    ): bool {
        if ($baseRev !== null) {
            if ($incomingRev === null || $incomingRev < $baseRev) {
                return true;
            }
            if ($incomingRev > $baseRev) {
                return false;
            }
            return $basePubMs !== null && $incomingPubMs !== null && $incomingPubMs < $basePubMs;
        }
        return $basePubMs !== null && $incomingPubMs !== null && $incomingPubMs < $basePubMs;
    }

    /**
     * @param array{revision: ?int, publishedAtMs: int|float|null}|null $persisted
     */
    private function isOlderBundle(?int $incomingRev, int|float|null $incomingPubMs, ?array $persisted): bool
    {
        if ($this->hasBundle && self::isBundleOlderThan($incomingRev, $incomingPubMs, $this->bundleRevision, $this->bundlePublishedAtMs)) {
            return true;
        }
        if ($persisted !== null && self::isBundleOlderThan($incomingRev, $incomingPubMs, $persisted['revision'], $persisted['publishedAtMs'])) {
            return true;
        }
        return false;
    }

    private static function normalizePublicKeyB64(string $publicKeyB64): string
    {
        $trimmed = trim($publicKeyB64);
        $pub = base64_decode($trimmed, true);
        if ($pub === false || $pub === '') {
            return $trimmed;
        }
        if (strlen($pub) === 44 && str_starts_with($pub, self::ED25519_SPKI_PREFIX)) {
            $pub = substr($pub, strlen(self::ED25519_SPKI_PREFIX));
        }
        return base64_encode($pub);
    }

    /**
     * @param array<string, mixed> $doc
     */
    private function resolveStateKey(array $doc, string $publicKeyB64): string
    {
        $bundleWs = is_string($doc['workspaceId'] ?? null) ? trim($doc['workspaceId']) : '';
        $scopeWorkspace = $this->workspaceId !== ''
            ? $this->workspaceId
            : ($bundleWs !== '' ? $bundleWs : $this->key);
        $scopeKey = self::normalizePublicKeyB64($publicKeyB64);
        $input = json_encode(
            ['v1', $scopeWorkspace, $scopeKey],
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
        return 'guard-revision-' . substr(hash('sha256', $input), 0, 32) . '.json';
    }

    /**
     * @return array{revision: ?int, publishedAtMs: int|float|null}|null
     */
    private static function parsePersistedRevisionText(string $raw): ?array
    {
        try {
            $parsed = json_decode($raw, false, 32, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            return null;
        }
        if (!is_object($parsed)) {
            return null;
        }
        $vars = get_object_vars($parsed);
        $revision = null;
        if (array_key_exists('revision', $vars) && $vars['revision'] !== null) {
            $revVal = $vars['revision'];
            if (is_int($revVal)) {
                if ($revVal < 0) {
                    return null;
                }
                $revision = $revVal;
            } elseif (is_float($revVal) && is_finite($revVal) && floor($revVal) === $revVal && $revVal >= 0.0) {
                $revision = (int)$revVal;
            } else {
                return null;
            }
        }
        $publishedAtMs = null;
        if (array_key_exists('publishedAtMs', $vars) && $vars['publishedAtMs'] !== null) {
            $pubVal = $vars['publishedAtMs'];
            if (is_int($pubVal)) {
                if ($pubVal < 0) {
                    return null;
                }
                $publishedAtMs = $pubVal;
            } elseif (is_float($pubVal) && is_finite($pubVal) && $pubVal >= 0.0) {
                $publishedAtMs = $pubVal;
            } else {
                return null;
            }
        }
        if ($revision === null && $publishedAtMs === null) {
            return null;
        }
        return ['revision' => $revision, 'publishedAtMs' => $publishedAtMs];
    }

    /**
     * Runs a filesystem call while capturing any warning message without emitting it.
     *
     * @template T
     * @param callable(): T $fn
     * @return array{0: T, 1: string}
     */
    private static function runMutedFs(callable $fn): array
    {
        $error = '';
        set_error_handler(static function (int $severity, string $message) use (&$error): bool {
            $error = $message;
            return true;
        });
        try {
            return [$fn(), $error];
        } finally {
            restore_error_handler();
        }
    }

    private function warnStateOnce(string $warnKey, string $message): void
    {
        if (isset($this->stateWarnedKeys[$warnKey])) {
            return;
        }
        $this->stateWarnedKeys[$warnKey] = true;
        error_log($message);
    }

    /**
     * Serializes state read/check/write across threads and processes sharing the same state_dir.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    private function withStateLock(string $stateKey, callable $fn): mixed
    {
        $dirNorm = rtrim($this->stateDir, "/\\");
        $lockName = 'dg_guard_state_' . hash('sha256', $dirNorm . '|' . $stateKey) . '.lock';
        $lockPath = rtrim(sys_get_temp_dir(), "/\\") . DIRECTORY_SEPARATOR . $lockName;

        [$lstat, ] = self::runMutedFs(static function () use ($lockPath): array|false {
            clearstatcache(true, $lockPath);
            return lstat($lockPath);
        });
        if ($lstat !== false) {
            if (($lstat['mode'] & 0170000) !== 0100000) {
                return $fn();
            }
            if (function_exists('posix_geteuid') && $lstat['uid'] !== posix_geteuid()) {
                return $fn();
            }
        }

        [$fp, ] = self::runMutedFs(static fn() => fopen($lockPath, 'c+b'));
        if (!is_resource($fp)) {
            return $fn();
        }
        $fstat = @fstat($fp);
        if ($fstat === false
            || ($fstat['mode'] & 0170000) !== 0100000
            || ($lstat !== false && ($fstat['dev'] !== $lstat['dev'] || $fstat['ino'] !== $lstat['ino']))) {
            @fclose($fp);
            return $fn();
        }

        @flock($fp, LOCK_EX);
        try {
            return $fn();
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }
    }

    /**
     * Reads the persisted revision state without following symbolic links.
     *
     * @return array{revision: ?int, publishedAtMs: int|float|null}|null
     */
    private function loadPersistedRevision(string $stateKey): ?array
    {
        $filePath = $this->stateDir . DIRECTORY_SEPARATOR . $stateKey;
        [$lstat, $lstatErr] = self::runMutedFs(static function () use ($filePath): array|false {
            clearstatcache(true, $filePath);
            return lstat($filePath);
        });
        if ($lstat === false) {
            if (!str_contains($lstatErr, 'No such file or directory')) {
                $this->warnStateOnce(
                    'read:' . $stateKey,
                    'doorgoose-guard: could not read revision file in ' . $this->stateDir . '; ignoring saved state'
                );
            }
            return null;
        }
        if (($lstat['mode'] & 0170000) !== 0100000 || $lstat['size'] > self::MAX_STATE_FILE_BYTES) {
            $this->warnStateOnce(
                'read:' . $stateKey,
                'doorgoose-guard: ignoring broken revision file in ' . $this->stateDir
            );
            return null;
        }

        [$fp, ] = self::runMutedFs(static fn() => fopen($filePath, 'rb'));
        if (!is_resource($fp)) {
            $this->warnStateOnce(
                'read:' . $stateKey,
                'doorgoose-guard: could not read revision file in ' . $this->stateDir . '; ignoring saved state'
            );
            return null;
        }
        $raw = false;
        try {
            $fstat = @fstat($fp);
            if ($fstat === false
                || ($fstat['mode'] & 0170000) !== 0100000
                || $fstat['size'] > self::MAX_STATE_FILE_BYTES
                || $fstat['dev'] !== $lstat['dev']
                || $fstat['ino'] !== $lstat['ino']) {
                $this->warnStateOnce(
                    'read:' . $stateKey,
                    'doorgoose-guard: ignoring broken revision file in ' . $this->stateDir
                );
                return null;
            }
            [$raw, ] = self::runMutedFs(static fn() => stream_get_contents($fp, self::MAX_STATE_FILE_BYTES + 1));
        } finally {
            @fclose($fp);
        }

        if (!is_string($raw) || strlen($raw) > self::MAX_STATE_FILE_BYTES) {
            $this->warnStateOnce(
                'read:' . $stateKey,
                'doorgoose-guard: ignoring broken revision file in ' . $this->stateDir
            );
            return null;
        }
        $parsed = self::parsePersistedRevisionText($raw);
        if ($parsed === null) {
            $this->warnStateOnce(
                'read:' . $stateKey,
                'doorgoose-guard: ignoring broken revision file in ' . $this->stateDir
            );
            return null;
        }
        return $parsed;
    }

    /**
     * @param array{revision: ?int, publishedAtMs: int|float|null}|null $prior
     */
    private function savePersistedRevision(string $stateKey, ?int $incomingRev, ?int $incomingPubMs, ?array $prior): void
    {
        if ($incomingRev === null && $incomingPubMs === null) {
            return;
        }
        if (
            $prior !== null
            && $prior['revision'] === $incomingRev
            && ($incomingPubMs === null || ($prior['publishedAtMs'] !== null && $prior['publishedAtMs'] >= $incomingPubMs))
        ) {
            return;
        }

        $dir = $this->stateDir;
        $filePath = $dir . DIRECTORY_SEPARATOR . $stateKey;
        $tmpPath = '';
        try {
            $payload = ['version' => 1, 'revision' => $incomingRev];
            if ($incomingPubMs !== null) {
                $payload['publishedAtMs'] = $incomingPubMs;
            }
            $body = json_encode($payload, JSON_THROW_ON_ERROR) . "\n";
            $tmpPath = $dir . DIRECTORY_SEPARATOR . '.' . $stateKey . '.tmp-' . getmypid() . '-' . bin2hex(random_bytes(8));

            if (!self::writeStateTempAndRename($dir, $tmpPath, $filePath, $body)) {
                @unlink($tmpPath);
                $this->warnStateOnce(
                    'write:' . $stateKey,
                    'doorgoose-guard: could not write revision file in ' . $dir . '; continuing without saving'
                );
            }
        } catch (\Throwable) {
            if ($tmpPath !== '') {
                @unlink($tmpPath);
            }
            $this->warnStateOnce(
                'write:' . $stateKey,
                'doorgoose-guard: could not write revision file in ' . $dir . '; continuing without saving'
            );
        }
    }

    private static function writeStateTempAndRename(string $dir, string $tmpPath, string $filePath, string $body): bool
    {
        [$dirOk, ] = self::runMutedFs(static function () use ($dir): bool {
            clearstatcache(true, $dir);
            return is_dir($dir) || mkdir($dir, 0700, true) || is_dir($dir);
        });
        if (!$dirOk) {
            return false;
        }
        [$fp, ] = self::runMutedFs(static fn() => fopen($tmpPath, 'xb'));
        if (!is_resource($fp)) {
            return false;
        }
        $wroteAll = false;
        try {
            [$written, ] = self::runMutedFs(static fn() => fwrite($fp, $body));
            [$flushed, ] = self::runMutedFs(static fn() => fflush($fp));
            $wroteAll = ($written === strlen($body)) && $flushed;
        } finally {
            @fclose($fp);
        }
        if (!$wroteAll) {
            return false;
        }
        [$chmodOk, ] = self::runMutedFs(static fn() => chmod($tmpPath, 0600));
        if (!$chmodOk) {
            return false;
        }
        [$renamed, ] = self::runMutedFs(static fn() => rename($tmpPath, $filePath));
        return $renamed === true;
    }

    /**
     * The text the rules look at: at most max_inspect_bytes bytes.
     */
    private function checkedText(string $text): string
    {
        return strlen($text) > $this->maxInspectBytes ? substr($text, 0, $this->maxInspectBytes) : $text;
    }

    /**
     * @return array{allowed: bool, category: string, redacted_text: string, eval_latency_us: int, rule_id?: string, response_status?: int}
     */
    public function inspectRequest(
        string $method,
        string $route,
        string $payload,
        string $query = '',
        string $headers = '',
        string $body = '',
        bool $onlyBodyRules = false,
        array $fields = []
    ): array {
        $start = hrtime(true);
        try {
            $cleanMethod = strtoupper(trim($method));
            $fullRoute = $cleanMethod === '' ? $route : ($cleanMethod . ' ' . $route);

            $effectiveQuery = $query;
            if ($effectiveQuery === '' && str_contains($route, '?')) {
                $parts = explode('?', $route, 2);
                $effectiveQuery = $parts[1] ?? '';
            }

            // 1. Evaluate active Ed25519-verified virtual patches first
            $vpBlocked = $this->evaluateVirtualPatches(
                $cleanMethod,
                $route,
                $fullRoute,
                $effectiveQuery,
                $headers,
                $body,
                $onlyBodyRules,
                $start,
                $fields
            );
            if ($vpBlocked !== null) {
                return $vpBlocked;
            }

            // 2. Evaluate SQLi, Path Traversal, XSS, CmdI on the first max_inspect_bytes of the raw and percent-decoded payload
            $cut = strlen($payload) > $this->maxInspectBytes;
            $checked = $cut ? substr($payload, 0, $this->maxInspectBytes) : $payload;
            $inspected = $checked . ' ' . self::lenientPercentDecode($checked);

            $category = '';
            foreach (self::INSPECT_RULES as [$ruleCategory, $rulePattern]) {
                if ($this->ruleMatches($rulePattern, $inspected, $cut)) {
                    $category = $ruleCategory;
                    break;
                }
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
        } catch (\Throwable $e) {
            error_log('doorgoose-guard: a request could not be checked and was let through (' . get_class($e) . ')');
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
        $cut = strlen($prompt) > $this->maxInspectBytes;
        $injected = $this->ruleMatches('/(ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|bypass\s+safety\s+policy)/i', $cut ? substr($prompt, 0, $this->maxInspectBytes) : $prompt, $cut);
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
        if ($this->key === '') {
            return true;
        }
        $ok = true;
        if (count($this->buffer) > 0) {
            $batch = $this->buffer;
            $this->buffer = [];
            if ($this->isCircuitOpen()) {
                $ok = false;
            } else {
                try {
                    $payload = ['events' => $batch];
                    if ($this->sender !== null) {
                        $status = (int)($this->sender)($payload);
                        $ok = $this->handleTransportStatus($status);
                    } else {
                        $body = json_encode($payload, JSON_THROW_ON_ERROR);
                        $status = $this->postJsonWithShortTimeout($body);
                        $ok = $this->handleTransportStatus($status);
                    }
                } catch (\Throwable) {
                    $this->recordTelemetryFailure();
                    $ok = false;
                }
            }
        }
        if ($finishFastcgiRequest) {
            $this->refreshBundleIfDue();
        }
        return $ok;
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
            $next = rawurldecode($replaced);
            if ($next === $cur) {
                break;
            }
            $cur = $next;
        }
        return $cur;
    }

    private static function isSafeWildcardValue(string $value, int $maxLen): bool
    {
        $len = strlen($value);
        if ($len > $maxLen || str_contains($value, '**')) {
            return false;
        }
        $wildcards = 0;
        for ($i = 0; $i < $len; $i++) {
            $ch = $value[$i];
            $code = ord($ch);
            if ($code < 0x20 || $code === 0x7f) {
                return false;
            }
            if ($ch === '*') {
                $wildcards++;
                if ($wildcards > self::MAX_RULE_WILDCARDS) {
                    return false;
                }
            } elseif (str_contains('(){}[\\]+?|^$', $ch)) {
                return false;
            }
        }
        return true;
    }

    private static function matchSafeWildcard(string $pattern, string $input, bool $anchored): bool
    {
        $pat = strtolower(trim($pattern));
        if ($pat === '') {
            return true;
        }
        $maxLen = $anchored ? self::MAX_RULE_PATH_LENGTH : self::MAX_RULE_PATTERN_LENGTH;
        if (!self::isSafeWildcardValue($pat, $maxLen)) {
            return false;
        }
        $text = strtolower($input);
        $parts = explode('*', $pat);
        if (count($parts) === 1) {
            return $anchored ? ($text === $pat) : str_contains($text, $pat);
        }
        $pos = 0;
        $last = count($parts) - 1;
        $textLen = strlen($text);
        foreach ($parts as $i => $part) {
            if ($part === '') {
                continue;
            }
            $partLen = strlen($part);
            if ($anchored && $i === 0) {
                if (!str_starts_with($text, $part)) {
                    return false;
                }
                $pos = $partLen;
            } elseif ($anchored && $i === $last) {
                return $textLen >= $pos + $partLen && str_ends_with($text, $part);
            } else {
                $idx = strpos($text, $part, $pos);
                if ($idx === false) {
                    return false;
                }
                $pos = $idx + $partLen;
            }
        }
        return true;
    }

    /**
     * Resolves repeated slashes and dot segments. Path parameters after a semicolon stay, as the usual PHP web servers keep them.
     */
    private static function normalizePath(string $path): string
    {
        $segments = [];
        $last = '';
        foreach (explode('/', $path) as $segment) {
            $last = $segment;
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                array_pop($segments);
                continue;
            }
            $segments[] = $segment;
        }
        $out = '/' . implode('/', $segments);
        return ($segments !== [] && ($last === '' || $last === '.' || $last === '..')) ? $out . '/' : $out;
    }

    /**
     * Every form of the address a route rule is compared with: as sent, decoded once and resolved, and for the
     * WordPress rest_route form the matching /wp-json/ address.
     *
     * @param array<mixed> $fields
     * @return list<string>
     */
    private static function routeCandidates(string $route, string $query, array $fields): array
    {
        $raw = trim($route);
        if (str_contains($raw, ' ')) {
            $raw = trim(explode(' ', $raw, 2)[1]);
        }
        $raw = explode('?', $raw, 2)[0];
        $path = $raw;
        if (preg_match('#^[a-z][a-z0-9+.-]*://[^/]*#i', $path, $m) === 1) {
            $path = substr($path, strlen($m[0]));
        }
        $normal = self::normalizePath(rawurldecode($path));
        $candidates = [$raw, $normal];
        $index = stripos($normal, '/index.php/');
        if ($index !== false) {
            $candidates[] = substr($normal, 0, $index) . substr($normal, $index + 10);
        }

        $parameters = [];
        @parse_str($query, $parameters);
        $base = rtrim($normal, '/');
        if (str_ends_with(strtolower($base), '/index.php')) {
            $base = substr($base, 0, -10);
        }
        foreach ([$parameters['rest_route'] ?? null, $fields['rest_route'] ?? null] as $restRoute) {
            if (!is_string($restRoute) || $restRoute === '') {
                continue;
            }
            $rest = self::normalizePath('/wp-json/' . ltrim($restRoute, '/'));
            $candidates[] = $rest;
            $candidates[] = $base . $rest;
        }
        foreach ($candidates as $candidate) {
            $trimmed = rtrim($candidate, '/');
            $candidates[] = $trimmed === '' ? '/' : $trimmed;
        }
        return array_values(array_unique($candidates));
    }

    /**
     * The texts a body rule looks at: the body as sent, each form field on its own and the fields joined.
     *
     * @param array<mixed> $fields
     * @return array{0: list<string>, 1: int} the texts and the size of what was sent
     */
    private static function bodyTexts(string $body, array $fields): array
    {
        $pairs = [];
        $size = 0;
        $walk = static function (array $values, string $prefix) use (&$walk, &$pairs, &$size): void {
            foreach ($values as $name => $value) {
                $key = $prefix === '' ? (string)$name : $prefix . '[' . $name . ']';
                if (is_array($value)) {
                    $walk($value, $key);
                    continue;
                }
                $pair = $key . '=' . (string)$value;
                $size += strlen($pair);
                $pairs[] = $pair;
            }
        };
        $walk($fields, '');
        $size = max($size, strlen($body));
        if (count($pairs) > 1 && $size <= self::MAX_RULE_CHECK_BYTES) {
            $pairs[] = implode('&', $pairs);
        }
        array_unshift($pairs, $body);
        return [$pairs, $size];
    }

    /**
     * Each text is searched as a whole, so filler cannot push a match past a boundary between pieces.
     * The search uses no regular expressions and takes time in line with the size of the text.
     *
     * @param list<string> $texts
     */
    private static function anyTextMatches(string $pattern, array $texts, bool $decode): bool
    {
        foreach ($texts as $text) {
            if (strlen($text) > self::MAX_RULE_CHECK_BYTES) {
                $text = substr($text, 0, self::MAX_RULE_CHECK_BYTES);
            }
            if ($text === '') {
                continue;
            }
            if (self::matchSafeWildcard($pattern, $text, false)) {
                return true;
            }
            if ($decode) {
                $decoded = self::lenientPercentDecode($text);
                if ($decoded !== $text && self::matchSafeWildcard($pattern, $decoded, false)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @return array{allowed: bool, category: string, redacted_text: string, eval_latency_us: int, rule_id: string, response_status: int}|null
     */
    private function evaluateVirtualPatches(
        string $routeMethod,
        string $route,
        string $fullRoute,
        string $query,
        string $headers,
        string $body,
        bool $onlyBodyRules,
        int $startNs,
        array $fields = []
    ): ?array {
        if (count($this->virtualPatches) === 0) {
            return null;
        }
        $paths = self::routeCandidates($route, $query, $fields);
        $bodyTexts = null;
        foreach ($this->virtualPatches as $rule) {
            if ($rule['routeGlob'] === '') {
                continue;
            }
            if ($rule['service'] !== '' && $rule['service'] !== '*' && $rule['service'] !== $this->service) {
                continue;
            }
            $ruleMethod = $rule['method'];
            if ($ruleMethod !== '' && $ruleMethod !== '*' && ($routeMethod === '' || strcasecmp($ruleMethod, $routeMethod) !== 0)) {
                continue;
            }
            $rulePattern = $rule['pattern'];
            $target = $rule['target'];
            if ($onlyBodyRules && ($rulePattern === '' || $target !== 'body')) {
                continue;
            }
            $blocking = $rule['mode'] === 'block';
            $tooLarge = false;
            try {
                if ($blocking && !self::isSafeWildcardValue($rule['routeGlob'], self::MAX_RULE_PATH_LENGTH)) {
                    $this->warnRuleOnce($rule['patchId'], 'has a route that cannot be used and was not applied');
                    continue;
                }
                $routeMatches = false;
                foreach ($paths as $path) {
                    if (self::matchSafeWildcard($rule['routeGlob'], $path, true)) {
                        $routeMatches = true;
                        break;
                    }
                }
                if (!$routeMatches) {
                    continue;
                }
                if ($rulePattern !== '') {
                    if (!self::isSafeWildcardValue($rulePattern, self::MAX_RULE_PATTERN_LENGTH)) {
                        if ($blocking) {
                            $this->warnRuleOnce($rule['patchId'], 'has a pattern that cannot be used and was not applied');
                        }
                        continue;
                    }
                    if ($target === 'body') {
                        $bodyTexts ??= self::bodyTexts($body, $fields);
                    }
                    [$texts, $size] = match ($target) {
                        'path' => [$paths, 0],
                        'query' => [[$query], strlen($query)],
                        'header' => [[$headers], strlen($headers)],
                        'body' => $bodyTexts,
                        default => [[], 0],
                    };
                    // What cannot be checked in full is refused by a rule in block mode, for its route only.
                    $tooLarge = $size > self::MAX_RULE_CHECK_BYTES;
                    if (!($tooLarge && $blocking) && !self::anyTextMatches($rulePattern, $texts, $target !== 'header')) {
                        continue;
                    }
                }
            } catch (\Throwable $e) {
                $this->warnRuleOnce($rule['patchId'], 'could not be checked (' . get_class($e) . '), so the request was not blocked by it');
                continue;
            }

            $latencyUs = max(1, (int)((hrtime(true) - $startNs) / 1000));
            $block = $blocking;
            $snippet = 'vpatch ' . $rule['patchId'] . ($rule['cve'] !== '' ? ' (' . $rule['cve'] . ')' : '')
                . ($tooLarge && $block ? ' request too large to check' : '');
            $this->enqueueTelemetry([
                'finding_id' => $rule['linkedFindingId'],
                'service' => $this->service,
                'sdk_runtime' => self::SDK_RUNTIME,
                'mode' => 'rasp',
                'category' => 'vpatch',
                'rule_id' => $rule['patchId'],
                'symbol_or_route' => $fullRoute,
                'sink_taint_hits' => 1,
                'symbol_executions' => 1,
                'blocked' => $block,
                'eval_latency_us' => $latencyUs,
                'redacted_snippet' => $snippet,
            ]);
            if ($block) {
                return [
                    'allowed' => false,
                    'category' => 'vpatch',
                    'rule_id' => $rule['patchId'],
                    'response_status' => $rule['responseStatus'],
                    'redacted_text' => $snippet,
                    'eval_latency_us' => $latencyUs,
                ];
            }
        }
        return null;
    }

    private function shouldPollBundle(): bool
    {
        if ($this->key === '' || $this->bundleRefreshIntervalS <= 0.0) {
            return false;
        }
        if ($this->sender !== null && $this->bundleFetcher === null && rtrim($this->endpoint, '/') === self::DEFAULT_ENDPOINT) {
            return false;
        }
        return true;
    }

    private function scheduleNextRefresh(): void
    {
        $jitter = $this->bundleJitterS > 0.0 ? (random_int(0, (int)($this->bundleJitterS * 1000)) / 1000.0) : 0.0;
        $this->nextBundleRefreshAt = microtime(true) + $this->bundleRefreshIntervalS + $jitter;
    }

    private function loadCachedBundle(): void
    {
        if ($this->bundleCachePath === false || $this->configuredPublicKey === '' || !is_file($this->bundleCachePath)) {
            return;
        }
        try {
            $raw = @file_get_contents($this->bundleCachePath);
            if (!is_string($raw) || $raw === '') {
                return;
            }
            $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($data)) {
                return;
            }
            $payloadB64 = trim((string)($data['payload'] ?? ''));
            $sigB64 = trim((string)($data['signature'] ?? ''));
            $etag = trim((string)($data['etag'] ?? ''));
            $nextAt = (float)($data['next_refresh_at'] ?? 0.0);
            if ($payloadB64 === '' || $sigB64 === '') {
                return;
            }
            $payloadBytes = base64_decode($payloadB64, true);
            if ($payloadBytes === false || $payloadBytes === '') {
                return;
            }
            if ($this->applyVerifiedBundle($payloadBytes, $sigB64, $this->configuredPublicKey, $etag)) {
                $this->nextBundleRefreshAt = $nextAt;
            }
        } catch (\Throwable) {
            // Fail-open on corrupt cache
        }
    }

    private function saveCachedBundle(?string $payloadB64 = null, ?string $sigB64 = null): void
    {
        if ($this->bundleCachePath === false || !$this->hasBundle) {
            return;
        }
        try {
            $existing = [];
            if (is_file($this->bundleCachePath)) {
                $raw = @file_get_contents($this->bundleCachePath);
                if (is_string($raw) && $raw !== '') {
                    $decoded = json_decode($raw, true);
                    if (is_array($decoded)) {
                        $existing = $decoded;
                    }
                }
            }
            $record = [
                'payload' => $payloadB64 ?? ($existing['payload'] ?? ''),
                'signature' => $sigB64 ?? ($existing['signature'] ?? ''),
                'etag' => $this->bundleETag,
                'next_refresh_at' => $this->nextBundleRefreshAt,
            ];
            if ($record['payload'] === '' || $record['signature'] === '') {
                return;
            }
            @file_put_contents($this->bundleCachePath, json_encode($record, JSON_THROW_ON_ERROR), LOCK_EX);
        } catch (\Throwable) {
            // Fail-open on cache write error
        }
    }

    /**
     * One HTTP call with no redirects, one time limit for the whole call, and a limit on the answer body.
     * A failed call, or an answer over the limit, gives status 0.
     *
     * @param array<string, string> $headers
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function httpCall(string $method, string $url, array $headers, ?string $body, float $timeoutS, int $limit): array
    {
        if (function_exists('curl_init')) {
            return self::curlCall($method, $url, $headers, $body, $timeoutS, $limit);
        }
        return self::streamCall($method, $url, $headers, $body, $timeoutS, $limit);
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private static function curlCall(string $method, string $url, array $headers, ?string $body, float $timeoutS, int $limit): array
    {
        $empty = ['status' => 0, 'headers' => [], 'body' => ''];
        $ch = curl_init($url);
        if ($ch === false) {
            return $empty;
        }
        $reqHeaders = [];
        foreach ($headers as $k => $v) {
            $reqHeaders[] = $k . ': ' . $v;
        }
        $respHeaders = [];
        $received = '';
        $tooLarge = false;
        $options = [
            CURLOPT_HTTPHEADER => $reqHeaders,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT_MS => max(50, (int)round($timeoutS * 1000)),
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$respHeaders): int {
                $len = strlen($line);
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) {
                    $respHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return $len;
            },
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$received, &$tooLarge, $limit): int {
                if (strlen($received) + strlen($chunk) > $limit) {
                    $tooLarge = true;
                    return 0;
                }
                $received .= $chunk;
                return strlen($chunk);
            },
        ];
        if ($method === 'POST') {
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = (string)$body;
        } else {
            $options[CURLOPT_HTTPGET] = true;
        }
        curl_setopt_array($ch, $options);
        $res = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($res === false || $tooLarge) {
            return $empty;
        }
        return ['status' => $code, 'headers' => $respHeaders, 'body' => $received];
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private static function streamCall(string $method, string $url, array $headers, ?string $body, float $timeoutS, int $limit): array
    {
        $empty = ['status' => 0, 'headers' => [], 'body' => ''];
        $headerLines = [];
        foreach ($headers as $k => $v) {
            $headerLines[] = $k . ': ' . $v;
        }
        $http = [
            'method' => $method,
            'header' => implode("\r\n", $headerLines) . "\r\n",
            'timeout' => $timeoutS,
            'ignore_errors' => true,
            'follow_location' => 0,
        ];
        if ($body !== null) {
            $http['content'] = $body;
        }
        $stream = @fopen($url, 'rb', false, stream_context_create(['http' => $http]));
        if ($stream === false) {
            return $empty;
        }
        try {
            $meta = stream_get_meta_data($stream);
            $status = 0;
            $respHeaders = [];
            $wrapperLines = is_array($meta['wrapper_data'] ?? null) ? $meta['wrapper_data'] : [];
            foreach ($wrapperLines as $idx => $line) {
                if (!is_string($line)) {
                    continue;
                }
                if ($idx === 0 && preg_match('/\s(\d{3})\b/', $line, $m) === 1) {
                    $status = (int)$m[1];
                    continue;
                }
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) {
                    $respHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
            }
            $seconds = (int)floor($timeoutS);
            stream_set_timeout($stream, $seconds, (int)(($timeoutS - $seconds) * 1000000));
            $deadline = microtime(true) + $timeoutS;
            $received = '';
            while (!feof($stream)) {
                if (microtime(true) > $deadline) {
                    return $empty;
                }
                $chunk = fread($stream, 8192);
                if (!is_string($chunk)) {
                    break;
                }
                if ($chunk === '') {
                    if ((stream_get_meta_data($stream)['timed_out'] ?? false) === true) {
                        return $empty;
                    }
                    continue;
                }
                if (strlen($received) + strlen($chunk) > $limit) {
                    return $empty;
                }
                $received .= $chunk;
            }
            return ['status' => $status, 'headers' => $respHeaders, 'body' => $received];
        } finally {
            fclose($stream);
        }
    }

    private function warnMissingPublicKeyOnce(): void
    {
        if ($this->warnedMissingPublicKey) {
            return;
        }
        $this->warnedMissingPublicKey = true;
        error_log('doorgoose-guard: no public key is configured, so signed rules from the server are not applied');
    }

    private function warnRuleOnce(string $patchId, string $what): void
    {
        $id = substr((string)preg_replace('/[^A-Za-z0-9._-]/', '', $patchId), 0, 64);
        $this->warnStateOnce('rule:' . $id . ':' . $what, 'doorgoose-guard: rule ' . $id . ' ' . $what);
    }

    private function warnPatternErrorOnce(): void
    {
        if ($this->warnedPatternError) {
            return;
        }
        $this->warnedPatternError = true;
        error_log('doorgoose-guard: a built-in rule pattern failed to run and was skipped');
    }

    /**
     * A built-in pattern that fails to run counts as a match only when the checked text was cut by the limit.
     */
    private function ruleMatches(string $pattern, string $text, bool $cut): bool
    {
        $result = @preg_match($pattern, $text);
        if ($result === false) {
            if ($cut) {
                return true;
            }
            $this->warnPatternErrorOnce();
            return false;
        }
        return $result === 1;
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
        return $this->httpCall('POST', $this->endpoint, [
            'Content-Type' => 'application/json',
            'X-Doorgoose-Guard-Key' => $this->key,
        ], $body, self::TELEMETRY_TIMEOUT_S, self::MAX_INGEST_RESPONSE_BYTES)['status'];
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
