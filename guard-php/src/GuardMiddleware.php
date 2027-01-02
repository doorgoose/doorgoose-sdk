<?php

declare(strict_types=1);

namespace Doorgoose\Guard;

/**
 * PSR-15 compatible HTTP server middleware for Doorgoose Mother Goose Guard (PHP 8.1+).
 *
 * Works with any PSR-7 ServerRequestInterface + PSR-15 RequestHandlerInterface
 * (Laravel, Symfony, Slim, Mezzio, Spiral) with zero third-party runtime dependencies
 * and strict fail-open guarantees.
 */
final class GuardMiddleware
{
    private Guard $guard;
    /** @var callable|null */
    private $blockedResponseFactory;

    /**
     * @param callable(int, array<string, string>, string): object|null $blockedResponseFactory
     */
    public function __construct(Guard $guard, ?callable $blockedResponseFactory = null)
    {
        $this->guard = $guard;
        $this->blockedResponseFactory = $blockedResponseFactory;
    }

    /**
     * PSR-15 process() entrypoint.
     *
     * @param object $request PSR-7 ServerRequestInterface
     * @param object $handler PSR-15 RequestHandlerInterface
     */
    public function process(object $request, object $handler): object
    {
        try {
            $method = strtoupper(trim(method_exists($request, 'getMethod') ? (string)$request->getMethod() : 'GET'));
            $uri = method_exists($request, 'getUri') ? $request->getUri() : null;
            $path = ($uri !== null && method_exists($uri, 'getPath')) ? (string)$uri->getPath() : '/';
            $query = ($uri !== null && method_exists($uri, 'getQuery')) ? (string)$uri->getQuery() : '';
            $target = $query !== '' ? ($path . '?' . $query) : $path;

            $headersLines = [];
            $contentType = '';
            $contentLen = 0;
            if (method_exists($request, 'getHeaders')) {
                $rawHeaders = $request->getHeaders();
                if (is_array($rawHeaders)) {
                    foreach ($rawHeaders as $hk => $hv) {
                        $val = is_array($hv) ? implode(', ', $hv) : (string)$hv;
                        $headersLines[] = $hk . ': ' . $val;
                        $lk = strtolower((string)$hk);
                        if ($lk === 'content-type') {
                            $contentType = $val;
                        } elseif ($lk === 'content-length') {
                            $contentLen = (int)$val;
                        }
                    }
                }
            }
            $headersText = implode("\n", $headersLines);

            $decision = $this->guard->inspectRequest($method, $path, $target, $query, $headersText);
            if ($decision['allowed']
                && in_array($method, ['POST', 'PUT', 'PATCH'], true)
                && self::isInspectableBodyContentType($contentType)
                && $contentLen <= Guard::MAX_BODY_CONTENT_LENGTH
                && method_exists($request, 'getBody')) {
                $stream = $request->getBody();
                $bodySnippet = '';
                if (is_string($stream)) {
                    $bodySnippet = substr($stream, 0, $this->guard->getMaxInspectBytes());
                } elseif (is_object($stream)) {
                    $bodySnippet = self::readBodySnippet($stream, $this->guard->getMaxInspectBytes());
                }
                if ($bodySnippet !== '') {
                    $decision = $this->guard->inspectRequest(
                        $method,
                        $path,
                        $bodySnippet,
                        $query,
                        $headersText,
                        $bodySnippet,
                        true
                    );
                }
            }

            if (!$decision['allowed']) {
                $status = (int)($decision['response_status'] ?? 403);
                $body = json_encode([
                    'error' => 'blocked_by_doorgoose_guard',
                    'category' => $decision['category'],
                    'ruleId' => $decision['rule_id'] ?? '',
                    'service' => $this->guard->getService(),
                ], JSON_THROW_ON_ERROR);
                $headers = ['Content-Type' => 'application/json'];

                if ($this->blockedResponseFactory !== null) {
                    return ($this->blockedResponseFactory)($status, $headers, $body);
                }
                return new GuardBlockedResponse($status, $headers, $body);
            }
        } catch (\Throwable) {
            // Strict fail-open invariant: middleware errors never disrupt application traffic.
        }

        return $handler->handle($request);
    }

    /**
     * Reads at most $max bytes of a body that can seek, in pieces, then moves back to where it was so the
     * app still gets the whole body. A body that cannot seek is not read.
     */
    private static function readBodySnippet(object $stream, int $max): string
    {
        foreach (['isSeekable', 'seek', 'tell', 'read'] as $method) {
            if (!method_exists($stream, $method)) {
                return '';
            }
        }
        if (!$stream->isSeekable()) {
            return '';
        }
        $start = $stream->tell();
        try {
            $buf = '';
            while (strlen($buf) < $max) {
                if (method_exists($stream, 'eof') && $stream->eof()) {
                    break;
                }
                $piece = (string)$stream->read(min(8192, $max - strlen($buf)));
                if ($piece === '') {
                    break;
                }
                $buf .= $piece;
            }
            return $buf;
        } finally {
            $stream->seek($start);
        }
    }

    private static function isInspectableBodyContentType(string $ct): bool
    {
        $lower = strtolower($ct);
        return str_contains($lower, 'application/json')
            || str_contains($lower, 'application/x-www-form-urlencoded')
            || str_contains($lower, 'text/plain');
    }
}

/**
 * Lightweight PSR-7-compatible blocked response used when no custom ResponseFactory is supplied.
 */
final class GuardBlockedResponse
{
    private int $statusCode;
    /** @var array<string, string> */
    private array $headers;
    private string $body;

    /**
     * @param array<string, string> $headers
     */
    public function __construct(int $statusCode, array $headers, string $body)
    {
        $this->statusCode = $statusCode;
        $this->headers = $headers;
        $this->body = $body;
    }

    public function getStatusCode(): int
    {
        return $this->statusCode;
    }

    /**
     * @return array<string, string>
     */
    public function getHeaders(): array
    {
        return $this->headers;
    }

    public function getBody(): string
    {
        return $this->body;
    }
}
