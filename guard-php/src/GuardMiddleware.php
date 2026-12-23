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
            $method = method_exists($request, 'getMethod') ? (string)$request->getMethod() : 'GET';
            $uri = method_exists($request, 'getUri') ? $request->getUri() : null;
            $path = ($uri !== null && method_exists($uri, 'getPath')) ? (string)$uri->getPath() : '/';
            $query = ($uri !== null && method_exists($uri, 'getQuery')) ? (string)$uri->getQuery() : '';
            $target = $query !== '' ? ($path . '?' . $query) : $path;

            $decision = $this->guard->inspectRequest($method, $path, $target);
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
