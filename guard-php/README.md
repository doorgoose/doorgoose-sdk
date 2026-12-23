# Doorgoose Guard SDK for PHP (`doorgoose/guard`)

Apache-2.0 zero-dependency, sub-millisecond fail-open in-app RASP (SQLi, Path Traversal, XSS, SSRF, CmdI) and AI/MCP Runtime Firewall for PHP 8.1+ (Laravel, Symfony, PSR-15).

```php
<?php
use Doorgoose\Guard\Guard;

$guard = new Guard([
    'service' => 'billing-php',
    'mode' => 'block', // Reads DOORGOOSE_GUARD_KEY from environment
]);

$decision = $guard->inspectRequest($_SERVER['REQUEST_METHOD'], $_SERVER['PATH_INFO'] ?? '/', $_SERVER['QUERY_STRING'] ?? '');
if (!$decision['allowed']) {
    http_response_code(403);
    exit(json_encode(['error' => 'blocked_by_doorgoose_guard', 'category' => $decision['category']]));
}
```
