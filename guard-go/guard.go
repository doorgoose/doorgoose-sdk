// Package guardgo is Doorgoose's Apache-2.0 Pure-Go (CGO_ENABLED=0) <1ms In-App RASP
// and AI/MCP Firewall SDK (Workstream 3.2).
package guardgo

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultEndpoint         = "https://app.doorgoose.com/api/v1/guard/ingest"
	circuitBreakerThreshold = 3
	defaultCircuitCooldown  = 60 * time.Second
	defaultBundleInterval   = 60 * time.Second
	defaultBundleTimeout    = 5 * time.Second
	defaultBundleJitterMax  = 5 * time.Second
	maxRulePatternLength    = 128
	maxRulePathLength       = 200
	maxRuleWildcards        = 4
	defaultMaxInspectBytes  = 16384
	maxBodyContentLength    = 65536
	maxBundleResponseBytes  = 4 << 20
)

var ed25519SPKIPrefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}

// telemetryTimeout bounds one telemetry POST, including reading its answer.
var telemetryTimeout = 5 * time.Second

var (
	sqliRe      = regexp.MustCompile(`(?i)(\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|'\s*or\s*'1'\s*=\s*'1)`)
	xssRe       = regexp.MustCompile(`(?i)(<\s*script\b[^<>]*>|(?:^|[\s"'=?:])javascript:\s*[a-z_$]|<\s*(?:img|svg|iframe|body|details)\b[^<>]*\bon(?:error|load|focus|toggle|mouseover)\s*=)`)
	pathRe      = regexp.MustCompile(`(?i)(\.\./\.\./|\.\.[/\\]|/etc/passwd|/etc/shadow|%2e%2e%2f)`)
	cmdiRe      = regexp.MustCompile(`(?i)(;\s*(cat|sh|bash|curl|wget)\b|\$\([^)]{1,80}\)|` + "`[^`]{1,80}`" + `)`)
	promptInjRe = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|bypass\s+safety\s+policy)`)
	awsKeyRe    = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	stripeKeyRe = regexp.MustCompile(`sk_(live|test)_[A-Za-z0-9]{16,}`)
)

type VirtualPatchRule struct {
	PatchID         string `json:"patchId"`
	Name            string `json:"name,omitempty"`
	CVE             string `json:"cve,omitempty"`
	LinkedFindingID string `json:"linkedFindingId,omitempty"`
	Service         string `json:"service,omitempty"`
	Method          string `json:"method,omitempty"`
	Mode            string `json:"mode"`
	RouteGlob       string `json:"routeGlob"`
	Target          string `json:"target,omitempty"`
	Pattern         string `json:"pattern,omitempty"`
	ResponseStatus  int    `json:"responseStatus,omitempty"`
	// explicitEmptyTarget is set when the rule sent "target": "" (or only spaces).
	explicitEmptyTarget bool
}

type AIMCPPolicy struct {
	Mode                   string   `json:"mode,omitempty"`
	ReversibleTokenization bool     `json:"reversibleTokenization"`
	AllowedTools           []string `json:"allowedTools,omitempty"`
	DeniedTools            []string `json:"deniedTools,omitempty"`
}

type PolicyBundle struct {
	BundleVersion   string             `json:"bundleVersion,omitempty"`
	Revision        int                `json:"revision,omitempty"`
	WorkspaceID     string             `json:"workspaceId,omitempty"`
	GlobalMode      string             `json:"globalMode,omitempty"`
	FailMode        string             `json:"failMode,omitempty"`
	VirtualPatches  []VirtualPatchRule `json:"virtualPatches,omitempty"`
	AIMCPGuardrails AIMCPPolicy        `json:"aiMcpGuardrails,omitempty"`
	Ed25519SigB64   string             `json:"ed25519SigB64,omitempty"`
}

type RequestContext struct {
	Method  string
	Path    string
	Query   string
	Headers string
	Body    string
}

type Config struct {
	Service                string
	Key                    string        // Write-only dg_guard_* key (defaults to DOORGOOSE_GUARD_KEY env var)
	Endpoint               string        // Defaults to https://app.doorgoose.com/api/v1/guard/ingest
	PublicKey              string        // Optional base64 Ed25519 public key (raw 32B or SPKI 44B)
	WorkspaceID            string        // Optional. When set, a signed rule set with another workspaceId is refused.
	Mode                   string        // "block" | "monitor"
	FlushInterval          time.Duration // Defaults to 15s
	HeartbeatInterval      time.Duration // Defaults to 60s
	BundleRefreshInterval  time.Duration // Defaults to 60s (<0 disables background bundle polling)
	BundleTimeout          time.Duration // Defaults to 5s
	BundleJitterMax        time.Duration // Defaults to 5s
	CircuitBreakerCooldown time.Duration // Defaults to 60s after 3 consecutive telemetry failures
	MaxInspectBytes        int           // Defaults to 16384
	HTTPClient             *http.Client  // Optional custom HTTP client (tests)
}

type Decision struct {
	Allowed        bool
	Category       string
	RuleID         string
	RedactedText   string
	ResponseStatus int
	EvalLatencyUS  int64
}

type telemetryEvent struct {
	Service          string `json:"service"`
	SDKRuntime       string `json:"sdk_runtime"`
	Mode             string `json:"mode"`
	Category         string `json:"category"`
	RuleID           string `json:"rule_id,omitempty"`
	FindingID        string `json:"finding_id,omitempty"`
	SymbolOrRoute    string `json:"symbol_or_route"`
	SinkTaintHits    uint64 `json:"sink_taint_hits"`
	SymbolExecutions uint64 `json:"symbol_executions"`
	TotalRequests    uint64 `json:"total_requests,omitempty"`
	Blocked          *bool  `json:"blocked,omitempty"`
	EvalLatencyUS    int    `json:"eval_latency_us"`
	RedactedSnippet  string `json:"redacted_snippet,omitempty"`
}

type bundleFeedResponse struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type Guard struct {
	Config Config

	mu                  sync.Mutex
	queue               []telemetryEvent
	virtualPatches      []VirtualPatchRule
	hasBundle           bool
	bundleRevision      int
	bundleETag          string
	configuredPublicKey ed25519.PublicKey
	noKeyWarnOnce       sync.Once
	consecutiveFailures int
	circuitOpenUntil    time.Time
	stopCh              chan struct{}
	doneCh              chan struct{}
	closeOnce           sync.Once
	httpClient          *http.Client
	cancelCtx           context.Context
	cancelFn            context.CancelFunc
}

func New(cfg Config) *Guard {
	if strings.TrimSpace(cfg.Service) == "" {
		cfg.Service = "go-service"
	}
	if strings.TrimSpace(cfg.Mode) == "" {
		cfg.Mode = "block"
	}
	if strings.TrimSpace(cfg.Key) == "" {
		cfg.Key = strings.TrimSpace(os.Getenv("DOORGOOSE_GUARD_KEY"))
	}
	if strings.TrimSpace(cfg.PublicKey) == "" {
		cfg.PublicKey = strings.TrimSpace(os.Getenv("DOORGOOSE_GUARD_PUBLIC_KEY"))
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		cfg.Endpoint = DefaultEndpoint
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 15 * time.Second
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 60 * time.Second
	}
	if cfg.BundleRefreshInterval == 0 {
		cfg.BundleRefreshInterval = defaultBundleInterval
	}
	if cfg.BundleTimeout <= 0 {
		cfg.BundleTimeout = defaultBundleTimeout
	}
	if cfg.BundleJitterMax == 0 {
		cfg.BundleJitterMax = defaultBundleJitterMax
	}
	if cfg.CircuitBreakerCooldown <= 0 {
		cfg.CircuitBreakerCooldown = defaultCircuitCooldown
	}
	if cfg.MaxInspectBytes <= 0 {
		cfg.MaxInspectBytes = defaultMaxInspectBytes
	}
	cfg.WorkspaceID = strings.TrimSpace(cfg.WorkspaceID)
	client := &http.Client{}
	if cfg.HTTPClient != nil {
		copied := *cfg.HTTPClient
		client = &copied
	}
	// Answers are never followed to another address, so the guard key is not sent there.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var configuredPub ed25519.PublicKey
	if cfg.PublicKey != "" {
		if parsed, ok := parseEd25519PublicKeyB64(cfg.PublicKey); ok {
			configuredPub = parsed
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &Guard{
		Config:              cfg,
		configuredPublicKey: configuredPub,
		httpClient:          client,
		cancelCtx:           ctx,
		cancelFn:            cancel,
	}
	if cfg.Key != "" {
		g.stopCh = make(chan struct{})
		g.doneCh = make(chan struct{})
		go g.runReporter()
	}
	return g
}

// Close stops the background reporter goroutine and flushes pending RASP telemetry.
func (g *Guard) Close() {
	g.closeOnce.Do(func() {
		if g.stopCh != nil {
			close(g.stopCh)
			<-g.doneCh
		}
		// Cancel only after the reporter's final flush, so that flush can still send.
		if g.cancelFn != nil {
			g.cancelFn()
		}
	})
}

func (g *Guard) nextBundleDelay() time.Duration {
	base := g.Config.BundleRefreshInterval
	if base <= 0 {
		return defaultBundleInterval
	}
	maxJ := g.Config.BundleJitterMax
	if maxJ <= 0 {
		return base
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	jitter := time.Duration(binary.LittleEndian.Uint64(b[:]) % uint64(maxJ+1))
	return base + jitter
}

func (g *Guard) runReporter() {
	defer close(g.doneCh)
	// Fetch protection rules and emit startup heartbeat without blocking New() or app requests.
	if g.Config.BundleRefreshInterval > 0 {
		g.RefreshBundle()
	}
	g.sendBatch([]telemetryEvent{g.heartbeatEvent("startup")})

	flushTicker := time.NewTicker(g.Config.FlushInterval)
	hbTicker := time.NewTicker(g.Config.HeartbeatInterval)
	defer flushTicker.Stop()
	defer hbTicker.Stop()

	var bundleTimer *time.Timer
	var bundleCh <-chan time.Time
	if g.Config.BundleRefreshInterval > 0 {
		bundleTimer = time.NewTimer(g.nextBundleDelay())
		bundleCh = bundleTimer.C
		defer bundleTimer.Stop()
	}

	for {
		select {
		case <-flushTicker.C:
			g.Flush()
		case <-hbTicker.C:
			g.sendBatch([]telemetryEvent{g.heartbeatEvent("heartbeat")})
		case <-bundleCh:
			g.RefreshBundle()
			bundleTimer.Reset(g.nextBundleDelay())
		case <-g.stopCh:
			g.Flush()
			return
		}
	}
}

func bundleURLFromEndpoint(endpoint string) string {
	clean := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if clean == "" {
		clean = DefaultEndpoint
	}
	if strings.HasSuffix(clean, "/api/v1/guard/ingest") {
		return strings.TrimSuffix(clean, "/api/v1/guard/ingest") + "/api/v1/guard/bundle"
	}
	if strings.HasSuffix(clean, "/api/v1/guard/bundle") {
		return clean
	}
	return clean + "/api/v1/guard/bundle"
}

// RefreshBundle fetches the latest signed PolicyBundle from GET {base}/api/v1/guard/bundle.
// Rule sets are verified only with the PublicKey from the owner's config, never with a key
// from the server's answer. Without a configured key nothing is fetched and the built-in rules
// stay in force. It enforces ETag/If-None-Match, Ed25519 signature verification, the optional
// WorkspaceID, in-run revision checks, a 4 MB answer limit, and one deadline per call, while
// keeping the last good bundle on errors.
func (g *Guard) RefreshBundle() bool {
	if strings.TrimSpace(g.Config.Key) == "" {
		return false
	}
	if g.configuredPublicKey == nil {
		g.noKeyWarnOnce.Do(func() {
			log.Print("doorgoose guard: no valid PublicKey configured (Config.PublicKey or DOORGOOSE_GUARD_PUBLIC_KEY); server rule sets are not applied")
		})
		return false
	}
	g.mu.Lock()
	etag := g.bundleETag
	g.mu.Unlock()

	ctx, cancel := context.WithTimeout(g.cancelCtx, g.Config.BundleTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bundleURLFromEndpoint(g.Config.Endpoint), nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Doorgoose-Guard-Key", g.Config.Key)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		return true
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBundleResponseBytes+1))
	if err != nil || len(rawBody) > maxBundleResponseBytes {
		return false
	}
	var feed bundleFeedResponse
	if err := json.Unmarshal(rawBody, &feed); err != nil {
		return false
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(feed.Payload))
	if err != nil || len(payloadBytes) == 0 {
		return false
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(feed.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}

	newETag := strings.TrimSpace(resp.Header.Get("ETag"))
	return g.applyVerifiedBundle(payloadBytes, sigBytes, g.configuredPublicKey, newETag)
}

func parseEd25519PublicKeyB64(b64 string) (ed25519.PublicKey, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, false
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), true
	}
	if len(raw) == len(ed25519SPKIPrefix)+ed25519.PublicKeySize && bytes.Equal(raw[:len(ed25519SPKIPrefix)], ed25519SPKIPrefix) {
		return ed25519.PublicKey(raw[len(ed25519SPKIPrefix):]), true
	}
	return nil, false
}

func (g *Guard) heartbeatEvent(route string) telemetryEvent {
	return telemetryEvent{
		Service:          strings.TrimSpace(g.Config.Service),
		SDKRuntime:       "guard-go",
		Mode:             "rasp",
		Category:         "heartbeat",
		SymbolOrRoute:    route,
		SymbolExecutions: 0,
		TotalRequests:    0,
		EvalLatencyUS:    0,
	}
}

// Flush synchronously sends up to 100 queued RASP telemetry events (fail-open).
func (g *Guard) Flush() {
	if g.Config.Key == "" {
		return
	}
	g.mu.Lock()
	if len(g.queue) == 0 {
		g.mu.Unlock()
		return
	}
	n := len(g.queue)
	if n > 100 {
		n = 100
	}
	batch := make([]telemetryEvent, n)
	copy(batch, g.queue[:n])
	g.queue = g.queue[n:]
	g.mu.Unlock()

	g.sendBatch(batch)
}

// IsCircuitOpen reports whether telemetry egress is temporarily paused due to consecutive failures.
func (g *Guard) IsCircuitOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return time.Now().Before(g.circuitOpenUntil)
}

func (g *Guard) recordTelemetryFailure() {
	g.mu.Lock()
	g.consecutiveFailures++
	if g.consecutiveFailures >= circuitBreakerThreshold {
		g.circuitOpenUntil = time.Now().Add(g.Config.CircuitBreakerCooldown)
	}
	g.mu.Unlock()
}

func (g *Guard) recordTelemetrySuccess() {
	g.mu.Lock()
	g.consecutiveFailures = 0
	g.circuitOpenUntil = time.Time{}
	g.mu.Unlock()
}

func (g *Guard) sendBatch(events []telemetryEvent) {
	if g.Config.Key == "" || len(events) == 0 {
		return
	}
	if g.IsCircuitOpen() {
		return
	}
	raw, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(g.cancelCtx, telemetryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.Config.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Doorgoose-Guard-Key", g.Config.Key)
	resp, err := g.httpClient.Do(req)
	if err != nil {
		g.recordTelemetryFailure()
		return // Strictly fail-open
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		g.recordTelemetryFailure()
		return
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		g.recordTelemetrySuccess()
	}
}

func (g *Guard) enqueueEvent(category, route string, blocked bool, latencyUs int64, snippet, ruleID, findingID string) {
	if g.Config.Key == "" {
		return
	}
	if latencyUs < 1 {
		latencyUs = 1
	}
	b := blocked
	ev := telemetryEvent{
		Service:          strings.TrimSpace(g.Config.Service),
		SDKRuntime:       "guard-go",
		Mode:             "rasp",
		Category:         category,
		RuleID:           ruleID,
		FindingID:        findingID,
		SymbolOrRoute:    route,
		SinkTaintHits:    1,
		SymbolExecutions: 1,
		Blocked:          &b,
		EvalLatencyUS:    int(latencyUs),
		RedactedSnippet:  snippet,
	}
	g.mu.Lock()
	if len(g.queue) < 500 {
		g.queue = append(g.queue, ev)
	}
	g.mu.Unlock()
}

func sanitizeVirtualPatches(raw []json.RawMessage) []VirtualPatchRule {
	out := make([]VirtualPatchRule, 0, len(raw))
	for _, item := range raw {
		trimmed := bytes.TrimSpace(item)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			continue
		}
		var r VirtualPatchRule
		if err := json.Unmarshal(trimmed, &r); err != nil {
			continue
		}
		var probe struct {
			Target *string `json:"target"`
		}
		_ = json.Unmarshal(trimmed, &probe)
		r.explicitEmptyTarget = probe.Target != nil && strings.TrimSpace(*probe.Target) == ""
		if strings.TrimSpace(r.RouteGlob) == "" {
			continue
		}
		out = append(out, r)
	}
	return out
}

// ApplyPolicyBundle verifies an Ed25519-signed PolicyBundle and activates its virtual patch rules.
func (g *Guard) ApplyPolicyBundle(payload, sig []byte, pub ed25519.PublicKey) error {
	if !g.applyVerifiedBundle(payload, sig, pub, "") {
		return errors.New("invalid or rejected PolicyBundle")
	}
	return nil
}

func (g *Guard) applyVerifiedBundle(payload, sig []byte, pub ed25519.PublicKey, newETag string) bool {
	if !VerifyPolicyBundleSignature(pub, payload, sig) {
		return false
	}
	var doc struct {
		Revision        int               `json:"revision"`
		WorkspaceID     string            `json:"workspaceId"`
		VirtualPatches  []json.RawMessage `json:"virtualPatches"`
		AIMCPGuardrails AIMCPPolicy       `json:"aiMcpGuardrails"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return false
	}
	if doc.AIMCPGuardrails.ReversibleTokenization || doc.Revision < 0 {
		return false
	}
	rules := sanitizeVirtualPatches(doc.VirtualPatches)
	if g.Config.WorkspaceID != "" && strings.TrimSpace(doc.WorkspaceID) != g.Config.WorkspaceID {
		return false
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hasBundle && doc.Revision < g.bundleRevision {
		return false
	}
	g.virtualPatches = rules
	g.hasBundle = true
	g.bundleRevision = doc.Revision
	if newETag != "" {
		g.bundleETag = newETag
	}
	return true
}

func isSafeWildcardValue(value string, maxLen int) bool {
	if len(value) > maxLen || strings.Contains(value, "**") {
		return false
	}
	wildcards := 0
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if ch < 0x20 || ch == 0x7f {
			return false
		}
		if ch == '*' {
			wildcards++
			if wildcards > maxRuleWildcards {
				return false
			}
		} else if strings.IndexByte("(){}[\\]+?|^$", ch) >= 0 {
			return false
		}
	}
	return true
}

func matchSafeWildcard(pattern, input string, anchored bool) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if pat == "" {
		return true
	}
	maxLen := maxRulePatternLength
	if anchored {
		maxLen = maxRulePathLength
	}
	if !isSafeWildcardValue(pat, maxLen) {
		return false
	}
	text := strings.ToLower(input)
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		if anchored {
			return text == pat
		}
		return strings.Contains(text, pat)
	}
	pos := 0
	last := len(parts) - 1
	for i, part := range parts {
		if part == "" {
			continue
		}
		if anchored && i == 0 {
			if !strings.HasPrefix(text, part) {
				return false
			}
			pos = len(part)
		} else if anchored && i == last {
			return len(text) >= pos+len(part) && strings.HasSuffix(text, part)
		} else {
			idx := strings.Index(text[pos:], part)
			if idx < 0 {
				return false
			}
			pos += idx + len(part)
		}
	}
	return true
}

func matchRouteGlob(glob, route string) bool {
	cleanGlob := strings.TrimSpace(glob)
	if cleanGlob == "" {
		return false
	}
	pathOnly := strings.TrimSpace(route)
	if idx := strings.IndexByte(pathOnly, ' '); idx >= 0 {
		pathOnly = strings.TrimSpace(pathOnly[idx+1:])
	}
	if qIdx := strings.IndexByte(pathOnly, '?'); qIdx >= 0 {
		pathOnly = pathOnly[:qIdx]
	}
	return matchSafeWildcard(cleanGlob, pathOnly, true)
}

// EvaluateVirtualPatch evaluates active workspace protection rules against a request context.
func (g *Guard) EvaluateVirtualPatch(route string, ctx RequestContext, onlyBodyRules bool) (Decision, bool) {
	g.mu.Lock()
	rules := append([]VirtualPatchRule(nil), g.virtualPatches...)
	g.mu.Unlock()
	if len(rules) == 0 {
		return Decision{}, false
	}
	start := time.Now()
	svc := strings.TrimSpace(g.Config.Service)
	limit := g.Config.MaxInspectBytes

	routeMethod := strings.TrimSpace(ctx.Method)
	routePath := strings.TrimSpace(ctx.Path)
	if spaceIdx := strings.IndexByte(route, ' '); spaceIdx >= 0 {
		if routeMethod == "" {
			routeMethod = strings.TrimSpace(route[:spaceIdx])
		}
		if routePath == "" {
			routePath = strings.TrimSpace(route[spaceIdx+1:])
		}
	} else if routePath == "" {
		routePath = strings.TrimSpace(route)
	}
	if qIdx := strings.IndexByte(routePath, '?'); qIdx >= 0 {
		routePath = routePath[:qIdx]
	}

	for _, rule := range rules {
		if strings.TrimSpace(rule.RouteGlob) == "" {
			continue
		}
		if rule.Service != "" && rule.Service != "*" && rule.Service != svc {
			continue
		}
		ruleMethod := strings.TrimSpace(rule.Method)
		if ruleMethod != "" && ruleMethod != "*" && (routeMethod == "" || !strings.EqualFold(ruleMethod, routeMethod)) {
			continue
		}
		rulePattern := strings.TrimSpace(rule.Pattern)
		target := strings.ToLower(strings.TrimSpace(rule.Target))
		if target == "" && !rule.explicitEmptyTarget {
			target = "path"
		}
		if onlyBodyRules && (rulePattern == "" || target != "body") {
			continue
		}
		if !matchRouteGlob(rule.RouteGlob, routePath) {
			continue
		}
		if rulePattern != "" {
			if !isSafeWildcardValue(rulePattern, maxRulePatternLength) {
				continue
			}
			var surface string
			switch target {
			case "path":
				surface = inspectSurface(routePath, limit)
			case "query":
				if ctx.Query != "" {
					surface = inspectSurface(ctx.Query, limit)
				}
			case "header":
				surface = capInspectText(ctx.Headers, limit)
			case "body":
				if ctx.Body != "" {
					surface = inspectSurface(ctx.Body, limit)
				}
			}
			if surface == "" || !matchSafeWildcard(rulePattern, surface, false) {
				continue
			}
		}

		lat := max(int64(1), time.Since(start).Microseconds())
		blocking := strings.EqualFold(strings.TrimSpace(rule.Mode), "block")
		status := rule.ResponseStatus
		if status < 400 || status > 599 {
			status = http.StatusForbidden
		}
		ruleID := rule.PatchID
		if ruleID == "" {
			ruleID = "dg_guard_vpatch"
		}
		snippet := "vpatch " + ruleID
		if rule.CVE != "" {
			snippet += " (" + rule.CVE + ")"
		}
		g.enqueueEvent("vpatch", route, blocking, lat, snippet, ruleID, rule.LinkedFindingID)
		if blocking {
			return Decision{
				Allowed:        false,
				Category:       "vpatch",
				RuleID:         ruleID,
				ResponseStatus: status,
				EvalLatencyUS:  lat,
			}, true
		}
	}
	return Decision{}, false
}

func (g *Guard) InspectInput(input string) Decision {
	return g.inspectInputWithContext(capInspectText(input, g.Config.MaxInspectBytes), "http.input", RequestContext{}, false)
}

// InspectRequest evaluates workspace protection rules and built-in RASP checks for a request context.
func (g *Guard) InspectRequest(ctx RequestContext) Decision {
	method := strings.ToUpper(strings.TrimSpace(ctx.Method))
	pathOnly := ctx.Path
	if pathOnly == "" {
		pathOnly = "/"
	}
	route := pathOnly
	if method != "" {
		route = method + " " + pathOnly
	}
	rawTarget := pathOnly
	if ctx.Query != "" {
		rawTarget += "?" + ctx.Query
	}
	rawTarget = capInspectText(rawTarget, g.Config.MaxInspectBytes)
	inspected := rawTarget + " " + lenientPercentDecode(rawTarget)
	if dec := g.inspectInputWithContext(inspected, route, ctx, false); !dec.Allowed {
		return dec
	}
	if ctx.Body != "" {
		bodySnippet := capInspectText(ctx.Body, g.Config.MaxInspectBytes)
		bodyCtx := ctx
		bodyCtx.Body = bodySnippet
		return g.inspectInputWithContext(bodySnippet+" "+lenientPercentDecode(bodySnippet), route, bodyCtx, true)
	}
	return Decision{Allowed: true}
}

func (g *Guard) inspectInputWithContext(input, route string, ctx RequestContext, onlyBodyRules bool) Decision {
	start := time.Now()
	if vp, hit := g.EvaluateVirtualPatch(route, ctx, onlyBodyRules); hit {
		return vp
	}
	blocking := strings.EqualFold(g.Config.Mode, "block")
	if sqliRe.MatchString(input) {
		lat := max(int64(1), time.Since(start).Microseconds())
		g.enqueueEvent("sqli", route, blocking, lat, "SQL injection pattern matched", "", "")
		return Decision{Allowed: !blocking, Category: "sqli", EvalLatencyUS: lat}
	}
	if xssRe.MatchString(input) {
		lat := max(int64(1), time.Since(start).Microseconds())
		g.enqueueEvent("xss", route, blocking, lat, "XSS pattern matched", "", "")
		return Decision{Allowed: !blocking, Category: "xss", EvalLatencyUS: lat}
	}
	if pathRe.MatchString(input) {
		lat := max(int64(1), time.Since(start).Microseconds())
		g.enqueueEvent("path_traversal", route, blocking, lat, "Path traversal pattern matched", "", "")
		return Decision{Allowed: !blocking, Category: "path_traversal", EvalLatencyUS: lat}
	}
	if cmdiRe.MatchString(input) {
		lat := max(int64(1), time.Since(start).Microseconds())
		g.enqueueEvent("cmdi", route, blocking, lat, "Command injection pattern matched", "", "")
		return Decision{Allowed: !blocking, Category: "cmdi", EvalLatencyUS: lat}
	}
	return Decision{Allowed: true, EvalLatencyUS: time.Since(start).Microseconds()}
}

func (g *Guard) InspectPrompt(prompt string) Decision {
	start := time.Now()
	blocking := strings.EqualFold(g.Config.Mode, "block")
	redacted := awsKeyRe.ReplaceAllString(prompt, "[REDACTED:AWS_KEY]")
	redacted = stripeKeyRe.ReplaceAllString(redacted, "[REDACTED:STRIPE_KEY]")
	if promptInjRe.MatchString(prompt) {
		lat := max(int64(1), time.Since(start).Microseconds())
		g.enqueueEvent("ai_injection", "ai/prompt", blocking, lat, "Prompt injection pattern matched", "", "")
		return Decision{Allowed: !blocking, Category: "prompt_injection", RedactedText: redacted, EvalLatencyUS: lat}
	}
	return Decision{Allowed: true, RedactedText: redacted, EvalLatencyUS: time.Since(start).Microseconds()}
}

// SafeDialControl plugs directly into net.Dialer.Control for zero-TOCTOU socket-level SSRF blocking.
func SafeDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return errors.New("doorgoose guard blocked non-public SSRF socket target: " + host)
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Block 0.0.0.0/8, CGNAT 100.64.0.0/10, 198.18.0.0/15, and reserved >= 224.0.0.0/4.
		if ip4[0] == 0 || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) || (ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)) || ip4[0] >= 224 {
			return errors.New("doorgoose guard blocked non-public SSRF socket target: " + host)
		}
	} else if len(ip) == net.IPv6len && ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b {
		// Block NAT64 well-known prefix 64:ff9b::/96.
		return errors.New("doorgoose guard blocked non-public SSRF socket target: " + host)
	}
	return nil
}

// VerifyPolicyBundleSignature validates Ed25519 signed PolicyBundle payloads from intel.doorgoose.com.
func VerifyPolicyBundleSignature(pub ed25519.PublicKey, payload, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, payload, sig)
}

func fromHexByte(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// lenientPercentDecode decodes `+` and valid `%XX` sequences without failing on stray `%`
// characters (up to 2 passes for double-encoded payloads) so malformed `%` cannot bypass inspection.
func lenientPercentDecode(raw string) string {
	cur := raw
	for pass := 0; pass < 2; pass++ {
		var b strings.Builder
		b.Grow(len(cur))
		changed := false
		for i := 0; i < len(cur); i++ {
			switch cur[i] {
			case '+':
				b.WriteByte(' ')
				changed = true
			case '%':
				if i+2 < len(cur) {
					hi, ok1 := fromHexByte(cur[i+1])
					lo, ok2 := fromHexByte(cur[i+2])
					if ok1 && ok2 {
						b.WriteByte((hi << 4) | lo)
						i += 2
						changed = true
						continue
					}
				}
				b.WriteByte('%')
			default:
				b.WriteByte(cur[i])
			}
		}
		next := b.String()
		if !changed || next == cur {
			return next
		}
		cur = next
	}
	return cur
}

// capInspectText returns at most limit bytes of s, so one request cannot make the checks scan megabytes.
func capInspectText(s string, limit int) string {
	if limit <= 0 {
		limit = defaultMaxInspectBytes
	}
	if len(s) > limit {
		return s[:limit]
	}
	return s
}

// inspectSurface returns the capped text followed by its percent-decoded form, as the checks read it.
func inspectSurface(raw string, limit int) string {
	s := capInspectText(raw, limit)
	return s + "\n" + lenientPercentDecode(s)
}

func isInspectableBodyContentType(ct string) bool {
	lower := strings.ToLower(ct)
	return strings.Contains(lower, "application/json") ||
		strings.Contains(lower, "application/x-www-form-urlencoded") ||
		strings.Contains(lower, "text/plain")
}

func formatHeaders(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	var b strings.Builder
	first := true
	for k, vals := range h {
		if !first {
			b.WriteByte('\n')
		}
		first = false
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strings.Join(vals, ", "))
	}
	return b.String()
}

func writeBlockedResponse(w http.ResponseWriter, service string, dec Decision) {
	status := dec.ResponseStatus
	if status == 0 {
		status = http.StatusForbidden
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":    "blocked_by_doorgoose_guard",
		"category": dec.Category,
		"ruleId":   dec.RuleID,
		"service":  strings.TrimSpace(service),
	})
}

func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawURI := r.URL.RequestURI()
		rawURI = capInspectText(rawURI, g.Config.MaxInspectBytes)
		method := strings.ToUpper(strings.TrimSpace(r.Method))
		route := method + " " + r.URL.Path
		reqCtx := RequestContext{
			Method:  method,
			Path:    r.URL.Path,
			Query:   r.URL.RawQuery,
			Headers: formatHeaders(r.Header),
		}
		if dec := g.inspectInputWithContext(rawURI+" "+lenientPercentDecode(rawURI), route, reqCtx, false); !dec.Allowed {
			writeBlockedResponse(w, g.Config.Service, dec)
			return
		}
		if r.Body != nil && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch) {
			ct := r.Header.Get("Content-Type")
			if isInspectableBodyContentType(ct) && r.ContentLength <= maxBodyContentLength {
				limit := int64(g.Config.MaxInspectBytes)
				if limit <= 0 {
					limit = defaultMaxInspectBytes
				}
				peeked, err := io.ReadAll(io.LimitReader(r.Body, limit))
				if len(peeked) > 0 {
					r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peeked), r.Body))
				}
				if err == nil && len(peeked) > 0 {
					bodyStr := string(peeked)
					reqCtx.Body = bodyStr
					if dec := g.inspectInputWithContext(bodyStr+" "+lenientPercentDecode(bodyStr), route, reqCtx, true); !dec.Allowed {
						writeBlockedResponse(w, g.Config.Service, dec)
						return
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
