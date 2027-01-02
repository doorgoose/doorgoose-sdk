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
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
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
	vpatchMaxTextBytes      = 1 << 20
	vpatchPeekBytes         = 8 << 20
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
	PublishedAt     string             `json:"publishedAt,omitempty"`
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
	StateDir               string        // Optional folder where the highest accepted rule set revision is kept per workspace and key (defaults to DOORGOOSE_GUARD_STATE_DIR env var)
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

	mu                    sync.Mutex
	bundleMu              sync.Mutex
	queue                 []telemetryEvent
	virtualPatches        []VirtualPatchRule
	hasBundle             bool
	bundleRevision        *int64
	bundlePublishedAtMs   *int64
	bundleETag            string
	persistedRevisions    map[string]*persistedRevisionState
	stateWarnedKeys       map[string]struct{}
	configuredPublicKey   ed25519.PublicKey
	noKeyWarnOnce         sync.Once
	consecutiveFailures   int
	circuitOpenUntil      time.Time
	stopCh                chan struct{}
	doneCh                chan struct{}
	closeOnce             sync.Once
	httpClient            *http.Client
	cancelCtx             context.Context
	cancelFn              context.CancelFunc
	vpatchNotFullyChecked atomic.Int64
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
	if strings.TrimSpace(cfg.StateDir) == "" {
		cfg.StateDir = strings.TrimSpace(os.Getenv("DOORGOOSE_GUARD_STATE_DIR"))
	} else {
		cfg.StateDir = strings.TrimSpace(cfg.StateDir)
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
		Revision        *int64            `json:"revision"`
		PublishedAt     string            `json:"publishedAt"`
		WorkspaceID     string            `json:"workspaceId"`
		VirtualPatches  []json.RawMessage `json:"virtualPatches"`
		AIMCPGuardrails AIMCPPolicy       `json:"aiMcpGuardrails"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return false
	}
	if doc.AIMCPGuardrails.ReversibleTokenization {
		return false
	}
	if doc.Revision != nil && *doc.Revision < 0 {
		return false
	}
	if g.Config.WorkspaceID != "" && strings.TrimSpace(doc.WorkspaceID) != g.Config.WorkspaceID {
		return false
	}
	rules := sanitizeVirtualPatches(doc.VirtualPatches)
	incomingRev := doc.Revision
	incomingPubMs := parsePublishedAtMs(doc.PublishedAt)

	g.bundleMu.Lock()
	defer g.bundleMu.Unlock()

	var stateKey string
	var persisted *persistedRevisionState
	if g.Config.StateDir != "" {
		stateKey = resolveStateKey(g.Config.WorkspaceID, doc.WorkspaceID, g.Config.Key, pub)
		if stateKey != "" {
			persisted = g.loadPersistedRevisionLocked(stateKey)
		}
	}

	g.mu.Lock()
	isOlder := g.isOlderBundleInMemoryLocked(incomingRev, incomingPubMs) ||
		(persisted != nil && isBundleOlderThan(incomingRev, incomingPubMs, persisted.Revision, persisted.PublishedAtMs))
	if isOlder {
		g.mu.Unlock()
		return false
	}
	g.virtualPatches = rules
	g.hasBundle = true
	if incomingRev != nil {
		v := *incomingRev
		g.bundleRevision = &v
	}
	if incomingPubMs != nil {
		v := *incomingPubMs
		g.bundlePublishedAtMs = &v
	}
	if newETag != "" {
		g.bundleETag = newETag
	}
	g.mu.Unlock()

	if g.Config.StateDir != "" && stateKey != "" {
		g.savePersistedRevisionLocked(stateKey, incomingRev, incomingPubMs, persisted)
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
	// The route is a path already (query cut by requestRoute), so a space, ? or # in it is plain text.
	return matchSafeWildcard(cleanGlob, strings.TrimSpace(route), true)
}

// stripPathParams removes ";..." parts from every segment of a raw path, without decoding it.
func stripPathParams(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if semi := strings.IndexByte(s, ';'); semi >= 0 {
			segs[i] = s[:semi]
		}
	}
	return strings.Join(segs, "/")
}

// routeForms holds the forms of one request that route rules are matched against.
type routeForms struct {
	method  string
	raw     string
	cleaned string
	// rawPaths are matched with matchRouteGlob. The query is already cut.
	rawPaths []string
	// cleanPaths are decoded forms, matched as plain text, so a decoded ? or space stays part of the path.
	cleanPaths []string
}

// pathForms returns p, and p without its final slash when it has one.
func pathForms(p string) []string {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		return []string{p, strings.TrimSuffix(p, "/")}
	}
	return []string{p}
}

// requestRoute returns the method, the raw path, the cleaned path and every form a route glob is matched against.
func requestRoute(route string, ctx RequestContext) routeForms {
	routeMethod := strings.TrimSpace(ctx.Method)
	routePath := strings.TrimSpace(ctx.Path)
	rawRoute := strings.TrimSpace(route)
	// Text that starts with "/" is a path, so its spaces are part of the path and no method is cut from it.
	if !strings.HasPrefix(rawRoute, "/") {
		if spaceIdx := strings.IndexByte(rawRoute, ' '); spaceIdx >= 0 {
			if routeMethod == "" {
				routeMethod = strings.TrimSpace(rawRoute[:spaceIdx])
			}
			rawRoute = strings.TrimSpace(rawRoute[spaceIdx+1:])
		}
	}
	if routePath == "" {
		// Only a raw route string can still carry a query. A path given by the caller is used as it is.
		routePath = rawRoute
		if qIdx := strings.IndexByte(routePath, '?'); qIdx >= 0 {
			routePath = routePath[:qIdx]
		}
	}
	cleaned := cleanRoutePath(routePath)
	forms := routeForms{method: routeMethod, raw: routePath, cleaned: cleaned}
	forms.rawPaths = pathForms(routePath)
	forms.cleanPaths = append(pathForms(cleaned), pathForms(cleanRoutePathWith(routePath, true))...)
	return forms
}

// ruleTarget returns the lowercase target of a rule, where an unset target means the path.
func ruleTarget(rule VirtualPatchRule) string {
	target := strings.ToLower(strings.TrimSpace(rule.Target))
	if target == "" && !rule.explicitEmptyTarget {
		target = "path"
	}
	return target
}

// ruleMatchesRequest reports whether a rule's service, method and route glob match a request.
// The glob is matched against every path form. Pattern and target are not checked here.
func (g *Guard) ruleMatchesRequest(rule VirtualPatchRule, rf routeForms) bool {
	if strings.TrimSpace(rule.RouteGlob) == "" {
		return false
	}
	svc := strings.TrimSpace(g.Config.Service)
	if rule.Service != "" && rule.Service != "*" && rule.Service != svc {
		return false
	}
	ruleMethod := strings.TrimSpace(rule.Method)
	if ruleMethod != "" && ruleMethod != "*" && (rf.method == "" || !strings.EqualFold(ruleMethod, rf.method)) {
		return false
	}
	for _, p := range rf.rawPaths {
		if matchRouteGlob(rule.RouteGlob, p) {
			return true
		}
	}
	for _, p := range rf.cleanPaths {
		if matchSafeWildcard(rule.RouteGlob, p, true) {
			return true
		}
	}
	return false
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
	rf := requestRoute(route, ctx)
	for _, rule := range rules {
		if !g.ruleMatchesRequest(rule, rf) {
			continue
		}
		rulePattern := strings.TrimSpace(rule.Pattern)
		target := ruleTarget(rule)
		if onlyBodyRules && (rulePattern == "" || target != "body") {
			continue
		}
		if rulePattern != "" {
			if !isSafeWildcardValue(rulePattern, maxRulePatternLength) {
				continue
			}
			var surfaces []string
			switch target {
			case "path":
				surfaces = g.vpatchSurfaces(rf.raw, true)
				if rf.cleaned != rf.raw {
					surfaces = append(surfaces, g.vpatchSurfaces(rf.cleaned, true)...)
				}
				// Path parameters after ";" are not part of the route, so the pattern is checked without them too.
				surfaces = append(surfaces, g.vpatchSurfaces(stripPathParams(rf.raw), true)...)
				surfaces = append(surfaces, g.vpatchSurfaces(cleanRoutePathWith(rf.raw, true), true)...)
			case "query":
				if ctx.Query != "" {
					surfaces = g.vpatchSurfaces(ctx.Query, true)
				}
			case "header":
				if ctx.Headers != "" {
					surfaces = g.vpatchSurfaces(ctx.Headers, false)
				}
			case "body":
				if ctx.Body != "" {
					surfaces = g.vpatchSurfaces(ctx.Body, true)
				}
			}
			matched := false
			for _, surface := range surfaces {
				if matchSafeWildcard(rulePattern, surface, false) {
					matched = true
					break
				}
			}
			if !matched {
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
		return g.inspectInputWithContext(bodySnippet+" "+lenientPercentDecode(bodySnippet), route, ctx, true)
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
	if !strings.ContainsAny(raw, "%+") {
		return raw
	}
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

// vpatchSurfaces returns the texts a rule pattern is matched against. Text above the rule limit
// is checked as two separate halves, the first and the last, and counted as not fully checked.
func (g *Guard) vpatchSurfaces(raw string, decode bool) []string {
	limit := max(vpatchMaxTextBytes, g.Config.MaxInspectBytes)
	// render returns s, and the decoded form too when decoding changes it. The two are separate texts, not joined.
	render := func(s string) []string {
		if !decode {
			return []string{s}
		}
		dec := lenientPercentDecode(s)
		if dec == s {
			return []string{s}
		}
		return []string{s, dec}
	}
	if len(raw) <= limit {
		return render(raw)
	}
	g.vpatchNotFullyChecked.Add(1)
	half := limit / 2
	return append(render(raw[:half]), render(raw[len(raw)-half:])...)
}

// readBodyPrefix reads up to limit bytes of body. The buffer starts at most 64 KB, whatever the declared
// length, and grows as data arrives, so a declared length alone allocates nothing.
func readBodyPrefix(body io.Reader, limit, length int64) ([]byte, error) {
	size := int64(512)
	if length >= 0 {
		length = min(length, limit) // So that adding one below can't overflow.
		size = min(length+1, limit, 64<<10)
	}
	buf := make([]byte, 0, size)
	for int64(len(buf)) < limit {
		if len(buf) == cap(buf) {
			// Four times what has arrived, and no more than the body can still need.
			next := 4 * int64(cap(buf))
			if length >= int64(len(buf)) {
				next = min(next, length+1)
			}
			next = max(min(next, limit), int64(len(buf))+512)
			buf = append(make([]byte, 0, next), buf...)
		}
		room := buf[len(buf):cap(buf)]
		if left := limit - int64(len(buf)); int64(len(room)) > left {
			room = room[:left]
		}
		n, err := body.Read(room)
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}

// NotFullyCheckedCount returns how many rule texts were longer than the rule limit and were checked only in halves.
func (g *Guard) NotFullyCheckedCount() int64 {
	return g.vpatchNotFullyChecked.Load()
}

// bodyRuleApplies reports whether an active body rule matches this request's service, method and route.
func (g *Guard) bodyRuleApplies(route string, ctx RequestContext) bool {
	rf := requestRoute(route, ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, rule := range g.virtualPatches {
		if ruleTarget(rule) == "body" && strings.TrimSpace(rule.Pattern) != "" && g.ruleMatchesRequest(rule, rf) {
			return true
		}
	}
	return false
}

// pathPercentDecode decodes valid %XX sequences only, so + stays a plus in a path.
func pathPercentDecode(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) {
			hi, ok1 := fromHexByte(raw[i+1])
			lo, ok2 := fromHexByte(raw[i+2])
			if ok1 && ok2 {
				b.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

// isURLScheme reports whether s is a URL scheme such as http or https.
func isURLScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		alpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		digit := ch >= '0' && ch <= '9'
		if i == 0 && !alpha {
			return false
		}
		if !alpha && !digit && ch != '+' && ch != '-' && ch != '.' {
			return false
		}
	}
	return true
}

// cleanRoutePath drops the query and a scheme://host found at the very start, decodes %XX up to 3 times, joins repeated
// slashes, resolves . and .. segments, and keeps a trailing slash.
func cleanRoutePath(raw string) string {
	return cleanRoutePathWith(raw, false)
}

// cleanRoutePathWith is cleanRoutePath. With dropParams, each segment is cut at its first ";" before . and .. are resolved.
func cleanRoutePathWith(raw string, dropParams bool) string {
	p := strings.TrimSpace(raw)
	if idx := strings.Index(p, "://"); idx > 0 && isURLScheme(p[:idx]) {
		rest := p[idx+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			p = rest[slash:]
		} else {
			p = "/"
		}
	}
	for i := 0; i < 3; i++ {
		next := pathPercentDecode(p)
		if next == p {
			break
		}
		p = next
	}
	trailing := strings.HasSuffix(p, "/")
	out := make([]string, 0, strings.Count(p, "/")+1)
	for _, seg := range strings.Split(p, "/") {
		if dropParams {
			if semi := strings.IndexByte(seg, ';'); semi >= 0 {
				seg = seg[:semi]
			}
		}
		switch seg {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, seg)
		}
	}
	clean := "/" + strings.Join(out, "/")
	if trailing && clean != "/" {
		clean += "/"
	}
	return clean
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
			bodyRule := isInspectableBodyContentType(ct) && g.bodyRuleApplies(route, reqCtx)
			if isInspectableBodyContentType(ct) && (bodyRule || r.ContentLength <= maxBodyContentLength) {
				limit := int64(g.Config.MaxInspectBytes)
				if limit <= 0 {
					limit = defaultMaxInspectBytes
				}
				if bodyRule {
					limit = vpatchPeekBytes
				}
				peeked, err := readBodyPrefix(r.Body, limit, r.ContentLength)
				if len(peeked) > 0 {
					r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peeked), r.Body))
				}
				if err == nil && len(peeked) > 0 {
					// peeked is never changed after this point, so the string can share its memory.
					bodyStr := unsafe.String(unsafe.SliceData(peeked), len(peeked))
					reqCtx.Body = bodyStr
					inspected := capInspectText(bodyStr, g.Config.MaxInspectBytes)
					if r.ContentLength > maxBodyContentLength {
						inspected = "" // Large bodies are for signed rules only.
					}
					if dec := g.inspectInputWithContext(inspected+" "+lenientPercentDecode(inspected), route, reqCtx, true); !dec.Allowed {
						writeBlockedResponse(w, g.Config.Service, dec)
						return
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
