package guardgo

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hardeningLogBuffer collects log lines written by the guard's goroutines.
type hardeningLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *hardeningLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *hardeningLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// hardeningFeed returns the JSON envelope the bundle endpoint sends, signed with priv.
// serverPublicKey, when not empty, is added as the public_key field the server may send.
func hardeningFeed(t *testing.T, priv ed25519.PrivateKey, doc map[string]any, serverPublicKey string) []byte {
	t.Helper()
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	envelope := map[string]string{
		"payload":   base64.StdEncoding.EncodeToString(payload),
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)),
	}
	if serverPublicKey != "" {
		envelope["public_key"] = serverPublicKey
	}
	out, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hardeningDoc(rev int, workspaceID string, rules ...map[string]any) map[string]any {
	doc := map[string]any{
		"bundleVersion":   "v1",
		"revision":        rev,
		"virtualPatches":  rules,
		"aiMcpGuardrails": map[string]any{"reversibleTokenization": false},
	}
	if workspaceID != "" {
		doc["workspaceId"] = workspaceID
	}
	return doc
}

func hardeningRule(id, routeGlob string, extra map[string]any) map[string]any {
	rule := map[string]any{
		"patchId":        id,
		"service":        "*",
		"method":         "*",
		"mode":           "block",
		"routeGlob":      routeGlob,
		"responseStatus": 403,
	}
	for k, v := range extra {
		rule[k] = v
	}
	return rule
}

// hardeningApply signs doc with priv and gives it to ApplyPolicyBundle.
func hardeningApply(g *Guard, priv ed25519.PrivateKey, pub ed25519.PublicKey, doc map[string]any) error {
	payload, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return g.ApplyPolicyBundle(payload, ed25519.Sign(priv, payload), pub)
}

// hardeningGuard builds a guard that never starts background refreshes. Any test that sets Key
// must also set Endpoint to a local test server, so nothing reaches the real service.
func hardeningGuard(t *testing.T, cfg Config) *Guard {
	t.Helper()
	if cfg.Service == "" {
		cfg.Service = "svc-go"
	}
	if cfg.Key != "" && cfg.Endpoint == "" {
		t.Fatal("test bug: a guard with a Key needs a local Endpoint")
	}
	cfg.FlushInterval = time.Hour
	cfg.HeartbeatInterval = time.Hour
	cfg.BundleRefreshInterval = -1
	g := New(cfg)
	t.Cleanup(g.Close)
	return g
}

func TestGoGuardServerPublicKeyIgnoredWithoutConfiguredKey(t *testing.T) {
	t.Setenv("DOORGOOSE_GUARD_PUBLIC_KEY", "")
	var logs hardeningLogBuffer
	prevOut := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prevOut)

	_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
	attackerPubB64 := base64.StdEncoding.EncodeToString(attackerPriv.Public().(ed25519.PublicKey))
	feed := hardeningFeed(t, attackerPriv, hardeningDoc(1, "", hardeningRule("r_server", "/api/server-rule", nil)), attackerPubB64)

	var bundleHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/guard/bundle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		bundleHits.Add(1)
		_, _ = w.Write(feed)
	}))
	defer srv.Close()

	g := hardeningGuard(t, Config{Key: "dg_guard_hard", Endpoint: srv.URL + "/api/v1/guard/ingest"})
	for i := 0; i < 3; i++ {
		if g.RefreshBundle() {
			t.Fatal("expected no server rule set without a configured PublicKey")
		}
	}
	if n := bundleHits.Load(); n != 0 {
		t.Fatalf("expected no bundle request without a configured PublicKey, got %d", n)
	}
	if !g.InspectRequest(RequestContext{Method: "GET", Path: "/api/server-rule"}).Allowed {
		t.Fatal("expected server rule not to be applied without a configured PublicKey")
	}
	if n := strings.Count(logs.String(), "no valid PublicKey"); n != 1 {
		t.Fatalf("expected exactly one warning about the missing PublicKey, got %d", n)
	}

	bad := hardeningGuard(t, Config{Key: "dg_guard_hard", PublicKey: "not-a-key", Endpoint: srv.URL + "/api/v1/guard/ingest"})
	if bad.RefreshBundle() {
		t.Fatal("expected an invalid PublicKey to apply no server rule set")
	}
	if n := bundleHits.Load(); n != 0 {
		t.Fatalf("expected no bundle request with an invalid PublicKey, got %d", n)
	}
}

func TestGoGuardRefusesRuleSetFromAnotherWorkspace(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := hardeningGuard(t, Config{WorkspaceID: "ws_mine"})

	if err := hardeningApply(g, priv, pub, hardeningDoc(1, "ws_other", hardeningRule("other", "/api/ws/other", nil))); err == nil {
		t.Fatal("expected a rule set from another workspace to be refused")
	}
	if err := hardeningApply(g, priv, pub, hardeningDoc(2, "", hardeningRule("unlabelled", "/api/ws/unlabelled", nil))); err == nil {
		t.Fatal("expected a rule set without a workspaceId to be refused when WorkspaceID is set")
	}
	if !g.InspectRequest(RequestContext{Method: "GET", Path: "/api/ws/other"}).Allowed ||
		!g.InspectRequest(RequestContext{Method: "GET", Path: "/api/ws/unlabelled"}).Allowed {
		t.Fatal("expected refused rule sets not to be applied")
	}
	if err := hardeningApply(g, priv, pub, hardeningDoc(3, "ws_mine", hardeningRule("mine", "/api/ws/mine", nil))); err != nil {
		t.Fatalf("expected the own workspace rule set to apply, got %v", err)
	}
	if g.InspectRequest(RequestContext{Method: "GET", Path: "/api/ws/mine"}).Allowed {
		t.Fatal("expected own workspace rule to block")
	}
}

func TestGoGuardRuleStatusOutsideErrorRangeIsForbidden(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := hardeningGuard(t, Config{Mode: "block"})

	want := map[string]int{"200": 403, "0": 403, "99": 403, "1000": 403, "404": 404, "503": 503}
	var rules []map[string]any
	statuses := map[string]int{"200": 200, "0": 0, "99": 99, "1000": 1000, "404": 404, "503": 503}
	for name, status := range statuses {
		rules = append(rules, hardeningRule("st_"+name, "/api/status/"+name, map[string]any{"responseStatus": status}))
	}
	if err := hardeningApply(g, priv, pub, hardeningDoc(1, "", rules...)); err != nil {
		t.Fatalf("ApplyPolicyBundle failed: %v", err)
	}
	for name, wantStatus := range want {
		dec := g.InspectRequest(RequestContext{Method: "GET", Path: "/api/status/" + name})
		if dec.Allowed || dec.ResponseStatus != wantStatus {
			t.Fatalf("rule status %s: expected block with %d, got allowed=%v status=%d", name, wantStatus, dec.Allowed, dec.ResponseStatus)
		}
	}
}

func TestGoGuardRefusesOversizedRuleSetAndKeepsLastGood(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	small := hardeningFeed(t, priv, hardeningDoc(1, "", hardeningRule("small", "/api/size/small", nil)), "")
	// Valid JSON followed by spaces, longer than the 4 MB answer limit. A truncated read would still
	// parse, so only the size check refuses it.
	big := hardeningFeed(t, priv, hardeningDoc(2, "", hardeningRule("big", "/api/size/big", nil)), "")
	big = append(big, bytes.Repeat([]byte(" "), maxBundleResponseBytes)...)

	var serveBig atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/guard/bundle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if serveBig.Load() {
			_, _ = w.Write(big)
			return
		}
		_, _ = w.Write(small)
	}))
	defer srv.Close()

	g := hardeningGuard(t, Config{Key: "dg_guard_hard", PublicKey: pubB64, Endpoint: srv.URL + "/api/v1/guard/ingest"})
	if !g.RefreshBundle() {
		t.Fatal("expected the small rule set to apply")
	}
	serveBig.Store(true)
	if g.RefreshBundle() {
		t.Fatal("expected an answer over 4 MB to be refused")
	}
	if g.InspectRequest(RequestContext{Method: "GET", Path: "/api/size/small"}).Allowed {
		t.Fatal("expected the last good rule set to stay active")
	}
	if !g.InspectRequest(RequestContext{Method: "GET", Path: "/api/size/big"}).Allowed {
		t.Fatal("expected the refused rule set not to be applied")
	}
}

func TestGoGuardDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+r.URL.Path)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	g := hardeningGuard(t, Config{Key: "dg_guard_redirect", PublicKey: base64.StdEncoding.EncodeToString(pub), Endpoint: origin.URL + "/api/v1/guard/ingest"})
	if g.RefreshBundle() {
		t.Fatal("expected a redirected bundle answer to be refused")
	}
	g.sendBatch([]telemetryEvent{g.heartbeatEvent("startup")})
	if n := targetHits.Load(); n != 0 {
		t.Fatalf("expected redirect target to get no request, got %d", n)
	}
}

func TestGoGuardBundleDeadlineCoversSlowBody(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 500; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
			_, _ = w.Write([]byte(" "))
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	g := hardeningGuard(t, Config{Key: "dg_guard_slow", PublicKey: base64.StdEncoding.EncodeToString(pub), Endpoint: srv.URL + "/api/v1/guard/ingest", BundleTimeout: 300 * time.Millisecond})
	start := time.Now()
	if g.RefreshBundle() {
		t.Fatal("expected a slow bundle answer to be refused")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected the bundle call to end at its deadline, took %v", elapsed)
	}
}

func TestGoGuardTelemetryCallHasDeadline(t *testing.T) {
	prev := telemetryTimeout
	telemetryTimeout = 200 * time.Millisecond
	defer func() { telemetryTimeout = prev }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	g := hardeningGuard(t, Config{Key: "dg_guard_tel", Endpoint: srv.URL + "/api/v1/guard/ingest"})
	start := time.Now()
	g.sendBatch([]telemetryEvent{g.heartbeatEvent("startup")})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected the telemetry call to end at its deadline, took %v", elapsed)
	}
}

func TestGoGuardCommandPatternRepeatsAreBounded(t *testing.T) {
	g := hardeningGuard(t, Config{Mode: "block"})
	if dec := g.InspectInput("echo $(" + strings.Repeat("a", 81) + ")"); !dec.Allowed {
		t.Fatalf("expected an 81-character substitution not to match, got %+v", dec)
	}
	if dec := g.InspectInput("echo $(id)"); dec.Allowed || dec.Category != "cmdi" {
		t.Fatalf("expected $(id) to match cmdi, got %+v", dec)
	}
}

func TestGoGuardLongQueryReturnsQuickly(t *testing.T) {
	g := hardeningGuard(t, Config{Mode: "block"})
	pad := strings.Repeat("a", 4<<20)
	early := g.InspectRequest(RequestContext{Method: "GET", Path: "/api/long", Query: "q=1+UNION+SELECT+1&pad=" + pad})
	if early.Allowed {
		t.Fatal("expected an attack at the start of a long query to be caught")
	}
	start := time.Now()
	_ = g.InspectRequest(RequestContext{Method: "GET", Path: "/api/long", Query: pad + " UNION SELECT 1"})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected a 4 MB query to be checked quickly, took %v", elapsed)
	}
}

// Text past MaxInspectBytes is not scanned. The limit is a deliberate bound, so this test pins it:
// an attack inside the limit is caught, and one placed after it is not.
func TestGoGuardInspectionStopsAtTheTextLimit(t *testing.T) {
	g := hardeningGuard(t, Config{Mode: "block", MaxInspectBytes: 1024})
	head := g.InspectRequest(RequestContext{Method: "GET", Path: "/api/x", Query: "q=1+UNION+SELECT+1"})
	if head.Allowed {
		t.Fatal("expected an attack inside the text limit to be caught")
	}
	late := g.InspectRequest(RequestContext{Method: "GET", Path: "/api/x", Query: strings.Repeat("a", 2048) + "+UNION+SELECT+1"})
	if !late.Allowed {
		t.Fatalf("expected text after the 1024 byte limit not to be scanned, got %+v", late)
	}
}

func TestGoGuardEmptyTargetFollowsIndexTS(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := hardeningGuard(t, Config{Mode: "block"})
	doc := hardeningDoc(1, "",
		hardeningRule("e_empty_pattern", "/api/e/a/*", map[string]any{"target": "", "pattern": "zzz"}),
		hardeningRule("e_missing_target", "/api/e/b/*", map[string]any{"pattern": "yyy"}),
		hardeningRule("e_empty_route_only", "/api/e/c/*", map[string]any{"target": ""}),
	)
	if err := hardeningApply(g, priv, pub, doc); err != nil {
		t.Fatalf("ApplyPolicyBundle failed: %v", err)
	}
	if !g.InspectRequest(RequestContext{Method: "GET", Path: "/api/e/a/zzz"}).Allowed {
		t.Fatal("expected an explicit empty target to disable the pattern, as in index.ts")
	}
	if g.InspectRequest(RequestContext{Method: "GET", Path: "/api/e/b/yyy"}).Allowed {
		t.Fatal("expected a missing target to check the path")
	}
	if g.InspectRequest(RequestContext{Method: "GET", Path: "/api/e/c/anything"}).Allowed {
		t.Fatal("expected an explicit empty target without a pattern to match the route")
	}
}

func TestGoGuardChunkedBodyIsBoundedAndForwardedWhole(t *testing.T) {
	g := hardeningGuard(t, Config{Mode: "block"})
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(got)
	}))
	chunked := func(body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/api/chunk", io.NopCloser(strings.NewReader(body)))
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = -1
		return req
	}

	clean := `{"note":"` + strings.Repeat("n", 40<<10) + `"}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, chunked(clean))
	if rec.Code != http.StatusOK || rec.Body.String() != clean {
		t.Fatalf("expected a clean chunked body to reach the app whole, got %d, %d bytes", rec.Code, rec.Body.Len())
	}

	attack := `{"q":"1 UNION SELECT 1","pad":"` + strings.Repeat("p", 40<<10) + `"}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, chunked(attack))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected an attack at the start of a chunked body to get 403, got %d", rec.Code)
	}
}
