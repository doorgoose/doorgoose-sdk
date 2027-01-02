package guardgo

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestGoGuardPathCasesFromSharedFile applies each group of ../guard-path-cases.json as one signed block rule,
// runs every case through InspectRequest with the method, path and body, and reports all wrong answers.
func TestGoGuardPathCasesFromSharedFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "guard-path-cases.json"))
	if err != nil {
		t.Fatalf("read guard-path-cases.json: %v", err)
	}
	var doc struct {
		Groups []struct {
			Name string `json:"name"`
			Rule struct {
				RouteGlob string `json:"routeGlob"`
				Target    string `json:"target"`
				Pattern   string `json:"pattern"`
			} `json:"rule"`
			Cases []struct {
				Method  string `json:"method"`
				Path    string `json:"path"`
				Body    string `json:"body"`
				Blocked bool   `json:"blocked"`
			} `json:"cases"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse guard-path-cases.json: %v", err)
	}
	if len(doc.Groups) == 0 {
		t.Fatal("expected non-empty guard-path-cases.json")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wrong []string
	total := 0
	for _, grp := range doc.Groups {
		g := hardeningGuard(t, Config{Service: "web-api", Mode: "block"})
		rule := hardeningRule("vp_case", grp.Rule.RouteGlob, map[string]any{
			"target":  grp.Rule.Target,
			"pattern": grp.Rule.Pattern,
		})
		if err := hardeningApply(g, priv, pub, hardeningDoc(9001, "", rule)); err != nil {
			t.Fatalf("group %q: ApplyPolicyBundle failed: %v", grp.Name, err)
		}
		for _, c := range grp.Cases {
			total++
			dec := g.InspectRequest(RequestContext{Method: c.Method, Path: c.Path, Body: c.Body})
			if got := !dec.Allowed; got != c.Blocked {
				wrong = append(wrong, fmt.Sprintf("group %q: %s %q body=%q blocked=%v want=%v",
					grp.Name, c.Method, c.Path, c.Body, got, c.Blocked))
			}
		}
	}
	if len(wrong) > 0 {
		t.Fatalf("%d of %d path cases wrong:\n%s", len(wrong), total, strings.Join(wrong, "\n"))
	}
}

// TestGoGuardDeclaredBodyLengthDoesNotPreallocate sends a body rule request that declares 8000000 bytes
// but sends 1 byte, and checks that the body read allocates well under 1 MB.
func TestGoGuardDeclaredBodyLengthDoesNotPreallocate(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := hardeningGuard(t, Config{Service: "web-api", Mode: "block"})
	rule := hardeningRule("vp_prealloc", "/api/upload", map[string]any{"target": "body", "pattern": "evilmark"})
	if err := hardeningApply(g, priv, pub, hardeningDoc(9002, "", rule)); err != nil {
		t.Fatalf("ApplyPolicyBundle failed: %v", err)
	}
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/upload", strings.NewReader("x"))
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = 8000000
	rec := httptest.NewRecorder()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	h.ServeHTTP(rec, req)
	runtime.ReadMemStats(&after)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("request declaring 8000000 bytes allocated %d bytes, want under 1 MB", allocated)
	}
}
