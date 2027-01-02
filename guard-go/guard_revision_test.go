package guardgo

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestGoGuardWithoutStateDirDoesNotPersistAcrossRestart(t *testing.T) {
	t.Setenv("DOORGOOSE_GUARD_STATE_DIR", "")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	g1 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha"})
	if err := hardeningApply(g1, priv, pub, hardeningDoc(5, "ws_alpha", hardeningRule("r5", "/api/five/*", nil))); err != nil {
		t.Fatalf("rev 5 apply failed: %v", err)
	}

	g2 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha"})
	if err := hardeningApply(g2, priv, pub, hardeningDoc(4, "ws_alpha", hardeningRule("r4", "/api/four/*", nil))); err != nil {
		t.Fatalf("expected restart without StateDir to accept rev 4, got %v", err)
	}
	if g2.InspectRequest(RequestContext{Method: "GET", Path: "/api/four/x"}).Allowed {
		t.Fatal("expected rev 4 rule to block")
	}
}

func TestGoGuardStateDirRefusesOlderAcceptsEqualAndNewerAfterRestart(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	currentDoc := hardeningDoc(5, "ws_alpha", hardeningRule("r5", "/api/five/*", nil))
	currentDoc["publishedAt"] = "2027-01-02T00:00:00Z"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/guard/bundle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(hardeningFeed(t, priv, currentDoc, ""))
	}))
	defer srv.Close()

	g1 := hardeningGuard(t, Config{
		Key:         "dg_guard_secret_never_stored",
		Endpoint:    srv.URL + "/api/v1/guard/ingest",
		PublicKey:   pubB64,
		WorkspaceID: "ws_alpha",
		StateDir:    dir,
	})
	if !g1.RefreshBundle() {
		t.Fatal("expected rev 5 to apply")
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 state file, got %v (err=%v)", entries, err)
	}
	filePath := filepath.Join(dir, entries[0].Name())
	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if strings.Contains(string(raw), "dg_guard_secret_never_stored") {
		t.Fatal("state file must not contain guard secret key")
	}

	// Verify exact filename and JSON fields match packages/guard/src/index.ts.
	keyJSON, _ := json.Marshal([]string{"v1", "ws_alpha", pubB64})
	sum := sha256.Sum256(keyJSON)
	wantName := "guard-revision-" + hex.EncodeToString(sum[:16]) + ".json"
	if entries[0].Name() != wantName {
		t.Fatalf("expected filename %q matching JS guard, got %q", wantName, entries[0].Name())
	}
	var saved struct {
		Version       int    `json:"version"`
		Revision      *int64 `json:"revision"`
		PublishedAtMs *int64 `json:"publishedAtMs"`
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("parse saved JSON: %v", err)
	}
	if saved.Version != 1 || saved.Revision == nil || *saved.Revision != 5 || saved.PublishedAtMs == nil || *saved.PublishedAtMs <= 0 {
		t.Fatalf("unexpected saved JSON %s", string(raw))
	}

	// Restart using DOORGOOSE_GUARD_STATE_DIR with an older rule set (rev 4) -> refused.
	t.Setenv("DOORGOOSE_GUARD_STATE_DIR", dir)
	currentDoc = hardeningDoc(4, "ws_alpha", hardeningRule("r4", "/api/four/*", nil))
	g2 := hardeningGuard(t, Config{
		Key:         "dg_guard_secret_never_stored",
		Endpoint:    srv.URL + "/api/v1/guard/ingest",
		PublicKey:   pubB64,
		WorkspaceID: "ws_alpha",
	})
	if g2.RefreshBundle() {
		t.Fatal("expected rev 4 to be refused after restart")
	}
	if !g2.InspectRequest(RequestContext{Method: "GET", Path: "/api/four/x"}).Allowed {
		t.Fatal("expected refused rev 4 rule not to block")
	}

	// Same revision (rev 5) is accepted after restart.
	currentDoc = hardeningDoc(5, "ws_alpha", hardeningRule("r5", "/api/five/*", nil))
	if !g2.RefreshBundle() {
		t.Fatal("expected equal rev 5 to be accepted after restart")
	}
	if g2.InspectRequest(RequestContext{Method: "GET", Path: "/api/five/x"}).Allowed {
		t.Fatal("expected rev 5 rule to block")
	}

	// Newer revision (rev 6) is accepted and persisted, then rev 5 is refused on next restart.
	currentDoc = hardeningDoc(6, "ws_alpha", hardeningRule("r6", "/api/six/*", nil))
	if !g2.RefreshBundle() {
		t.Fatal("expected newer rev 6 to be accepted")
	}
	if g2.InspectRequest(RequestContext{Method: "GET", Path: "/api/six/x"}).Allowed {
		t.Fatal("expected rev 6 rule to block")
	}
	if !g2.InspectRequest(RequestContext{Method: "GET", Path: "/api/five/x"}).Allowed {
		t.Fatal("expected old rev 5 rule to be replaced")
	}

	g3 := hardeningGuard(t, Config{
		Key:         "dg_guard_secret_never_stored",
		Endpoint:    srv.URL + "/api/v1/guard/ingest",
		PublicKey:   pubB64,
		WorkspaceID: "ws_alpha",
	})
	currentDoc = hardeningDoc(5, "ws_alpha", hardeningRule("r5", "/api/five/*", nil))
	if g3.RefreshBundle() {
		t.Fatal("expected rev 5 to be refused after rev 6 was saved")
	}
}

func TestGoGuardStateDirSeparatesWorkspaces(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	gA1 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: dir})
	gB1 := hardeningGuard(t, Config{WorkspaceID: "ws_beta", StateDir: dir})
	if err := hardeningApply(gA1, priv, pub, hardeningDoc(10, "ws_alpha", hardeningRule("a10", "/api/alpha/*", nil))); err != nil {
		t.Fatalf("alpha rev 10 failed: %v", err)
	}
	if err := hardeningApply(gB1, priv, pub, hardeningDoc(2, "ws_beta", hardeningRule("b2", "/api/beta/*", nil))); err != nil {
		t.Fatalf("beta rev 2 failed: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 separate workspace state files, got %v (err=%v)", entries, err)
	}

	gA2 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: dir})
	gB2 := hardeningGuard(t, Config{WorkspaceID: "ws_beta", StateDir: dir})
	if err := hardeningApply(gA2, priv, pub, hardeningDoc(9, "ws_alpha", hardeningRule("a9", "/api/alpha-old/*", nil))); err == nil {
		t.Fatal("expected alpha rev 9 to be refused")
	}
	if err := hardeningApply(gB2, priv, pub, hardeningDoc(1, "ws_beta", hardeningRule("b1", "/api/beta-old/*", nil))); err == nil {
		t.Fatal("expected beta rev 1 to be refused")
	}
	if err := hardeningApply(gB2, priv, pub, hardeningDoc(2, "ws_beta", hardeningRule("b2", "/api/beta/*", nil))); err != nil {
		t.Fatalf("expected beta rev 2 to be accepted, got %v", err)
	}
}

func TestGoGuardStateDirBrokenAndSymlinkFileWarnsOnceAndRecovers(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	var logs hardeningLogBuffer
	prevOut := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prevOut)

	g1 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: dir})
	if err := hardeningApply(g1, priv, pub, hardeningDoc(5, "ws_alpha", hardeningRule("r5", "/api/five/*", nil))); err != nil {
		t.Fatalf("rev 5 failed: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 state file, got %v", entries)
	}
	filePath := filepath.Join(dir, entries[0].Name())
	if err := os.WriteFile(filePath, []byte("{broken-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Broken file warns once, counts as no memory, accepts rev 3, and repairs file.
	g2 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: dir})
	if err := hardeningApply(g2, priv, pub, hardeningDoc(3, "ws_alpha", hardeningRule("r3", "/api/three/*", nil))); err != nil {
		t.Fatalf("expected broken file to allow rev 3, got %v", err)
	}
	if err := hardeningApply(g2, priv, pub, hardeningDoc(2, "ws_alpha", hardeningRule("r2", "/api/two/*", nil))); err == nil {
		t.Fatal("expected rev 2 < 3 to be refused after recovery")
	}
	if n := strings.Count(logs.String(), "ignoring broken revision file"); n != 1 {
		t.Fatalf("expected exactly 1 broken file warning, got %d (%q)", n, logs.String())
	}

	// Symlink at state file path is not followed on read or overwritten at target.
	targetPath := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(targetPath, []byte(`{"version":1,"revision":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filePath)
	if err := os.Symlink(targetPath, filePath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	g3 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: dir})
	if err := hardeningApply(g3, priv, pub, hardeningDoc(4, "ws_alpha", hardeningRule("r4", "/api/four/*", nil))); err != nil {
		t.Fatalf("expected symlink state file to be ignored and rev 4 accepted, got %v", err)
	}
	targetAfter, err := os.ReadFile(targetPath)
	if err != nil || string(targetAfter) != `{"version":1,"revision":99}` {
		t.Fatalf("expected symlink target to remain untouched, got %q (err=%v)", string(targetAfter), err)
	}
	if info, err := os.Lstat(filePath); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected symlink at state file to be replaced by regular file, got mode=%v err=%v", info.Mode(), err)
	}

	// Unreadable file (0000) when non-root warns once and is replaced atomically.
	if os.Geteuid() != 0 {
		before := logs.String()
		if err := os.Chmod(filePath, 0o000); err != nil {
			t.Fatal(err)
		}
		g4 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: dir})
		if err := hardeningApply(g4, priv, pub, hardeningDoc(2, "ws_alpha", hardeningRule("r2", "/api/two/*", nil))); err != nil {
			t.Fatalf("expected unreadable file to allow rev 2, got %v", err)
		}
		added := strings.TrimPrefix(logs.String(), before)
		if n := strings.Count(added, "could not read revision file"); n != 1 {
			t.Fatalf("expected 1 unreadable file warning, got %d (%q)", n, added)
		}
	}
}

func TestGoGuardStateDirUnwritableWarnsOnceAndEnforcesInMemory(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	var logs hardeningLogBuffer
	prevOut := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prevOut)

	// Point StateDir at a regular file so mkdir/open fails on every OS and UID (including root).
	notADir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	g := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: notADir})
	if err := hardeningApply(g, priv, pub, hardeningDoc(5, "ws_alpha", hardeningRule("r5", "/api/five/*", nil))); err != nil {
		t.Fatalf("expected unwritable StateDir not to stop rule activation, got %v", err)
	}
	if g.InspectRequest(RequestContext{Method: "GET", Path: "/api/five/x"}).Allowed {
		t.Fatal("expected rule to enforce in memory despite unwritable StateDir")
	}
	if err := hardeningApply(g, priv, pub, hardeningDoc(6, "ws_alpha", hardeningRule("r6", "/api/six/*", nil))); err != nil {
		t.Fatalf("expected rev 6 to apply in memory, got %v", err)
	}
	if err := hardeningApply(g, priv, pub, hardeningDoc(4, "ws_alpha", hardeningRule("r4", "/api/four/*", nil))); err == nil {
		t.Fatal("expected older rev 4 to still be refused in memory")
	}
	if n := strings.Count(logs.String(), "could not write revision file"); n != 1 {
		t.Fatalf("expected exactly 1 write warning, got %d (%q)", n, logs.String())
	}

	if os.Geteuid() != 0 {
		roDir := t.TempDir()
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
		before := logs.String()
		gRO := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: roDir})
		if err := hardeningApply(gRO, priv, pub, hardeningDoc(5, "ws_alpha", hardeningRule("r5", "/api/five/*", nil))); err != nil {
			t.Fatalf("expected read-only StateDir not to stop rule activation, got %v", err)
		}
		if gRO.InspectRequest(RequestContext{Method: "GET", Path: "/api/five/x"}).Allowed {
			t.Fatal("expected rule to enforce in memory despite read-only StateDir")
		}
		added := strings.TrimPrefix(logs.String(), before)
		if n := strings.Count(added, "could not write revision file"); n != 1 {
			t.Fatalf("expected 1 write warning on read-only dir, got %d (%q)", n, added)
		}
	}
}

func TestGoGuardWrongSignatureAndWrongWorkspaceDoNotWriteStateFile(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/guard/bundle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(hardeningFeed(t, wrongPriv, hardeningDoc(9, "ws_alpha", hardeningRule("bad", "/api/bad/*", nil)), ""))
	}))
	defer srv.Close()

	g := hardeningGuard(t, Config{
		Key:         "dg_guard_test",
		Endpoint:    srv.URL + "/api/v1/guard/ingest",
		PublicKey:   pubB64,
		WorkspaceID: "ws_alpha",
		StateDir:    dir,
	})

	// Wrong signature from feed and direct ApplyPolicyBundle must not read or write anything.
	if g.RefreshBundle() {
		t.Fatal("expected RefreshBundle with wrong signature to fail")
	}
	if err := hardeningApply(g, wrongPriv, pub, hardeningDoc(9, "ws_alpha", hardeningRule("bad", "/api/bad/*", nil))); err == nil {
		t.Fatal("expected wrong signature to fail")
	}
	// Wrong workspace must not read or write anything.
	if err := hardeningApply(g, priv, pub, hardeningDoc(9, "ws_beta", hardeningRule("other", "/api/other/*", nil))); err == nil {
		t.Fatal("expected wrong workspace to fail")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no state files written on wrong signature/workspace, got %v", entries)
	}
}

func TestGoGuardStateDirSPKIKeyMatchesRawKeyFileName(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	spkiBytes := append(append([]byte(nil), ed25519SPKIPrefix...), pub...)
	spkiB64 := base64.StdEncoding.EncodeToString(spkiBytes)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/guard/bundle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(hardeningFeed(t, priv, hardeningDoc(5, "", hardeningRule("r5", "/api/five/*", nil)), ""))
	}))
	defer srv.Close()

	g1 := hardeningGuard(t, Config{
		Key:       "dg_guard_k1",
		Endpoint:  srv.URL + "/api/v1/guard/ingest",
		PublicKey: spkiB64,
		StateDir:  dir,
	})
	if !g1.RefreshBundle() {
		t.Fatal("expected SPKI public key guard to apply rev 5")
	}

	g2 := hardeningGuard(t, Config{
		Key:      "dg_guard_k1",
		Endpoint: srv.URL + "/api/v1/guard/ingest",
		StateDir: dir,
	})
	if err := hardeningApply(g2, priv, pub, hardeningDoc(4, "", hardeningRule("r4", "/api/four/*", nil))); err == nil {
		t.Fatal("expected raw key restart to share state file with SPKI key guard and refuse rev 4")
	}

	// A different guard key (when WorkspaceID is unset) gets a separate state file.
	gOtherKey := hardeningGuard(t, Config{
		Key:      "dg_guard_k2",
		Endpoint: srv.URL + "/api/v1/guard/ingest",
		StateDir: dir,
	})
	if err := hardeningApply(gOtherKey, priv, pub, hardeningDoc(4, "", hardeningRule("r4", "/api/four/*", nil))); err != nil {
		t.Fatalf("expected separate Key without WorkspaceID to accept rev 4, got %v", err)
	}
}

func TestGoGuardStateDirConcurrentApplies(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: dir})

	const workers = 12
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 1; i <= workers; i++ {
		rev := i
		go func() {
			defer wg.Done()
			doc := hardeningDoc(rev, "ws_alpha", hardeningRule("r", "/api/r/*", nil))
			_ = hardeningApply(g, priv, pub, doc)
		}()
	}
	wg.Wait()

	// Highest revision (workers) must be persisted and older ones refused after restart.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 state file with no temp leftovers, got %v (err=%v)", entries, err)
	}

	g2 := hardeningGuard(t, Config{WorkspaceID: "ws_alpha", StateDir: dir})
	if err := hardeningApply(g2, priv, pub, hardeningDoc(workers-1, "ws_alpha", hardeningRule("old", "/api/old/*", nil))); err == nil {
		t.Fatalf("expected rev %d to be refused after concurrent highest rev %d", workers-1, workers)
	}
	if err := hardeningApply(g2, priv, pub, hardeningDoc(workers, "ws_alpha", hardeningRule("cur", "/api/cur/*", nil))); err != nil {
		t.Fatalf("expected rev %d to be accepted after restart, got %v", workers, err)
	}
}
