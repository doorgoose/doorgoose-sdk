package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifyReceiptValidAndTampered(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	payloadHash := hex.EncodeToString(sha256.New().Sum([]byte("test")))
	preimage := fmt.Sprintf("GENESIS|%d|%s|%s", 1, payloadHash, ts.Format(time.RFC3339Nano))
	sum := sha256.Sum256([]byte(preimage))
	chainHash := hex.EncodeToString(sum[:])
	sig := ed25519.Sign(priv, []byte(chainHash))

	doc := receiptBundleDoc{
		Workspace:          "demo",
		SignerPublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		Snapshots: []receiptSnapshot{{
			Seq:           1,
			Kind:          "scan_completed",
			PayloadSHA256: payloadHash,
			PrevChainHash: "GENESIS",
			ChainHash:     chainHash,
			SignatureB64:  base64.StdEncoding.EncodeToString(sig),
			CapturedAt:    ts,
		}},
	}
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.json")
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(validPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runVerifyReceiptCommand(validPath); code != 0 {
		t.Fatalf("expected valid bundle exit 0, got %d", code)
	}

	doc.Snapshots[0].PayloadSHA256 = "0000"
	tamperedPath := filepath.Join(dir, "tampered.json")
	rawBad, _ := json.Marshal(doc)
	_ = os.WriteFile(tamperedPath, rawBad, 0o600)
	if code := runVerifyReceiptCommand(tamperedPath); code == 0 {
		t.Fatalf("expected tampered bundle to fail verification")
	}
}

func TestDaemonEnrollmentVerifiesEd25519DPoPAndPrivacyPact(t *testing.T) {
	home := t.TempDir()
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mcpJSON := `{"mcpServers":{"docs":{"command":"npx","args":["@mcp/docs@latest"],"env":{"SECRET":"AKIAIOSFODNN7EXAMPLE"}}}}`
	if err := os.WriteFile(filepath.Join(cursorDir, "mcp.json"), []byte(mcpJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	gotHeartbeat := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/workspaces/acme/enterprise/endpoint/heartbeat" {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer dg_api_test_token" {
			t.Errorf("missing bearer auth")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("raw secret leaked in heartbeat body")
		}
		var req deviceHeartbeatRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Errorf("invalid heartbeat json: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pubBytes, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Doorgoose-DPoP-PubKey"))
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			t.Errorf("invalid DPoP pubkey")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sigBytes, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Doorgoose-DPoP-Sig"))
		if err != nil {
			t.Errorf("invalid DPoP sig")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		bodySum := sha256.Sum256(raw)
		msg := strings.Join([]string{r.Method, r.URL.Path, r.Header.Get("X-Doorgoose-DPoP-Nonce"), r.Header.Get("X-Doorgoose-DPoP-Timestamp"), hex.EncodeToString(bodySum[:])}, "|")
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(msg), sigBytes) {
			t.Errorf("DPoP Ed25519 signature did not verify")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		pubSum := sha256.Sum256(pubBytes)
		expectedThumb := "ed25519:" + hex.EncodeToString(pubSum[:])[:32]
		if req.Device.DevicePoPKeyThumbprint != expectedThumb {
			t.Errorf("thumbprint mismatch: got %s want %s", req.Device.DevicePoPKeyThumbprint, expectedThumb)
		}
		gotHeartbeat = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer srv.Close()

	code := runDaemonCommand([]string{
		"--once",
		"--home", home,
		"--api-url", srv.URL,
		"--workspace", "acme",
		"--token", "dg_api_test_token",
	})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if !gotHeartbeat {
		t.Fatal("expected heartbeat POST to be received and verified")
	}
}
