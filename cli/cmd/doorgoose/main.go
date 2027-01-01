// Command doorgoose is the Apache-2.0 zero-dependency CLI for:
//   - Offline Ed25519 & SHA-256 compliance receipt verification (`verify-receipt`)
//   - Privacy-Pact developer workstation & MCP server enrollment (`daemon`)
//
// Usage:
//
//	doorgoose version
//	doorgoose verify-receipt <doorgoose-auditor-packet.json>
//	doorgoose daemon [--once] [--workspace <slug>] [--token <dg_api_...>] [--api-url <url>] [--dry-run]
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

const cliVersion = "0.9.12-apache-2.0"

type receiptSnapshot struct {
	Seq           int64     `json:"seq"`
	Kind          string    `json:"kind"`
	PayloadSHA256 string    `json:"payloadSha256"`
	PrevChainHash string    `json:"prevChainHash"`
	ChainHash     string    `json:"chainHash"`
	SignatureB64  string    `json:"signatureB64"`
	CapturedAt    time.Time `json:"capturedAt"`
}

type receiptBundleDoc struct {
	Workspace          string            `json:"workspace"`
	SignerPublicKeyB64 string            `json:"signer_public_key_b64"`
	SignerPublicKeyAlt string            `json:"signerPublicKeyB64"`
	Snapshot           *receiptSnapshot  `json:"snapshot"`
	Snapshots          []receiptSnapshot `json:"snapshots"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}
	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Printf("doorgoose %s (offline Ed25519 receipt verifier & workstation daemon)\n", cliVersion)
	case "verify-receipt":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: doorgoose verify-receipt <auditor-packet.json>")
			os.Exit(2)
		}
		os.Exit(runVerifyReceiptCommand(os.Args[2]))
	case "daemon":
		os.Exit(runDaemonCommand(os.Args[2:]))
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println("Doorgoose CLI (Apache-2.0) — Offline Receipt Verifier & Workstation Discovery Daemon")
	fmt.Println("Usage:")
	fmt.Println("  doorgoose version")
	fmt.Println("  doorgoose verify-receipt <auditor-packet.json>")
	fmt.Println("  doorgoose daemon [--once] [--workspace <slug>] [--token <dg_api_...>] [--api-url <url>] [--dry-run]")
}

func runVerifyReceiptCommand(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read bundle failed:", err)
		return 2
	}
	var doc receiptBundleDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		fmt.Fprintln(os.Stderr, "invalid bundle JSON:", err)
		return 2
	}
	pubB64 := strings.TrimSpace(doc.SignerPublicKeyB64)
	if pubB64 == "" {
		pubB64 = strings.TrimSpace(doc.SignerPublicKeyAlt)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		fmt.Fprintln(os.Stderr, "missing or invalid Ed25519 signer_public_key_b64")
		return 1
	}
	snaps := doc.Snapshots
	if len(snaps) == 0 && doc.Snapshot != nil {
		snaps = []receiptSnapshot{*doc.Snapshot}
	}
	if len(snaps) == 0 {
		fmt.Fprintln(os.Stderr, "bundle contains no evidence snapshots")
		return 1
	}
	for i, s := range snaps {
		if i > 0 && s.PrevChainHash != snaps[i-1].ChainHash {
			fmt.Fprintf(os.Stderr, "chain break at seq %d\n", s.Seq)
			return 1
		}
		preimage := fmt.Sprintf("%s|%d|%s|%s", s.PrevChainHash, s.Seq, s.PayloadSHA256, s.CapturedAt.UTC().Format(time.RFC3339Nano))
		sum := sha256.Sum256([]byte(preimage))
		expectedHash := hex.EncodeToString(sum[:])
		if expectedHash != s.ChainHash {
			fmt.Fprintf(os.Stderr, "hash mismatch at seq %d\n", s.Seq)
			return 1
		}
		sigBytes, err := base64.StdEncoding.DecodeString(s.SignatureB64)
		if err != nil || !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(s.ChainHash), sigBytes) {
			fmt.Fprintf(os.Stderr, "ed25519 signature invalid at seq %d\n", s.Seq)
			return 1
		}
	}
	out, _ := json.MarshalIndent(map[string]any{
		"verified":          true,
		"workspace":         doc.Workspace,
		"receipts_verified": len(snaps),
		"latest_seq":        snaps[len(snaps)-1].Seq,
		"latest_chain_hash": snaps[len(snaps)-1].ChainHash,
		"signer_public_key": pubB64,
	}, "", "  ")
	fmt.Println(string(out))
	return 0
}
