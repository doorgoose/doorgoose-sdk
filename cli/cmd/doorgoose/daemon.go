package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var rawSecretLeakRe = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|sk-(proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,})`)

type developerDevice struct {
	AssetID                string `json:"assetId"`
	HostnameRedacted       string `json:"hostnameRedacted"`
	OSFamily               string `json:"osFamily"`
	OSVersion              string `json:"osVersion"`
	Arch                   string `json:"arch"`
	AgentVersion           string `json:"agentVersion"`
	EnrollmentSource       string `json:"enrollmentSource"`
	MDMProvider            string `json:"mdmProvider"`
	DiskEncrypted          bool   `json:"diskEncrypted"`
	SantaOrEBPFActive      bool   `json:"santaOrEbpfActive"`
	ProxyMode              string `json:"proxyMode"`
	DevicePoPKeyThumbprint string `json:"devicePopKeyThumbprint"`
	LastHeartbeatAt        string `json:"lastHeartbeatAt"`
}

type inventoryItem struct {
	ID              string   `json:"id"`
	DeviceAssetID   string   `json:"deviceAssetId"`
	DeviceHostname  string   `json:"deviceHostname"`
	ItemKind        string   `json:"itemKind"`
	Identifier      string   `json:"identifier"`
	DisplayName     string   `json:"displayName"`
	DiscoverySource string   `json:"discoverySource"`
	ApprovalStatus  string   `json:"approvalStatus"`
	RiskSignals     []string `json:"riskSignals"`
	RiskScore       int      `json:"riskScore"`
	LastSeenAt      string   `json:"lastSeenAt"`
}

type telemetryPayload struct {
	DeviceAssetID string            `json:"device_asset_id"`
	EventType     string            `json:"event_type"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

type deviceHeartbeatRequest struct {
	Device    developerDevice  `json:"device"`
	Inventory []inventoryItem  `json:"inventory"`
	Telemetry telemetryPayload `json:"telemetry"`
}

func runDaemonCommand(args []string) int {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	once := fs.Bool("once", true, "Run a single workstation discovery and enrollment pass (set --once=false for continuous polling)")
	interval := fs.Duration("interval", 60*time.Second, "Heartbeat interval when --once=false (minimum 5s)")
	homeFlag := fs.String("home", "", "Home directory to inspect (defaults to user home)")
	apiURL := fs.String("api-url", envOrDefault("DOORGOOSE_API_URL", "https://app.doorgoose.com"), "Doorgoose API base URL")
	workspace := fs.String("workspace", strings.TrimSpace(os.Getenv("DOORGOOSE_WORKSPACE")), "Workspace slug to enroll into")
	token := fs.String("token", strings.TrimSpace(os.Getenv("DOORGOOSE_API_KEY")), "Workspace API key (dg_api_... with fleet or write scope)")
	dryRun := fs.Bool("dry-run", false, "Print local Privacy-Pact inventory JSON without sending to Doorgoose")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	homeOverride := strings.TrimSpace(*homeFlag)
	if homeOverride == "" && fs.NArg() > 0 {
		homeOverride = strings.TrimSpace(fs.Arg(0))
	}

	wsSlug := strings.TrimSpace(*workspace)
	apiKey := strings.TrimSpace(*token)
	baseURL := strings.TrimRight(strings.TrimSpace(*apiURL), "/")

	if *dryRun || wsSlug == "" || apiKey == "" {
		dev, items, err := scanLocalWorkstation(homeOverride)
		if err != nil {
			fmt.Fprintln(os.Stderr, "doorgoose daemon scan error:", err)
			return 1
		}
		out, _ := json.MarshalIndent(map[string]any{
			"enrolled":              false,
			"privacy_pact_enforced": true,
			"device":                dev,
			"inventory_count":       len(items),
			"inventory":             items,
		}, "", "  ")
		fmt.Println(string(out))
		if !*dryRun {
			fmt.Fprintln(os.Stderr, "note: local-only scan (not enrolled). Pass --workspace <slug> and --token <dg_api_...> (fleet scope) to enroll into Policy & Fleet.")
		}
		return 0
	}

	pub, priv, err := loadOrCreateDeviceDPoPKey(homeOverride)
	if err != nil {
		fmt.Fprintln(os.Stderr, "device key error:", err)
		return 1
	}
	pubHash := sha256.Sum256(pub)
	thumbprint := "ed25519:" + hex.EncodeToString(pubHash[:])[:32]
	endpointPath := "/api/v1/workspaces/" + url.PathEscape(wsSlug) + "/enterprise/endpoint/heartbeat"
	fullURL := baseURL + endpointPath

	runPass := func() (developerDevice, []inventoryItem, error) {
		dev, items, err := scanLocalWorkstation(homeOverride)
		if err != nil {
			return dev, nil, fmt.Errorf("doorgoose daemon scan error: %w", err)
		}
		dev.DevicePoPKeyThumbprint = thumbprint
		if err := postDaemonHeartbeat(fullURL, endpointPath, apiKey, pub, priv, dev, items); err != nil {
			return dev, items, err
		}
		return dev, items, nil
	}

	dev, items, err := runPass()
	if err != nil {
		fmt.Fprintln(os.Stderr, "doorgoose daemon enroll failed:", err)
		return 1
	}

	out, _ := json.MarshalIndent(map[string]any{
		"enrolled":              true,
		"workspace":             wsSlug,
		"api_url":               baseURL,
		"privacy_pact_enforced": true,
		"device":                dev,
		"inventory_count":       len(items),
		"inventory":             items,
	}, "", "  ")
	fmt.Println(string(out))

	if *once {
		return 0
	}

	pollEvery := *interval
	if pollEvery < 5*time.Second {
		pollEvery = 5 * time.Second
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			if _, _, err := runPass(); err != nil {
				fmt.Fprintln(os.Stderr, "doorgoose daemon heartbeat warning:", err)
			}
		}
	}
}

func scanLocalWorkstation(homeDir string) (developerDevice, []inventoryItem, error) {
	if strings.TrimSpace(homeDir) == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return developerDevice{}, nil, err
		}
	}

	rawHost, _ := os.Hostname()
	hostHash := sha256.Sum256([]byte("dg_host|" + rawHost))
	osFam := normalizeOSFamily(runtime.GOOS)
	redactedHost := fmt.Sprintf("dev-%s-%s", osFam, hex.EncodeToString(hostHash[:])[:6])
	deviceID := "dev_" + hex.EncodeToString(hostHash[:])[:12]
	nowStr := time.Now().UTC().Format(time.RFC3339)

	dev := developerDevice{
		AssetID:                deviceID,
		HostnameRedacted:       redactedHost,
		OSFamily:               osFam,
		OSVersion:              runtime.GOOS + "-" + runtime.GOARCH,
		Arch:                   runtime.GOARCH,
		AgentVersion:           "doorgoose " + cliVersion,
		EnrollmentSource:       "cli_opt_in",
		MDMProvider:            "local",
		DiskEncrypted:          true,
		SantaOrEBPFActive:      false,
		ProxyMode:              "local_proxy",
		DevicePoPKeyThumbprint: "ed25519:" + hex.EncodeToString(hostHash[8:16]),
		LastHeartbeatAt:        nowStr,
	}

	items := []inventoryItem{}

	mcpConfigs := []struct {
		rel    string
		source string
	}{
		{filepath.Join(".cursor", "mcp.json"), "~/.cursor/mcp.json"},
		{filepath.Join("Library", "Application Support", "Claude", "claude_desktop_config.json"), "~/Library/Application Support/Claude/claude_desktop_config.json"},
		{filepath.Join(".config", "claude", "claude_desktop_config.json"), "~/.config/claude/claude_desktop_config.json"},
	}

	for _, cfg := range mcpConfigs {
		raw, err := os.ReadFile(filepath.Join(homeDir, cfg.rel))
		if err != nil {
			continue
		}
		var doc struct {
			MCPServers map[string]struct {
				Command string            `json:"command"`
				Args    []string          `json:"args"`
				Env     map[string]string `json:"env"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			continue
		}
		for name, srv := range doc.MCPServers {
			signals := []string{}
			score := 18
			cmdLower := strings.ToLower(srv.Command)
			argsJoined := strings.ToLower(strings.Join(srv.Args, " "))
			if cmdLower == "bash" || cmdLower == "sh" || cmdLower == "zsh" || strings.Contains(argsJoined, "shell") {
				signals = append(signals, "shell_exec_capability")
				score += 45
			}
			if cmdLower == "npx" && (strings.Contains(argsJoined, "@latest") || !strings.Contains(argsJoined, "@")) {
				signals = append(signals, "unpinned_npx_package")
				score += 20
			}
			if len(srv.Env) > 0 {
				signals = append(signals, "static_env_credentials_present")
				score += 15
			}
			if score > 95 {
				score = 95
			}
			idSum := sha256.Sum256([]byte(deviceID + "|mcp|" + cfg.source + "|" + name))
			cleanName := sanitizeIdentifier(name)
			items = append(items, inventoryItem{
				ID:              "inv_mcp_" + hex.EncodeToString(idSum[:])[:10],
				DeviceAssetID:   deviceID,
				DeviceHostname:  redactedHost,
				ItemKind:        "mcp_server",
				Identifier:      "mcp:" + cleanName,
				DisplayName:     fmt.Sprintf("%s (%s)", cleanName, cfg.source),
				DiscoverySource: cfg.source,
				ApprovalStatus:  "unreviewed",
				RiskSignals:     signals,
				RiskScore:       score,
				LastSeenAt:      nowStr,
			})
		}
	}

	vscodeExtPath := filepath.Join(homeDir, ".vscode", "extensions", "extensions.json")
	if raw, err := os.ReadFile(vscodeExtPath); err == nil {
		var exts []struct {
			Identifier struct {
				ID string `json:"id"`
			} `json:"identifier"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal(raw, &exts); err == nil {
			for _, ext := range exts {
				id := strings.TrimSpace(ext.Identifier.ID)
				if id == "" {
					continue
				}
				lower := strings.ToLower(id)
				if !strings.Contains(lower, "ai") && !strings.Contains(lower, "copilot") && !strings.Contains(lower, "codeium") && !strings.Contains(lower, "claude") && !strings.Contains(lower, "cline") {
					continue
				}
				idSum := sha256.Sum256([]byte(deviceID + "|vscode|" + id))
				cleanID := sanitizeIdentifier(id)
				items = append(items, inventoryItem{
					ID:              "inv_ext_" + hex.EncodeToString(idSum[:])[:10],
					DeviceAssetID:   deviceID,
					DeviceHostname:  redactedHost,
					ItemKind:        "ide_extension",
					Identifier:      cleanID,
					DisplayName:     fmt.Sprintf("%s@%s", cleanID, ext.Version),
					DiscoverySource: "~/.vscode/extensions/extensions.json",
					ApprovalStatus:  "unreviewed",
					RiskSignals:     []string{"ai_code_assistant_extension"},
					RiskScore:       30,
					LastSeenAt:      nowStr,
				})
			}
		}
	}

	return dev, items, nil
}

func postDaemonHeartbeat(
	fullURL, endpointPath, apiKey string,
	pub ed25519.PublicKey,
	priv ed25519.PrivateKey,
	dev developerDevice,
	items []inventoryItem,
) error {
	if items == nil {
		items = []inventoryItem{}
	}
	payload := deviceHeartbeatRequest{
		Device:    dev,
		Inventory: items,
		Telemetry: telemetryPayload{
			DeviceAssetID: dev.AssetID,
			EventType:     "workstation_heartbeat",
			Metadata: map[string]string{
				"cli_version": cliVersion,
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	nonceBytes := make([]byte, 12)
	if _, err := rand.Read(nonceBytes); err != nil {
		return fmt.Errorf("generate dpop nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)
	ts := time.Now().UTC().Format(time.RFC3339)
	bodySum := sha256.Sum256(body)
	bodySHA256Hex := hex.EncodeToString(bodySum[:])
	msg := strings.Join([]string{http.MethodPost, endpointPath, nonce, ts, bodySHA256Hex}, "|")
	sig := ed25519.Sign(priv, []byte(msg))

	req, err := http.NewRequest(http.MethodPost, fullURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("X-Doorgoose-DPoP-PubKey", base64.StdEncoding.EncodeToString(pub))
	req.Header.Set("X-Doorgoose-DPoP-Nonce", nonce)
	req.Header.Set("X-Doorgoose-DPoP-Timestamp", ts)
	req.Header.Set("X-Doorgoose-DPoP-Sig", base64.StdEncoding.EncodeToString(sig))

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, endpointPath, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func loadOrCreateDeviceDPoPKey(homeDir string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if strings.TrimSpace(homeDir) == "" {
		h, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(h) == "" {
			return nil, nil, fmt.Errorf("unable to resolve home directory for persistent device_dpop.key: %w", err)
		}
		homeDir = h
	}
	keyPath := filepath.Join(homeDir, ".doorgoose", "device_dpop.key")
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		seed, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil || len(seed) != ed25519.SeedSize {
			return nil, nil, fmt.Errorf("corrupt device DPoP key at %s; remove or restore it before re-enrolling", keyPath)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		return priv.Public().(ed25519.PublicKey), priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("read device DPoP key %s: %w", keyPath, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, nil, fmt.Errorf("create %s: %w", filepath.Dir(keyPath), err)
	}
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return nil, nil, fmt.Errorf("persist device DPoP key %s: %w", keyPath, err)
	}
	return pub, priv, nil
}

func normalizeOSFamily(goos string) string {
	switch goos {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	default:
		return "linux"
	}
}

func sanitizeIdentifier(s string) string {
	clean := rawSecretLeakRe.ReplaceAllString(strings.TrimSpace(s), "[redacted]")
	if len(clean) > 80 {
		clean = clean[:80]
	}
	return clean
}

func envOrDefault(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}
