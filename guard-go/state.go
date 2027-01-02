package guardgo

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxStateFileBytes = 64 * 1024

type persistedRevisionState struct {
	Revision      *int64
	PublishedAtMs *int64
}

type persistedRevisionPayload struct {
	Version       int    `json:"version"`
	Revision      *int64 `json:"revision"`
	PublishedAtMs *int64 `json:"publishedAtMs,omitempty"`
}

func resolveStateKey(cfgWorkspaceID, bundleWorkspaceID, cfgKey string, pub ed25519.PublicKey) string {
	scopeWorkspace := strings.TrimSpace(cfgWorkspaceID)
	if scopeWorkspace == "" {
		scopeWorkspace = strings.TrimSpace(bundleWorkspaceID)
	}
	if scopeWorkspace == "" {
		scopeWorkspace = strings.TrimSpace(cfgKey)
	}
	scopeKey := base64.StdEncoding.EncodeToString(pub)
	return stateFileName(scopeWorkspace, scopeKey)
}

func stateFileName(scopeWorkspace, scopePublicKey string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode([]string{"v1", scopeWorkspace, scopePublicKey}); err != nil {
		return ""
	}
	encoded := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(encoded)
	return "guard-revision-" + hex.EncodeToString(sum[:16]) + ".json"
}

func parsePublishedAtMs(raw string) *int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		if ms := t.UnixMilli(); ms >= 0 {
			return &ms
		}
		return nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		if ms := t.UnixMilli(); ms >= 0 {
			return &ms
		}
	}
	return nil
}

func isBundleOlderThan(incomingRev, incomingPubMs, baseRev, basePubMs *int64) bool {
	if baseRev != nil {
		if incomingRev == nil || *incomingRev < *baseRev {
			return true
		}
		if *incomingRev > *baseRev {
			return false
		}
		return basePubMs != nil && incomingPubMs != nil && *incomingPubMs < *basePubMs
	}
	return basePubMs != nil && incomingPubMs != nil && *incomingPubMs < *basePubMs
}

func (g *Guard) isOlderBundleInMemoryLocked(incomingRev, incomingPubMs *int64) bool {
	if !g.hasBundle {
		return false
	}
	return isBundleOlderThan(incomingRev, incomingPubMs, g.bundleRevision, g.bundlePublishedAtMs)
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func parsePersistedRevisionBytes(raw []byte) (*persistedRevisionState, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var obj struct {
		Revision      *int64 `json:"revision"`
		PublishedAtMs *int64 `json:"publishedAtMs"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, false
	}
	if obj.Revision != nil && *obj.Revision < 0 {
		return nil, false
	}
	if obj.PublishedAtMs != nil && *obj.PublishedAtMs < 0 {
		return nil, false
	}
	if obj.Revision == nil && obj.PublishedAtMs == nil {
		return nil, false
	}
	return &persistedRevisionState{
		Revision:      obj.Revision,
		PublishedAtMs: obj.PublishedAtMs,
	}, true
}

func (g *Guard) warnStateOnceLocked(warnKey, msg string) {
	if g.stateWarnedKeys == nil {
		g.stateWarnedKeys = make(map[string]struct{})
	}
	if _, warned := g.stateWarnedKeys[warnKey]; warned {
		return
	}
	g.stateWarnedKeys[warnKey] = struct{}{}
	log.Print(msg)
}

func (g *Guard) loadPersistedRevisionLocked(stateKey string) *persistedRevisionState {
	if g.persistedRevisions == nil {
		g.persistedRevisions = make(map[string]*persistedRevisionState)
	}
	if cached, ok := g.persistedRevisions[stateKey]; ok {
		return cached
	}
	filePath := filepath.Join(g.Config.StateDir, stateKey)
	f, err := os.OpenFile(filePath, os.O_RDONLY|openNoFollowFlag, 0)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			g.warnStateOnceLocked("read:"+stateKey, fmt.Sprintf("doorgoose guard: could not read revision file in %s; ignoring saved state", g.Config.StateDir))
		}
		g.persistedRevisions[stateKey] = nil
		return nil
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxStateFileBytes {
		g.warnStateOnceLocked("read:"+stateKey, fmt.Sprintf("doorgoose guard: ignoring broken revision file in %s", g.Config.StateDir))
		g.persistedRevisions[stateKey] = nil
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStateFileBytes+1))
	if err != nil || len(raw) > maxStateFileBytes {
		g.warnStateOnceLocked("read:"+stateKey, fmt.Sprintf("doorgoose guard: ignoring broken revision file in %s", g.Config.StateDir))
		g.persistedRevisions[stateKey] = nil
		return nil
	}
	parsed, ok := parsePersistedRevisionBytes(raw)
	if !ok {
		g.warnStateOnceLocked("read:"+stateKey, fmt.Sprintf("doorgoose guard: ignoring broken revision file in %s", g.Config.StateDir))
		g.persistedRevisions[stateKey] = nil
		return nil
	}
	g.persistedRevisions[stateKey] = parsed
	return parsed
}

func (g *Guard) savePersistedRevisionLocked(stateKey string, incomingRev, incomingPubMs *int64, prior *persistedRevisionState) {
	if incomingRev == nil && incomingPubMs == nil {
		return
	}
	if prior != nil &&
		equalInt64Ptr(prior.Revision, incomingRev) &&
		(incomingPubMs == nil || (prior.PublishedAtMs != nil && *prior.PublishedAtMs >= *incomingPubMs)) {
		return
	}
	if g.persistedRevisions == nil {
		g.persistedRevisions = make(map[string]*persistedRevisionState)
	}
	raw, err := json.Marshal(persistedRevisionPayload{
		Version:       1,
		Revision:      incomingRev,
		PublishedAtMs: incomingPubMs,
	})
	if err != nil {
		return
	}
	body := append(raw, '\n')

	if err := os.MkdirAll(g.Config.StateDir, 0o700); err != nil {
		g.warnStateOnceLocked("write:"+stateKey, fmt.Sprintf("doorgoose guard: could not write revision file in %s; continuing without saving", g.Config.StateDir))
		return
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpPath := filepath.Join(g.Config.StateDir, fmt.Sprintf(".%s.tmp-%d-%x", stateKey, time.Now().UnixNano(), rnd))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollowFlag, 0o600)
	if err != nil {
		g.warnStateOnceLocked("write:"+stateKey, fmt.Sprintf("doorgoose guard: could not write revision file in %s; continuing without saving", g.Config.StateDir))
		return
	}
	_, writeErr := f.Write(body)
	chmodErr := f.Chmod(0o600)
	closeErr := f.Close()
	if writeErr != nil || chmodErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		g.warnStateOnceLocked("write:"+stateKey, fmt.Sprintf("doorgoose guard: could not write revision file in %s; continuing without saving", g.Config.StateDir))
		return
	}
	filePath := filepath.Join(g.Config.StateDir, stateKey)
	if err := os.Rename(tmpPath, filePath); err != nil {
		_ = os.Remove(tmpPath)
		g.warnStateOnceLocked("write:"+stateKey, fmt.Sprintf("doorgoose guard: could not write revision file in %s; continuing without saving", g.Config.StateDir))
		return
	}
	g.persistedRevisions[stateKey] = &persistedRevisionState{
		Revision:      cloneInt64Ptr(incomingRev),
		PublishedAtMs: cloneInt64Ptr(incomingPubMs),
	}
}
