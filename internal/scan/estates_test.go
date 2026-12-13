package scan

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestEstateFixture(t *testing.T, estatesDir, id, size, industry, seed, endpointAddr string) (estateDir, scopePath string) {
	t.Helper()
	estateDir = filepath.Join(t.TempDir(), id)
	if err := os.MkdirAll(estateDir, 0o755); err != nil {
		t.Fatalf("mkdir estateDir: %v", err)
	}
	scopePath = filepath.Join(estateDir, "scope.json")
	scopeObj := map[string]any{
		"estate_name": id,
		"hosts": []map[string]any{{
			"id":         "web-01",
			"local_root": estateDir,
			"scan_mode":  "targeted",
		}},
		"networks": []map[string]any{{
			"id": "live-tier",
			"endpoints": []map[string]any{{
				"id":       "api-tls",
				"address":  endpointAddr,
				"protocol": "tls",
			}},
		}},
	}
	sb, _ := json.MarshalIndent(scopeObj, "", "  ")
	if err := os.WriteFile(scopePath, sb, 0o600); err != nil {
		t.Fatalf("write scope.json: %v", err)
	}

	desc := map[string]any{
		"estate_id":  id,
		"size":       size,
		"industry":   industry,
		"seed_label": seed,
		"epoch":      2026,
		"estate_dir": estateDir,
		"scope_path": scopePath,
		"at_profile": []string{"live", "tls"},
		"up_at":      time.Now().UTC().Format(time.RFC3339),
	}
	db, _ := json.MarshalIndent(desc, "", "  ")
	if err := os.WriteFile(filepath.Join(estatesDir, id+".json"), db, 0o600); err != nil {
		t.Fatalf("write descriptor: %v", err)
	}
	return estateDir, scopePath
}

func TestDiscoverEstates_NoDescriptorPresent(t *testing.T) {
	emptyDir := t.TempDir()
	got := DiscoverEstatesInDir(context.Background(), emptyDir, nil)
	if len(got) != 0 {
		t.Fatalf("expected 0 estates in empty dir, got %d", len(got))
	}
	// Missing dir must also return empty silently
	gotMissing := DiscoverEstatesInDir(context.Background(), filepath.Join(emptyDir, "does-not-exist"), nil)
	if len(gotMissing) != 0 {
		t.Fatalf("expected 0 estates for missing dir, got %d", len(gotMissing))
	}
}

func TestDiscoverEstates_ValidLiveAndStaleAndCorrupt(t *testing.T) {
	estatesDir := t.TempDir()

	// 1. Start a real local TCP listener for the live estate
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	writeTestEstateFixture(t, estatesDir, "fin-small-01", "small", "fintech", "alpha-7", ln.Addr().String())
	// 2. Stale descriptor pointing at an unreachable endpoint
	writeTestEstateFixture(t, estatesDir, "stale-down-01", "medium", "health", "beta-2", "127.0.0.1:1")
	// 3. Corrupt JSON descriptor
	_ = os.WriteFile(filepath.Join(estatesDir, "corrupt.json"), []byte("{not valid json"), 0o600)
	// 4. Descriptor containing forbidden truth data -> must be rejected
	truthDir := filepath.Join(t.TempDir(), "truth-est")
	_ = os.MkdirAll(truthDir, 0o755)
	truthDesc, _ := json.Marshal(map[string]any{
		"estate_id":  "truth-leak-01",
		"size":       "small",
		"industry":   "gov",
		"seed_label": "gamma-1",
		"epoch":      "1",
		"estate_dir": truthDir,
		"scope_path": filepath.Join(truthDir, "scope.json"),
		"at_profile": "live",
		"up_at":      time.Now().UTC().Format(time.RFC3339),
		"truth":      map[string]any{"findings": 42},
	})
	_ = os.WriteFile(filepath.Join(estatesDir, "truth-leak-01.json"), truthDesc, 0o600)

	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == ln.Addr().String() {
			return net.DialTimeout(network, addr, 500*time.Millisecond)
		}
		return nil, errors.New("connection refused")
	}

	got := DiscoverEstatesInDir(context.Background(), estatesDir, dialFn)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 live valid estate, got %d: %+v", len(got), got)
	}
	if got[0].EstateID != "fin-small-01" {
		t.Fatalf("expected fin-small-01, got %q", got[0].EstateID)
	}
	wantLine := "Estate detected: fin-small-01 — small/fintech, seed alpha-7"
	if line := FormatDetectedLine(got[0]); line != wantLine {
		t.Fatalf("FormatDetectedLine mismatch:\n  got:  %q\n  want: %q", line, wantLine)
	}
}

func TestDiscoverEstates_TwoLiveEstatesSimultaneously(t *testing.T) {
	estatesDir := t.TempDir()
	ln1, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln1.Close()
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln2.Close()

	writeTestEstateFixture(t, estatesDir, "est-alpha", "small", "finance", "seed-a", ln1.Addr().String())
	writeTestEstateFixture(t, estatesDir, "est-beta", "large", "defense", "seed-b", ln2.Addr().String())

	got := DiscoverEstatesInDir(context.Background(), estatesDir, nil)
	if len(got) != 2 {
		t.Fatalf("expected 2 live estates, got %d", len(got))
	}
	if got[0].EstateID != "est-alpha" || got[1].EstateID != "est-beta" {
		t.Fatalf("unexpected estate order/IDs: %+v", got)
	}
}
