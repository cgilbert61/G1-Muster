package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func createCLIEstateFixture(t *testing.T, estatesDir, id, size, industry, seed, addr string) {
	t.Helper()
	estateDir := filepath.Join(t.TempDir(), id)
	if err := os.MkdirAll(estateDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	scopePath := filepath.Join(estateDir, "scope.json")
	scopeJSON, _ := json.MarshalIndent(map[string]any{
		"estate_name": id,
		"hosts": []map[string]any{{
			"id":         "h1",
			"local_root": estateDir,
			"scan_mode":  "targeted",
		}},
	}, "", "  ")
	if err := os.WriteFile(scopePath, scopeJSON, 0o600); err != nil {
		t.Fatalf("write scope: %v", err)
	}
	descJSON, _ := json.MarshalIndent(map[string]any{
		"estate_id":          id,
		"size":               size,
		"industry":           industry,
		"seed_label":         seed,
		"epoch":              "2026",
		"estate_dir":         estateDir,
		"scope_path":         scopePath,
		"at_profile":         []string{"live"},
		"up_at":              time.Now().UTC().Format(time.RFC3339),
		"liveness_endpoints": []string{addr},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(estatesDir, id+".json"), descJSON, 0o600); err != nil {
		t.Fatalf("write desc: %v", err)
	}
}

func TestCLIScan_EstateDiscovery_SingleAndMultiple(t *testing.T) {
	estatesDir := t.TempDir()
	t.Setenv("MUSTER_ESTATES_DIR", estatesDir)

	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 1: %v", err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 2: %v", err)
	}
	defer ln2.Close()

	createCLIEstateFixture(t, estatesDir, "est-one", "small", "fintech", "s1", ln1.Addr().String())
	createCLIEstateFixture(t, estatesDir, "est-two", "medium", "energy", "s2", ln2.Addr().String())

	origDiscover := discoverEstatesFn
	defer func() { discoverEstatesFn = origDiscover }()
	discoverEstatesFn = func(ctx context.Context, dialFn scan.DialFunc) []scan.EstateDescriptor {
		return scan.DiscoverEstatesInDir(ctx, estatesDir, nil)
	}

	// 1. Two estates up, no --estate or --scope -> lists both, never auto-selects, returns exit 2
	var out1, err1 bytes.Buffer
	code := Run([]string{"scan"}, &out1, &err1)
	if code != 2 {
		t.Fatalf("expected exit 2 when 2 estates up and --estate omitted, got %d (stderr=%s)", code, err1.String())
	}
	if !strings.Contains(out1.String(), "Estate detected: est-one — small/fintech, seed s1") ||
		!strings.Contains(out1.String(), "Estate detected: est-two — medium/energy, seed s2") {
		t.Fatalf("expected both estates printed to stdout, got:\n%s", out1.String())
	}

	// 2. Both --scope and --estate passed -> clear usage error (exit 2)
	var out2, err2 bytes.Buffer
	code = Run([]string{"scan", "--scope", "foo.json", "--estate", "est-one"}, &out2, &err2)
	if code != 2 || !strings.Contains(err2.String(), "cannot specify both") {
		t.Fatalf("expected exit 2 for --scope + --estate, got %d (%s)", code, err2.String())
	}

	// 3. --estate est-one scans its scope.json end-to-end with no hand edits
	outDir := t.TempDir()
	var out3, err3 bytes.Buffer
	code = Run([]string{
		"scan",
		"--estate", "est-one",
		"--key", filepath.Join(outDir, "keys.json"),
		"--out", filepath.Join(outDir, "posture.dsse.json"),
	}, &out3, &err3)
	if code != 0 {
		t.Fatalf("expected exit 0 for --estate est-one, got %d (stderr=%s)", code, err3.String())
	}
	if !strings.Contains(out3.String(), "Estate detected: est-one — small/fintech, seed s1") {
		t.Fatalf("missing detected line in stdout:\n%s", out3.String())
	}
	if !strings.Contains(out3.String(), "Estate:          est-one") {
		t.Fatalf("expected scanned estate report for est-one, got:\n%s", out3.String())
	}
}
