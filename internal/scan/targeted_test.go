package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func TestTargetedScanSkipsUnrelatedAndAttestsPaths(t *testing.T) {
	root := t.TempDir()

	// Known crypto locations inside root
	sshDir := filepath.Join(root, ".ssh")
	etcSSH := filepath.Join(root, "etc", "ssh")
	// Unrelated directory that targeted mode should NOT traverse
	unrelated := filepath.Join(root, "games", "assets")
	// Explicit extra directory the operator asked to include
	extraDir := filepath.Join(t.TempDir(), "custom-keys")

	for _, d := range []string{sshDir, etcSSH, unrelated, extraDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	if err := os.WriteFile(filepath.Join(sshDir, "id_ed25519"), []byte("dummy-private-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcSSH, "sshd_config"), []byte("KexAlgorithms curve25519-sha256\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unrelated, "stray.key"), []byte("stray-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extraDir, "app.key"), []byte("extra-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	eng := scan.NewEngine(nil, nil)

	// 1. Targeted scan
	out, err := eng.Run(context.Background(), model.ScopeDeclaration{
		EstateName: "targeted-test",
		Hosts: []model.HostScope{{
			ID:        "pc-fast",
			LocalRoot: root,
			ScanMode:  "targeted",
			ExtraDirs: []string{extraDir},
		}},
	})
	if err != nil {
		t.Fatalf("targeted scan failed: %v", err)
	}
	if out.Coverage.ScanMode != "targeted" {
		t.Fatalf("expected coverage scan_mode=targeted, got %q", out.Coverage.ScanMode)
	}
	if len(out.Coverage.TargetedPaths) < 3 {
		t.Fatalf("expected at least 3 attested targeted_paths, got %v", out.Coverage.TargetedPaths)
	}

	var sawSSHKey, sawSSHD, sawExtraKey, sawStray bool
	for _, c := range out.Components {
		for _, f := range c.Findings {
			switch {
			case strings.HasSuffix(f.Target, "id_ed25519"):
				sawSSHKey = true
			case strings.HasSuffix(f.Target, "sshd_config"):
				sawSSHD = true
			case strings.HasSuffix(f.Target, "app.key"):
				sawExtraKey = true
			case strings.HasSuffix(f.Target, "stray.key"):
				sawStray = true
			}
		}
	}
	if !sawSSHKey || !sawSSHD || !sawExtraKey {
		t.Fatalf("expected targeted scan to find ssh key (%t), sshd_config (%t), and extra key (%t)", sawSSHKey, sawSSHD, sawExtraKey)
	}
	if sawStray {
		t.Fatal("targeted scan should NOT have walked unrelated directory games/assets")
	}

	// 2. Full sweep mode MUST find the stray key in games/assets
	fullOut, err := eng.Run(context.Background(), model.ScopeDeclaration{
		EstateName: "full-test",
		Hosts: []model.HostScope{{
			ID:        "pc-full",
			LocalRoot: root,
			ScanMode:  "full",
		}},
	})
	if err != nil {
		t.Fatalf("full scan failed: %v", err)
	}
	if fullOut.Coverage.ScanMode != "full" {
		t.Fatalf("expected coverage scan_mode=full, got %q", fullOut.Coverage.ScanMode)
	}
	var fullSawStray bool
	for _, c := range fullOut.Components {
		for _, f := range c.Findings {
			if strings.HasSuffix(f.Target, "stray.key") {
				fullSawStray = true
			}
		}
	}
	if !fullSawStray {
		t.Fatal("full sweep should have discovered stray.key in games/assets")
	}
}

func TestValidateScopeRejectsInvalidScanMode(t *testing.T) {
	err := scan.ValidateScope(model.ScopeDeclaration{
		EstateName: "bad-mode",
		Hosts: []model.HostScope{{
			ID:        "h1",
			LocalRoot: ".",
			ScanMode:  "turbo",
		}},
	})
	if err == nil {
		t.Fatal("expected invalid scan_mode to be rejected")
	}
}

func TestWindowsCertStoreScan(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows certificate store test only runs on Windows")
	}
	eng := scan.NewEngine(nil, nil)
	out, err := eng.Run(context.Background(), model.ScopeDeclaration{
		EstateName: "win-certstore-test",
		Hosts: []model.HostScope{{
			ID:               "win-pc",
			IncludeCertStore: true,
		}},
	})
	if err != nil {
		t.Fatalf("windows cert store scan failed: %v", err)
	}
	if len(out.Coverage.CertStoresScanned) == 0 {
		t.Fatal("expected at least one Windows cert store in coverage.cert_stores_scanned")
	}
	if len(out.Components) == 0 || len(out.Components[0].Findings) == 0 {
		t.Fatal("expected certificate findings from Windows certificate stores")
	}
	t.Logf("Windows cert store scan found %d certificates across %v", len(out.Components[0].Findings), out.Coverage.CertStoresScanned)
}
