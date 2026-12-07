package investigate_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fixtures"
	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/kb"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func TestStep3KnowledgeBaseVerificationVerdictsAndLedger(t *testing.T) {
	dir := t.TempDir()
	pubKR, err := crypto.GenerateKeyRing()
	if err != nil {
		t.Fatalf("GenerateKeyRing: %v", err)
	}
	verifier, err := crypto.NewVerifierKeyRing(pubKR.PublicBundle())
	if err != nil {
		t.Fatalf("NewVerifierKeyRing: %v", err)
	}

	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	kbPath := filepath.Join(dir, "muster-kb.dsse.json")
	if _, err := kb.WriteSignedKB(kbPath, pubKR, kb.SeedPayload(now)); err != nil {
		t.Fatalf("WriteSignedKB: %v", err)
	}

	// 1. Valid dual-signed KB loads cleanly
	loaded, err := kb.LoadVerifiedKB(kbPath, verifier, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("LoadVerifiedKB: %v", err)
	}
	if loaded.Stale {
		t.Fatal("fresh KB should not be marked stale")
	}

	// 2. Stale KB (>90 days) produces warning
	staleLoaded, err := kb.LoadVerifiedKB(kbPath, verifier, now.Add(120*24*time.Hour))
	if err != nil || !staleLoaded.Stale || staleLoaded.StaleWarning == "" {
		t.Fatalf("expected stale warning at +120d: stale=%t err=%v", staleLoaded.Stale, err)
	}

	// 3. Tampered KB MUST fail closed
	rawKB, _ := os.ReadFile(kbPath)
	tampered := strings.Replace(string(rawKB), "2026.12.07", "2026.12.08", 1)
	if tampered == string(rawKB) {
		// Flip a byte inside the base64 signature
		rawKB[len(rawKB)-20] ^= 0x01
		tampered = string(rawKB)
	}
	tamperedPath := filepath.Join(dir, "tampered-kb.dsse.json")
	_ = os.WriteFile(tamperedPath, []byte(tampered), 0o644)
	if _, err := kb.LoadVerifiedKB(tamperedPath, verifier, now); err == nil {
		t.Fatal("expected tampered knowledge base to fail signature verification")
	}

	// 4. Run investigation on fixture estate posture
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatalf("StartEstate: %v", err)
	}
	defer est.Close()
	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	scanOut, err := eng.Run(context.Background(), est.Scope)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	built, err := posture.BuildEstatePosture(pubKR, scanOut, 30*24*time.Hour, now)
	if err != nil {
		t.Fatalf("BuildEstatePosture: %v", err)
	}

	invRep := investigate.Investigate(built.PosturePayload, built.PostureSHA256, loaded)

	var sawFixableHere, sawUpgradeNamingOpenSSL, sawProvidersMoveWithDate, sawNoKnownPath bool
	for _, it := range invRep.Items {
		switch it.Verdict {
		case model.VerdictFixableHere:
			sawFixableHere = true
		case model.VerdictFixableByUpgrade:
			if strings.Contains(it.UpgradeTarget, "OpenSSL 3.5+") {
				sawUpgradeNamingOpenSSL = true
			}
		case model.VerdictProvidersMove:
			if it.Provider != "" && it.AsOf == "2026-12-07" && strings.Contains(it.Guidance, "2026-12-07") {
				sawProvidersMoveWithDate = true
			}
		case model.VerdictNoKnownPath:
			sawNoKnownPath = true
		}
	}
	if !sawFixableHere || !sawUpgradeNamingOpenSSL || !sawProvidersMoveWithDate || !sawNoKnownPath {
		t.Fatalf("missing expected verdicts: fixable=%t upgradeOpenSSL=%t providersMove=%t noKnownPath=%t",
			sawFixableHere, sawUpgradeNamingOpenSSL, sawProvidersMoveWithDate, sawNoKnownPath)
	}

	ledger, ledgerText := investigate.RenderVendorGapLedger(invRep)
	if len(ledger.Groups) == 0 || !strings.Contains(ledgerText, "2026-12-07") || !strings.Contains(ledgerText, "AWS Certificate Manager") {
		t.Fatalf("vendor-gap ledger missing expected provider entries:\n%s", ledgerText)
	}
}
