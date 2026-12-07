package fix_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fix"
	"github.com/cgilbert61/G1-Muster/internal/fixtures"
	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/kb"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func TestStep4FixEngineAllClassesSafetyRollbackAndProjection(t *testing.T) {
	ctx := context.Background()
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatalf("StartEstate: %v", err)
	}
	defer est.Close()

	kr, err := crypto.GenerateKeyRing()
	if err != nil {
		t.Fatalf("GenerateKeyRing: %v", err)
	}
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)

	// Scan & Posture
	scanEng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	scanOut, err := scanEng.Run(ctx, est.Scope)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	built, err := posture.BuildEstatePosture(kr, scanOut, 30*24*time.Hour, now)
	if err != nil {
		t.Fatalf("posture: %v", err)
	}

	// Knowledge base + Investigation + Projection
	kbPath := filepath.Join(t.TempDir(), "kb.dsse.json")
	_, _ = kb.WriteSignedKB(kbPath, kr, kb.SeedPayload(now))
	loadedKB, err := kb.LoadVerifiedKB(kbPath, kr, now)
	if err != nil {
		t.Fatalf("LoadVerifiedKB: %v", err)
	}
	invRep := investigate.Investigate(built.PosturePayload, built.PostureSHA256, loadedKB)

	projEnv, projPayload, _, err := fix.ProjectStance(kr, built.PosturePayload, built.PostureSHA256, invRep, []model.FixClass{model.FixClassHybridTLS, model.FixClassSSHHybridKEX}, now)
	if err != nil {
		t.Fatalf("ProjectStance: %v", err)
	}
	if !projPayload.IsProjection || len(projPayload.ResolvedFindingIDs) == 0 {
		t.Fatalf("expected projection flag and resolved findings: %+v", projPayload)
	}
	if vres, err := kr.VerifyDSSEWithPolicy(projEnv, true); err != nil || vres.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("projection envelope failed dual verification: %+v %v", vres, err)
	}

	fixEng := fix.NewEngine(kr, map[string]cloud.Provider{"aws": est.AWS})

	// 1. Propose writes nothing
	beforeNginx, _ := os.ReadFile(est.ModernNginxPath)
	prop, err := fixEng.Propose(ctx, fix.Request{
		PostureHash: built.PostureSHA256,
		ScopeID:     "host-modern",
		ScopeType:   model.ScopeTypeHost,
		FixClass:    model.FixClassHybridTLS,
		Target:      est.ModernNginxPath,
	})
	if err != nil || prop.AlreadyInPlace || !strings.Contains(prop.Diff, "X25519MLKEM768") {
		t.Fatalf("unexpected hybrid-tls proposal: %+v err=%v", prop, err)
	}
	afterProposeNginx, _ := os.ReadFile(est.ModernNginxPath)
	if !bytes.Equal(beforeNginx, afterProposeNginx) {
		t.Fatal("Propose modified host config on disk")
	}

	// 2. Apply host hybrid-tls -> written-not-live + backup + reload cmd + idempotent second run
	res, err := fixEng.Apply(ctx, fix.Request{
		PostureHash:  built.PostureSHA256,
		ScopeID:      "host-modern",
		ScopeType:    model.ScopeTypeHost,
		FixClass:     model.FixClassHybridTLS,
		Target:       est.ModernNginxPath,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:          now,
	})
	if err != nil || res.Payload.Outcome != model.FixOutcomeWrittenNotLive || res.Payload.ReloadCommand == "" {
		t.Fatalf("expected written-not-live with reload command: res=%+v err=%v", res, err)
	}
	if _, err := os.Stat(res.Payload.BackupPath); err != nil {
		t.Fatalf("expected backup file at %s: %v", res.Payload.BackupPath, err)
	}
	// Idempotent re-apply
	resIdem, err := fixEng.Apply(ctx, fix.Request{
		PostureHash:  built.PostureSHA256,
		ScopeID:      "host-modern",
		ScopeType:    model.ScopeTypeHost,
		FixClass:     model.FixClassHybridTLS,
		Target:       est.ModernNginxPath,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:          now,
	})
	if err != nil || resIdem.Payload.Outcome != model.FixOutcomeAlreadyInPlace {
		t.Fatalf("expected already-in-place on second apply: res=%+v err=%v", resIdem, err)
	}

	// 3. Broken-config fix -> fails validation, rolls back byte-identical, records failed
	origBroken, _ := os.ReadFile(est.BrokenConfigPath)
	brokenRes, err := fixEng.Apply(ctx, fix.Request{
		PostureHash:  built.PostureSHA256,
		ScopeID:      "host-legacy",
		ScopeType:    model.ScopeTypeHost,
		FixClass:     model.FixClassHybridTLS,
		Target:       est.BrokenConfigPath,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:          now,
	})
	if err != nil || brokenRes.Payload.Outcome != model.FixOutcomeFailed || !brokenRes.Payload.Validation.RolledBack {
		t.Fatalf("expected broken config fix to fail & rollback: res=%+v err=%v", brokenRes, err)
	}
	afterBroken, _ := os.ReadFile(est.BrokenConfigPath)
	if !bytes.Equal(origBroken, afterBroken) {
		t.Fatal("broken config was not rolled back byte-identically")
	}

	// 4. AWS policy fix with planted validation failure -> rolls back from snapshot, records failed
	est.AWS.FailNextValidation = true
	albARN := "arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/prod-alb/abc/def"
	awsFailRes, err := fixEng.Apply(ctx, fix.Request{
		PostureHash:  built.PostureSHA256,
		ScopeID:      "aws-fixture-acct",
		ScopeType:    model.ScopeTypeCloud,
		FixClass:     model.FixClassHybridTLS,
		Target:       albARN,
		CloudScope:   &est.Scope.Clouds[0],
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:          now,
	})
	if err != nil || awsFailRes.Payload.Outcome != model.FixOutcomeFailed || !awsFailRes.Payload.Validation.RolledBack {
		t.Fatalf("expected AWS validation failure rollback: res=%+v err=%v", awsFailRes, err)
	}
	if est.AWS.Resources[albARN].HybridEnabled {
		t.Fatal("AWS ALB listener was not rolled back to classical policy after validation failure")
	}

	// 5. Key pairing + Local CA (operator-managed, passphrase-encrypted key, dual-root) + SSH hybrid KEX
	pairRes, err := fixEng.Apply(ctx, fix.Request{
		PostureHash:  "posture-rescan-2",
		ScopeID:      "host-modern",
		ScopeType:    model.ScopeTypeHost,
		FixClass:     model.FixClassKeyPairing,
		Target:       est.ModernSigningKey,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:          now,
	})
	if err != nil || pairRes.Payload.Outcome != model.FixOutcomeApplied {
		t.Fatalf("key-pairing failed: res=%+v err=%v", pairRes, err)
	}

	caDir := filepath.Join(t.TempDir(), "internal-ca")
	caRes, err := fixEng.Apply(ctx, fix.Request{
		PostureHash:     "posture-rescan-3",
		ScopeID:         "host-modern",
		ScopeType:       model.ScopeTypeHost,
		FixClass:        model.FixClassLocalCA,
		Target:          caDir,
		CAPassphrase:    "test-operator-passphrase",
		CADualRoot:      true,
		CertValidityDay: 90,
		Confirmation:    model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:             now,
	})
	if err != nil || caRes.Payload.TrustDistribution != "operator-managed" || len(caRes.Payload.DualRootMapping) != 2 {
		t.Fatalf("local-ca failed: res=%+v err=%v", caRes, err)
	}

	sshRes, err := fixEng.Apply(ctx, fix.Request{
		PostureHash:  "posture-rescan-4",
		ScopeID:      "host-modern",
		ScopeType:    model.ScopeTypeHost,
		FixClass:     model.FixClassSSHHybridKEX,
		Target:       est.ModernSSHDPath,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:          now,
	})
	if err != nil || sshRes.Payload.Outcome != model.FixOutcomeWrittenNotLive {
		t.Fatalf("ssh-hybrid-kex failed: res=%+v err=%v", sshRes, err)
	}
}
