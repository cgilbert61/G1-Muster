package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fix"
	"github.com/cgilbert61/G1-Muster/internal/fixtures"
	"github.com/cgilbert61/G1-Muster/internal/gui"
	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/kb"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/render"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

// Acceptance #1: Fixture estate scans end to end; component records per scope;
// estate posture record's coverage statement matches what was actually scanned,
// unreachable host listed as declared-but-not-reached, blocked probe classed unknown.
func TestAcceptance01_FixtureEstateScanAndCoverage(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatalf("StartEstate: %v", err)
	}
	defer est.Close()

	kr, err := crypto.GenerateKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	out, err := eng.Run(context.Background(), est.Scope)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	built, err := posture.BuildEstatePosture(kr, out, model.DefaultPostureExpiry(), time.Now().UTC())
	if err != nil {
		t.Fatalf("BuildEstatePosture: %v", err)
	}

	if len(built.Components) != 5 {
		t.Fatalf("expected 5 per-scope component records, got %d", len(built.Components))
	}
	vrep := posture.VerifyPostureEnvelope(kr, built.PostureEnvelope, time.Now().UTC())
	if !vrep.Genuine || !vrep.Current || vrep.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("posture failed verification: %+v", vrep)
	}
	if !slices.Contains(vrep.DeclaredButNotReached, "host:host-unreachable") {
		t.Fatalf("unreachable host missing from declared_but_not_reached: %v", vrep.DeclaredButNotReached)
	}
	foundUnknown := false
	for _, f := range built.PosturePayload.Findings {
		if f.ID == "probe-ep-blocked-probe-blocked" && f.Class == model.ClassUnknown {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Fatal("blocked probe was not classified as unknown")
	}
}

// Acceptance #2: The planted configured-vs-observed disagreement is reported as a finding.
func TestAcceptance02_ConfiguredVsObservedDisagreement(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer est.Close()

	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	out, err := eng.Run(context.Background(), est.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Disagreements) == 0 {
		t.Fatal("expected planted configured-vs-observed disagreement finding")
	}
	if !strings.Contains(out.Disagreements[0].Summary, "hybrid=true") || !strings.Contains(out.Disagreements[0].Summary, "hybrid=false") {
		t.Fatalf("unexpected disagreement summary: %s", out.Disagreements[0].Summary)
	}
}

// Acceptance #3: Exposure classes are correct on the three planted exposure fixtures.
func TestAcceptance03_ExposureClasses(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer est.Close()

	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	out, err := eng.Run(context.Background(), est.Scope)
	if err != nil {
		t.Fatal(err)
	}

	got := make(map[string]model.ExposureClass)
	for _, c := range out.Components {
		for _, f := range c.Findings {
			got[f.ID] = f.ExposureClass
		}
	}
	if got["probe-ep-tls-classical-kex"] != model.ExposureHarvestableNow {
		t.Fatalf("classical TLS KEX expected harvestable-now, got %q", got["probe-ep-tls-classical-kex"])
	}
	if got["host-host-modern-key-release-signing-key"] != model.ExposureForgeLater {
		t.Fatalf("long-lived signing key expected forge-later, got %q", got["host-host-modern-key-release-signing-key"])
	}
	if got["aws-kms-wrap-key-001"] != model.ExposureBreaksAtQ {
		t.Fatalf("KMS wrapped key expected breaks-at-q, got %q", got["aws-kms-wrap-key-001"])
	}
}

// Acceptance #4: The upgrade-path gap verdicts fixable-by-upgrade naming the version;
// the no-option gap verdicts providers-move with its as-of date rendered.
func TestAcceptance04_InvestigationVerdicts(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer est.Close()

	kr, _ := crypto.GenerateKeyRing()
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	kbPath := filepath.Join(t.TempDir(), "kb.dsse.json")
	_, _ = kb.WriteSignedKB(kbPath, kr, kb.SeedPayload(now))
	loadedKB, err := kb.LoadVerifiedKB(kbPath, kr, now)
	if err != nil {
		t.Fatal(err)
	}

	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	out, _ := eng.Run(context.Background(), est.Scope)
	built, _ := posture.BuildEstatePosture(kr, out, model.DefaultPostureExpiry(), now)
	inv := investigate.Investigate(built.PosturePayload, built.PostureSHA256, loadedKB)

	var upgradeOK, providerOK bool
	for _, it := range inv.Items {
		if it.ScopeID == "host-legacy" && it.Verdict == model.VerdictFixableByUpgrade && strings.Contains(it.UpgradeTarget, "OpenSSL 3.5+") {
			upgradeOK = true
		}
		if it.FindingID == "aws-acm-pub-cert-001" && it.Verdict == model.VerdictProvidersMove && it.AsOf == "2026-12-07" && strings.Contains(it.Guidance, "2026-12-07") {
			providerOK = true
		}
	}
	if !upgradeOK {
		t.Fatal("upgrade-path gap did not verdict fixable-by-upgrade naming OpenSSL 3.5+")
	}
	if !providerOK {
		t.Fatal("no-option gap did not verdict providers-move with as-of date rendered")
	}
}

// Acceptance #5: The knowledge base refuses to load with a tampered signature.
func TestAcceptance05_TamperedKBRejected(t *testing.T) {
	kr, _ := crypto.GenerateKeyRing()
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	kbPath := filepath.Join(t.TempDir(), "kb.dsse.json")
	_, _ = kb.WriteSignedKB(kbPath, kr, kb.SeedPayload(now))

	raw, _ := os.ReadFile(kbPath)
	var env crypto.DSSEEnvelope
	_ = json.Unmarshal(raw, &env)
	// Tamper ML-DSA-65 signature byte
	sigBytes := []byte(env.Signatures[1].Sig)
	if sigBytes[10] == 'A' {
		sigBytes[10] = 'B'
	} else {
		sigBytes[10] = 'A'
	}
	env.Signatures[1].Sig = string(sigBytes)
	tamperedBytes, _ := json.MarshalIndent(env, "", "  ")
	_ = os.WriteFile(kbPath, tamperedBytes, 0o644)

	if _, err := kb.LoadVerifiedKB(kbPath, kr, now); err == nil {
		t.Fatal("expected tampered KB to be rejected")
	}
}

// Acceptance #6: A projected stance renders from selected fix classes and is marked as a projection in the artifact.
func TestAcceptance06_ProjectedStance(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer est.Close()

	kr, _ := crypto.GenerateKeyRing()
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	kbPath := filepath.Join(t.TempDir(), "kb.dsse.json")
	_, _ = kb.WriteSignedKB(kbPath, kr, kb.SeedPayload(now))
	loadedKB, _ := kb.LoadVerifiedKB(kbPath, kr, now)

	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	out, _ := eng.Run(context.Background(), est.Scope)
	built, _ := posture.BuildEstatePosture(kr, out, model.DefaultPostureExpiry(), now)
	inv := investigate.Investigate(built.PosturePayload, built.PostureSHA256, loadedKB)

	projEnv, projPayload, _, err := fix.ProjectStance(kr, built.PosturePayload, built.PostureSHA256, inv, []model.FixClass{model.FixClassHybridTLS}, now)
	if err != nil {
		t.Fatalf("ProjectStance: %v", err)
	}
	if !projPayload.IsProjection {
		t.Fatal("projection artifact missing is_projection=true")
	}
	raw, _ := projEnv.DecodePayload()
	if !strings.Contains(string(raw), `"is_projection":true`) {
		t.Fatalf("signed projection payload does not contain is_projection:true: %s", string(raw))
	}
	if vres, err := kr.VerifyDSSEWithPolicy(projEnv, true); err != nil || vres.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("projection failed dual verification: %+v %v", vres, err)
	}
}

// Acceptance #7: Broken-config fix fails validation, rolls back byte-identical, recorded as failed.
// AWS policy fix rolls back from snapshot on planted validation failure.
func TestAcceptance07_ValidationFailureRollback(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer est.Close()

	kr, _ := crypto.GenerateKeyRing()
	fixEng := fix.NewEngine(kr, map[string]cloud.Provider{"aws": est.AWS})
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)

	origBroken, _ := os.ReadFile(est.BrokenConfigPath)
	hostRes, err := fixEng.Apply(context.Background(), fix.Request{
		PostureHash:  "posture-acc7",
		ScopeID:      "host-legacy",
		ScopeType:    model.ScopeTypeHost,
		FixClass:     model.FixClassHybridTLS,
		Target:       est.BrokenConfigPath,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:          now,
	})
	if err != nil || hostRes.Payload.Outcome != model.FixOutcomeFailed || !hostRes.Payload.Validation.RolledBack {
		t.Fatalf("broken config expected failed+rolledback: %+v err=%v", hostRes, err)
	}
	afterBroken, _ := os.ReadFile(est.BrokenConfigPath)
	if !bytes.Equal(origBroken, afterBroken) {
		t.Fatal("broken config rollback was not byte-identical")
	}

	est.AWS.FailNextValidation = true
	albARN := "arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/prod-alb/abc/def"
	awsRes, err := fixEng.Apply(context.Background(), fix.Request{
		PostureHash:  "posture-acc7",
		ScopeID:      "aws-fixture-acct",
		ScopeType:    model.ScopeTypeCloud,
		FixClass:     model.FixClassHybridTLS,
		Target:       albARN,
		CloudScope:   &est.Scope.Clouds[0],
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"},
		Now:          now,
	})
	if err != nil || awsRes.Payload.Outcome != model.FixOutcomeFailed || !awsRes.Payload.Validation.RolledBack {
		t.Fatalf("AWS validation failure expected failed+rolledback: %+v err=%v", awsRes, err)
	}
	if est.AWS.Resources[albARN].HybridEnabled {
		t.Fatal("AWS resource was not restored from snapshot")
	}
}

// Acceptance #8: GUI and CLI confirmations of the same fix produce structurally identical
// fix records with the same signature basis (plus localhost-only exposure fence check).
func TestAcceptance08_GUICLIParity(t *testing.T) {
	// Verify GUI exposure fence: remote bind without allowRemote + token MUST be rejected
	if err := gui.ValidateListenPolicy("0.0.0.0:8080", false, ""); err == nil {
		t.Fatal("expected non-localhost bind without --allow-remote and --auth-token to fail")
	}
	if err := gui.ValidateListenPolicy("0.0.0.0:8080", true, ""); err == nil {
		t.Fatal("expected non-localhost bind without --auth-token to fail")
	}
	if err := gui.ValidateListenPolicy("127.0.0.1:8080", false, ""); err != nil {
		t.Fatalf("localhost bind should succeed by default: %v", err)
	}

	kr, _ := crypto.GenerateKeyRing()
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)

	// Two identical nginx configs so CLI and GUI apply the exact same fix independently
	dir := t.TempDir()
	cfgCLI := filepath.Join(dir, "cli-nginx.conf")
	cfgGUI := filepath.Join(dir, "gui-nginx.conf")
	sample := "server {\n    listen 443 ssl;\n    ssl_ecdh_curve X25519:secp256r1;\n}\n"
	_ = os.WriteFile(cfgCLI, []byte(sample), 0o644)
	_ = os.WriteFile(cfgGUI, []byte(sample), 0o644)

	cliEng := fix.NewEngine(kr, nil)
	cliRes, err := cliEng.Apply(context.Background(), fix.Request{
		PostureHash:  "posture-parity",
		ScopeID:      "host-modern",
		ScopeType:    model.ScopeTypeHost,
		FixClass:     model.FixClassHybridTLS,
		Target:       cfgCLI,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli", ConfirmedAt: now.Format(time.RFC3339)},
		Now:          now,
	})
	if err != nil {
		t.Fatalf("CLI Apply: %v", err)
	}

	guiEng := fix.NewEngine(kr, nil)
	h, err := gui.NewHandler(gui.Config{
		ListenAddr: "127.0.0.1:8080",
		KeyRing:    kr,
		ScanEngine: scan.NewEngine(nil, nil),
		FixEngine:  guiEng,
	})
	if err != nil {
		t.Fatalf("gui.NewHandler: %v", err)
	}

	bodyBytes, _ := json.Marshal(fix.Request{
		PostureHash:  "posture-parity",
		ScopeID:      "host-modern",
		ScopeType:    model.ScopeTypeHost,
		FixClass:     model.FixClassHybridTLS,
		Target:       cfgGUI,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "gui", ConfirmedAt: now.Format(time.RFC3339)},
		Now:          now,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/fix/apply", bytes.NewReader(bodyBytes))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GUI /api/fix/apply returned %d: %s", w.Code, w.Body.String())
	}
	var guiResp struct {
		FixSHA256 string              `json:"fix_sha256"`
		Envelope  crypto.DSSEEnvelope `json:"envelope"`
		Payload   model.FixPayload    `json:"payload"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &guiResp); err != nil {
		t.Fatalf("decode GUI response: %v", err)
	}

	cliVerify, err := kr.VerifyDSSEWithPolicy(cliRes.Envelope, true)
	if err != nil {
		t.Fatalf("verify CLI fix: %v", err)
	}
	guiVerify, err := kr.VerifyDSSEWithPolicy(guiResp.Envelope, true)
	if err != nil {
		t.Fatalf("verify GUI fix: %v", err)
	}

	if cliVerify.SignatureBasis != guiVerify.SignatureBasis || cliVerify.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("signature_basis mismatch: cli=%s gui=%s", cliVerify.SignatureBasis, guiVerify.SignatureBasis)
	}
	if cliRes.Payload.Outcome != guiResp.Payload.Outcome ||
		cliRes.Payload.SigningProfile != guiResp.Payload.SigningProfile ||
		cliRes.Payload.FixClass != guiResp.Payload.FixClass ||
		cliRes.Payload.PostureHash != guiResp.Payload.PostureHash ||
		cliRes.Payload.ReloadCommand != guiResp.Payload.ReloadCommand ||
		cliRes.Payload.Diff != guiResp.Payload.Diff {
		t.Fatalf("CLI and GUI fix records differ structurally:\nCLI=%+v\nGUI=%+v", cliRes.Payload, guiResp.Payload)
	}
}

// Acceptance #9: The full loop (scan -> posture -> investigate -> project -> fix -> re-scan -> delta)
// runs in the FROM scratch Docker image with read-only mounts in scan mode; final delta names both postures by hash.
func TestAcceptance09_DockerFullLoop(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}

	workDir := t.TempDir()
	hostDir := filepath.Join(workDir, "host")
	outDir := filepath.Join(workDir, "out")
	_ = os.MkdirAll(filepath.Join(hostDir, "etc", "nginx"), 0o777)
	_ = os.MkdirAll(filepath.Join(hostDir, ".muster-cap"), 0o777)
	_ = os.MkdirAll(outDir, 0o777)
	// Ensure non-root container UID 65532 can traverse and write mounted temp dirs on Linux CI runners.
	for _, d := range []string{workDir, hostDir, filepath.Join(hostDir, "etc"), filepath.Join(hostDir, "etc", "nginx"), filepath.Join(hostDir, ".muster-cap"), outDir} {
		_ = os.Chmod(d, 0o777)
	}

	_ = os.WriteFile(filepath.Join(hostDir, ".muster-cap", "openssl_kem.txt"), []byte("X25519MLKEM768\n"), 0o644)
	_ = os.WriteFile(filepath.Join(hostDir, "etc", "nginx", "nginx.conf"), []byte("server {\n    listen 443 ssl;\n    ssl_ecdh_curve X25519:secp256r1;\n}\n"), 0o666)
	_ = os.Chmod(filepath.Join(hostDir, "etc", "nginx", "nginx.conf"), 0o666)

	scopeYAML := `estate_name: docker-e2e-estate
hosts:
  - id: host-modern
    local_root: /host
    config_paths:
      - /host/etc/nginx/nginx.conf
never_declared:
  - outside-estate
`
	_ = os.WriteFile(filepath.Join(outDir, "scope.yaml"), []byte(scopeYAML), 0o644)

	repoRoot, _ := filepath.Abs("..")
	buildCmd := exec.Command("docker", "build", "-t", "g1-muster:e2e", ".")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("docker build failed: %v\n%s", err, string(out))
	}

	runDocker := func(hostMountMode string, musterArgs ...string) string {
		t.Helper()
		args := []string{
			"run", "--rm",
			"-v", hostDir + ":/host:" + hostMountMode,
			"-v", outDir + ":/out:rw",
			"g1-muster:e2e",
		}
		args = append(args, musterArgs...)
		cmd := exec.Command("docker", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("docker run %v failed: %v\n%s", musterArgs, err, string(out))
		}
		return string(out)
	}

	// 1. Keygen + external dual-signed KB
	runDocker("ro", "keygen", "--out", "/out/keys.json", "--pub", "/out/pub.json")
	runDocker("ro", "kb", "sign-seed", "--key", "/out/keys.json", "--out", "/out/kb.dsse.json")

	// 2. Scan with :ro host mount -> posture-1
	runDocker("ro", "scan", "--scope", "/out/scope.yaml", "--key", "/out/keys.json", "--out", "/out/posture-1.dsse.json")

	// 3. Verify + Investigate + Project (all :ro host mount)
	verifyOut := runDocker("ro", "verify", "--in", "/out/posture-1.dsse.json", "--pub", "/out/pub.json")
	if !strings.Contains(verifyOut, "GENUINE") {
		t.Fatalf("docker verify did not report GENUINE:\n%s", verifyOut)
	}
	runDocker("ro", "investigate", "--in", "/out/posture-1.dsse.json", "--kb", "/out/kb.dsse.json", "--kb-pub", "/out/pub.json")
	projOut := runDocker("ro", "project", "--in", "/out/posture-1.dsse.json", "--kb", "/out/kb.dsse.json", "--kb-pub", "/out/pub.json", "--key", "/out/keys.json", "--classes", "hybrid-tls", "--out", "/out/projection.dsse.json")
	if !strings.Contains(projOut, "is_projection=true") {
		t.Fatalf("docker projection missing is_projection=true:\n%s", projOut)
	}

	// 4. Propose (:ro) then Apply (:rw explicitly granted for host fix)
	runDocker("ro", "fix", "--posture", "/out/posture-1.dsse.json", "--scope-id", "host-modern", "--class", "hybrid-tls", "--target", "/host/etc/nginx/nginx.conf")
	fixOut := runDocker("rw", "fix", "--posture", "/out/posture-1.dsse.json", "--scope-id", "host-modern", "--class", "hybrid-tls", "--target", "/host/etc/nginx/nginx.conf", "--apply", "--confirm", "--key", "/out/keys.json", "--out", "/out/fix.dsse.json")
	if !strings.Contains(fixOut, "written-not-live") {
		t.Fatalf("docker fix expected written-not-live:\n%s", fixOut)
	}

	// 5. Re-scan (:ro) -> posture-2, then Delta naming both posture records by hash
	runDocker("ro", "scan", "--scope", "/out/scope.yaml", "--key", "/out/keys.json", "--out", "/out/posture-2.dsse.json")
	deltaOut := runDocker("ro", "delta", "--old", "/out/posture-1.dsse.json", "--new", "/out/posture-2.dsse.json")

	env1, _ := posture.LoadEnvelope(filepath.Join(outDir, "posture-1.dsse.json"))
	env2, _ := posture.LoadEnvelope(filepath.Join(outDir, "posture-2.dsse.json"))
	h1, _ := env1.PayloadSHA256()
	h2, _ := env2.PayloadSHA256()
	if !strings.Contains(deltaOut, h1) || !strings.Contains(deltaOut, h2) || !strings.Contains(deltaOut, "classical-only -> hybrid") {
		t.Fatalf("docker delta missing expected hashes or transition:\nh1=%s\nh2=%s\n%s", h1, h2, deltaOut)
	}
}

// Acceptance #10: Network monitor during the run confirms connections ONLY to declared targets.
func TestAcceptance10_NetworkMonitorDeclaredOnly(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer est.Close()

	declared := map[string]bool{
		est.ClassicalTLSAddr: true,
		est.HybridTLSAddr:    true,
		est.ClassicalSSHAddr: true,
		est.BlockedProbeAddr: true,
		est.UnreachableAddr:  true,
	}

	var mu sync.Mutex
	var dialed []string
	baseDialer := &net.Dialer{Timeout: 3 * time.Second}
	monitoredDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		if !declared[addr] {
			t.Errorf("NETWORK FENCE VIOLATION: attempted connection to undeclared address %q", addr)
		}
		return baseDialer.DialContext(ctx, network, addr)
	}

	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, monitoredDial)
	if _, err := eng.Run(context.Background(), est.Scope); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(dialed) == 0 {
		t.Fatal("expected monitored dialer to record declared endpoint probes")
	}
}

// Acceptance #11: Vocabulary scan of code, docs, and README: no banned terms;
// no readiness score, grade, or percentage anywhere in any output.
func TestAcceptance11_VocabularyAndNoScoreFence(t *testing.T) {
	// Split literals so this test file itself never contains the banned strings verbatim
	banned := []string{
		"quantum-" + "proof",
		"quantum-" + "safe",
	}

	repoRoot, _ := filepath.Abs("..")
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".go" && ext != ".md" && ext != ".html" && ext != ".js" && ext != ".css" && ext != ".yml" && ext != ".yaml" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		lower := strings.ToLower(string(data))
		for _, term := range banned {
			if strings.Contains(lower, term) {
				t.Errorf("VOCABULARY FENCE VIOLATION: %s contains banned term %q", path, term)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	// Verify rendered outputs contain zero readiness score, grade, or percentage
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer est.Close()
	kr, _ := crypto.GenerateKeyRing()
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	out, _ := eng.Run(context.Background(), est.Scope)
	built, _ := posture.BuildEstatePosture(kr, out, model.DefaultPostureExpiry(), now)

	human := render.RenderHuman(built.PosturePayload, built.PostureSHA256)
	jsonOut, _ := render.RenderJSON(built.PosturePayload, built.PostureSHA256)
	cbomOut, _ := render.RenderCBOM(built.PosturePayload, built.PostureSHA256)
	verifyOut := render.RenderVerifyPlain(posture.VerifyPostureEnvelope(kr, built.PostureEnvelope, now))

	for name, content := range map[string]string{
		"human":  human,
		"json":   string(jsonOut),
		"cbom":   string(cbomOut),
		"verify": verifyOut,
	} {
		low := strings.ToLower(content)
		if strings.Contains(low, "readiness score") || strings.Contains(low, "grade:") || strings.Contains(content, "%") {
			t.Errorf("NO-SCORE FENCE VIOLATION in %s output", name)
		}
	}
}
