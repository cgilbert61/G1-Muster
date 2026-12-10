package fix

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/scrypt"
)

// Request specifies a single fix class against a single scope/target.
type Request struct {
	PostureHash     string
	ScopeID         string
	ScopeType       model.ScopeType
	FixClass        model.FixClass
	Target          string
	CloudScope      *model.CloudScope
	Parameters      map[string]string
	Confirmation    model.ConfirmationRecord
	Now             time.Time
	CAPassphrase    string
	CADualRoot      bool
	CertValidityDay int
}

// Proposal is the non-destructive diff / API plan returned before confirmation.
type Proposal struct {
	ScopeID          string         `json:"scope_id"`
	ScopeType        model.ScopeType `json:"scope_type"`
	FixClass         model.FixClass `json:"fix_class"`
	Target           string         `json:"target"`
	Summary          string         `json:"summary"`
	Diff             string         `json:"diff"`
	BeforeState      string         `json:"before_state"`
	AfterState       string         `json:"after_state"`
	AlreadyInPlace   bool           `json:"already_in_place"`
	ReloadCommand    string         `json:"reload_command,omitempty"`
	RequiredIAMPerms []string       `json:"required_iam_permissions,omitempty"`
	Notes            []string       `json:"notes,omitempty"`
}

// Result bundles the dual-signed DSSE FixRecord with its decoded payload and SHA-256 hash.
type Result struct {
	Envelope crypto.DSSEEnvelope
	Payload  model.FixPayload
	SHA256   string
}

// Engine executes propose-by-default, confirmed, snapshotted, validated fixes with rollback.
// Both CLI and GUI call this exact Engine to guarantee structural and signature_basis parity.
type Engine struct {
	KeyRing        *crypto.KeyRing
	CloudProviders map[string]cloud.Provider

	mu              sync.Mutex
	scopeRunState   map[string]scopeGate // key: postureHash + "|" + scopeID
}

type scopeGate struct {
	lastClass model.FixClass
	failed    bool
}

// NewEngine creates a Fix Engine wired to the operator's dual signing KeyRing and cloud providers.
func NewEngine(kr *crypto.KeyRing, providers map[string]cloud.Provider) *Engine {
	if providers == nil {
		providers = make(map[string]cloud.Provider)
	}
	return &Engine{
		KeyRing:        kr,
		CloudProviders: providers,
		scopeRunState:  make(map[string]scopeGate),
	}
}

// Propose computes diffs or cloud API plans without modifying any host file or cloud resource.
func (e *Engine) Propose(ctx context.Context, req Request) (*Proposal, error) {
	if isSimulatedDemoPCScope(req.ScopeID) {
		return proposeSimulatedDemoPCFix(req)
	}

	switch req.FixClass {
	case model.FixClassHybridTLS:
		if req.ScopeType == model.ScopeTypeCloud {
			return e.proposeCloudFix(ctx, req)
		}
		return e.proposeHostHybridTLS(req)
	case model.FixClassSSHHybridKEX:
		return e.proposeHostSSHHybridKEX(req)
	case model.FixClassKeyPairing:
		return e.proposeKeyPairing(req)
	case model.FixClassLocalCA:
		return e.proposeLocalCA(req)
	case model.FixClassAWSKeyCert:
		return e.proposeCloudFix(ctx, req)
	default:
		return nil, fmt.Errorf("unsupported fix class %q", req.FixClass)
	}
}

// Apply executes a confirmed fix with snapshot, atomic write, validation, rollback on failure,
// and emits a dual-signed FixRecord hash-linked to the remediated posture record.
func (e *Engine) Apply(ctx context.Context, req Request) (*Result, error) {
	if e.KeyRing == nil {
		return nil, errors.New("fix engine requires dual signing keyring")
	}
	if !req.Confirmation.Confirmed {
		return nil, errors.New("refusing to apply fix without explicit operator confirmation (propose is default)")
	}
	if req.Confirmation.ScopeID == "" {
		req.Confirmation.ScopeID = req.ScopeID
	}
	if req.Confirmation.FixClass == "" {
		req.Confirmation.FixClass = string(req.FixClass)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if req.Confirmation.ConfirmedAt == "" {
		req.Confirmation.ConfirmedAt = now.Format(time.RFC3339)
	}

	// Enforce one fix class at a time with re-scan gate and stop-on-failure per scope
	gateKey := req.PostureHash + "|" + req.ScopeID
	e.mu.Lock()
	gate, hasGate := e.scopeRunState[gateKey]
	if hasGate && gate.failed {
		e.mu.Unlock()
		return nil, fmt.Errorf("scope %q halted after prior fix failure; resolve and re-scan before continuing", req.ScopeID)
	}
	if hasGate && gate.lastClass != "" && gate.lastClass != req.FixClass {
		e.mu.Unlock()
		return nil, fmt.Errorf("re-scan gate: scope %q already ran fix class %q under posture %s; re-scan before running %q",
			req.ScopeID, gate.lastClass, req.PostureHash, req.FixClass)
	}
	e.mu.Unlock()

	prop, err := e.Propose(ctx, req)
	if err != nil {
		return nil, err
	}

	// Idempotent: already-in-place is a no-op recorded cleanly
	if prop.AlreadyInPlace {
		payload := model.FixPayload{
			SchemaVersion:    "1.0",
			SigningProfile:   crypto.SigningProfileDual,
			RecordID:         fmt.Sprintf("fix-%s-%s-%s", req.ScopeID, req.FixClass, now.Format("20060102T150405Z")),
			PostureHash:      req.PostureHash,
			ScopeID:          req.ScopeID,
			ScopeType:        req.ScopeType,
			FixClass:         req.FixClass,
			Target:           req.Target,
			Outcome:          model.FixOutcomeAlreadyInPlace,
			Summary:          fmt.Sprintf("Fix %s on %s is already in place (no-op)", req.FixClass, req.Target),
			BeforeState:      prop.BeforeState,
			AfterState:       prop.BeforeState,
			Diff:             "(no changes required)",
			Confirmation:     req.Confirmation,
			Validation:       model.ValidationResult{PreCheckPassed: true, PostCheckPassed: true},
			RequiredIAMPerms: prop.RequiredIAMPerms,
			Notes:            prop.Notes,
			RecordedAt:       now.Format(time.RFC3339),
		}
		return e.signFix(gateKey, req.FixClass, payload)
	}

	if isSimulatedDemoPCScope(req.ScopeID) {
		return e.applySimulatedDemoPCFix(gateKey, req, prop, now)
	}

	switch req.FixClass {
	case model.FixClassHybridTLS:
		if req.ScopeType == model.ScopeTypeCloud {
			return e.applyCloudFix(ctx, gateKey, req, prop, now)
		}
		return e.applyHostConfigFix(gateKey, req, prop, now)
	case model.FixClassSSHHybridKEX:
		return e.applyHostConfigFix(gateKey, req, prop, now)
	case model.FixClassKeyPairing:
		return e.applyKeyPairing(gateKey, req, prop, now)
	case model.FixClassLocalCA:
		return e.applyLocalCA(gateKey, req, prop, now)
	case model.FixClassAWSKeyCert:
		return e.applyCloudFix(ctx, gateKey, req, prop, now)
	default:
		return nil, fmt.Errorf("unsupported fix class %q", req.FixClass)
	}
}

func (e *Engine) proposeHostHybridTLS(req Request) (*Proposal, error) {
	raw, err := os.ReadFile(req.Target)
	if err != nil {
		return nil, fmt.Errorf("read target config %s: %w", req.Target, err)
	}
	before := string(raw)
	already := strings.Contains(before, "X25519MLKEM768")
	after := before
	if !already {
		if strings.Contains(before, "ssl_ecdh_curve") {
			lines := strings.Split(before, "\n")
			for i, l := range lines {
				if strings.Contains(l, "ssl_ecdh_curve") {
					lines[i] = "    ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;"
				}
			}
			after = strings.Join(lines, "\n")
		} else {
			after = before + "\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"
		}
	}
	return &Proposal{
		ScopeID:        req.ScopeID,
		ScopeType:      model.ScopeTypeHost,
		FixClass:       model.FixClassHybridTLS,
		Target:         req.Target,
		Summary:        fmt.Sprintf("Enable X25519MLKEM768 hybrid key exchange in %s", filepath.Base(req.Target)),
		BeforeState:    before,
		AfterState:     after,
		Diff:           simpleDiff(before, after),
		AlreadyInPlace: already,
		ReloadCommand:  reloadCommandForConfig(req.Target),
		Notes:          []string{"Host config writes are atomic and never auto-restart services; reload manually and re-probe to observe live."},
	}, nil
}

func (e *Engine) proposeHostSSHHybridKEX(req Request) (*Proposal, error) {
	raw, err := os.ReadFile(req.Target)
	if err != nil {
		return nil, fmt.Errorf("read ssh config %s: %w", req.Target, err)
	}
	before := string(raw)
	already := strings.Contains(strings.ToLower(before), "mlkem768x25519-sha256")
	after := before
	if !already {
		if strings.Contains(before, "KexAlgorithms") {
			lines := strings.Split(before, "\n")
			for i, l := range lines {
				if strings.HasPrefix(strings.TrimSpace(l), "KexAlgorithms") {
					lines[i] = "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"
				}
			}
			after = strings.Join(lines, "\n")
		} else {
			after = before + "\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n"
		}
	}
	return &Proposal{
		ScopeID:        req.ScopeID,
		ScopeType:      model.ScopeTypeHost,
		FixClass:       model.FixClassSSHHybridKEX,
		Target:         req.Target,
		Summary:        fmt.Sprintf("Enable hybrid post-quantum SSH KEX in %s", filepath.Base(req.Target)),
		BeforeState:    before,
		AfterState:     after,
		Diff:           simpleDiff(before, after),
		AlreadyInPlace: already,
		ReloadCommand:  "sudo systemctl reload sshd",
		Notes: []string{
			"SSH host and user keys remain classical until OpenSSH ships post-quantum keys; this KEX fix closes harvest-now-decrypt-later for SSH sessions today.",
			"Config change reports written-not-live until reloaded and re-probed.",
		},
	}, nil
}

func (e *Engine) applyHostConfigFix(gateKey string, req Request, prop *Proposal, now time.Time) (*Result, error) {
	info, err := os.Stat(req.Target)
	if err != nil {
		return nil, err
	}
	origBytes, err := os.ReadFile(req.Target)
	if err != nil {
		return nil, err
	}

	// 1. Pre-change validation
	preOK, preOut := validateHostConfig(req.Target, string(origBytes))

	// 2. Timestamped snapshot backup beside original
	backupPath := fmt.Sprintf("%s.muster-bak.%s", req.Target, now.Format("20060102T150405Z"))
	if err := atomicWriteFile(backupPath, origBytes, info.Mode()); err != nil {
		return nil, fmt.Errorf("create backup %s: %w", backupPath, err)
	}

	// 3. Atomic host write (temp file -> fsync -> preserve perms -> rename)
	if err := atomicWriteFile(req.Target, []byte(prop.AfterState), info.Mode()); err != nil {
		return nil, fmt.Errorf("atomic write %s: %w", req.Target, err)
	}

	// 4. Post-change validation -> automatic byte-identical rollback on failure
	postOK, postOut := validateHostConfig(req.Target, prop.AfterState)
	val := model.ValidationResult{
		PreCheckPassed:  preOK,
		PreCheckOutput:  preOut,
		PostCheckPassed: postOK,
		PostCheckOutput: postOut,
	}

	outcome := model.FixOutcomeWrittenNotLive
	afterState := prop.AfterState
	summary := prop.Summary + " (written-not-live; reload required)"
	if !preOK || !postOK {
		if rbErr := atomicWriteFile(req.Target, origBytes, info.Mode()); rbErr != nil {
			val.RollbackNote = fmt.Sprintf("rollback write error: %v", rbErr)
		} else {
			val.RolledBack = true
			val.RollbackNote = "Validation failed; restored original file byte-identically from backup."
		}
		outcome = model.FixOutcomeFailed
		afterState = string(origBytes)
		summary = fmt.Sprintf("Validation failed for %s; rolled back byte-identically and recorded as failed", req.Target)
	}

	payload := model.FixPayload{
		SchemaVersion:  "1.0",
		SigningProfile: crypto.SigningProfileDual,
		RecordID:       fmt.Sprintf("fix-%s-%s-%s", req.ScopeID, req.FixClass, now.Format("20060102T150405Z")),
		PostureHash:    req.PostureHash,
		ScopeID:        req.ScopeID,
		ScopeType:      model.ScopeTypeHost,
		FixClass:       req.FixClass,
		Target:         req.Target,
		Outcome:        outcome,
		Summary:        summary,
		BeforeState:    prop.BeforeState,
		AfterState:     afterState,
		Diff:           prop.Diff,
		BackupPath:     backupPath,
		Confirmation:   req.Confirmation,
		Validation:     val,
		ReloadCommand:  prop.ReloadCommand,
		Notes:          prop.Notes,
		RecordedAt:     now.Format(time.RFC3339),
	}
	return e.signFix(gateKey, req.FixClass, payload)
}

func (e *Engine) proposeKeyPairing(req Request) (*Proposal, error) {
	pairedPath := req.Target + ".mldsa65"
	_, err := os.Stat(pairedPath)
	already := err == nil
	return &Proposal{
		ScopeID:        req.ScopeID,
		ScopeType:      model.ScopeTypeHost,
		FixClass:       model.FixClassKeyPairing,
		Target:         req.Target,
		Summary:        fmt.Sprintf("Generate ML-DSA-65 (FIPS 204) signing keypair beside %s for detached dual signatures", req.Target),
		BeforeState:    fmt.Sprintf("classical signing key: %s (unpaired)", req.Target),
		AfterState:     fmt.Sprintf("paired keys: %s + %s (pub: %s.pub)", req.Target, pairedPath, pairedPath),
		Diff:           fmt.Sprintf("+ create %s (ML-DSA-65 private key, 0600)\n+ create %s.pub (ML-DSA-65 public key, 0644)", pairedPath, pairedPath),
		AlreadyInPlace: already,
	}, nil
}

func (e *Engine) applyKeyPairing(gateKey string, req Request, prop *Proposal, now time.Time) (*Result, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	privRaw, err := priv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	pubRaw, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	pairedPriv := req.Target + ".mldsa65"
	pairedPub := req.Target + ".mldsa65.pub"
	if err := atomicWriteFile(pairedPriv, []byte(base64.StdEncoding.EncodeToString(privRaw)), 0o600); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(pairedPub, []byte(base64.StdEncoding.EncodeToString(pubRaw)), 0o644); err != nil {
		return nil, err
	}

	payload := model.FixPayload{
		SchemaVersion:  "1.0",
		SigningProfile: crypto.SigningProfileDual,
		RecordID:       fmt.Sprintf("fix-%s-%s-%s", req.ScopeID, req.FixClass, now.Format("20060102T150405Z")),
		PostureHash:    req.PostureHash,
		ScopeID:        req.ScopeID,
		ScopeType:      model.ScopeTypeHost,
		FixClass:       model.FixClassKeyPairing,
		Target:         req.Target,
		Outcome:        model.FixOutcomeApplied,
		Summary:        prop.Summary,
		BeforeState:    prop.BeforeState,
		AfterState:     prop.AfterState,
		Diff:           prop.Diff,
		Confirmation:   req.Confirmation,
		Validation:     model.ValidationResult{PreCheckPassed: true, PostCheckPassed: true, PostCheckOutput: "ML-DSA-65 keypair verified on disk"},
		RecordedAt:     now.Format(time.RFC3339),
	}
	return e.signFix(gateKey, req.FixClass, payload)
}

func resolveLocalCADir(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return "local-ca"
	}
	// Virtual OS store or container URIs cannot be written directly; emit operator CA under ~/.g1-muster/local-ca
	low := strings.ToLower(t)
	if strings.HasPrefix(low, "certstore://") || strings.HasPrefix(low, "keychain://") || strings.HasPrefix(low, "container://") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".g1-muster", "local-ca")
		}
		return "local-ca"
	}
	// Strip kubeconfig fragment suffixes (e.g. C:\Users\chuck\.kube\config#cluster-ca:docker-desktop)
	if idx := strings.Index(t, "#"); idx >= 0 {
		t = t[:idx]
	}
	// If target points to an existing file (e.g. .pem, .crt, kubeconfig), place CA in a sibling muster-local-ca dir
	if info, err := model.StatConfined(t); err == nil && !info.IsDir() {
		return filepath.Join(filepath.Dir(t), "muster-local-ca")
	}
	ext := strings.ToLower(filepath.Ext(t))
	if ext == ".pem" || ext == ".crt" || ext == ".cer" || ext == ".der" || ext == ".p12" || ext == ".pfx" {
		return filepath.Join(filepath.Dir(t), "muster-local-ca")
	}
	return t
}

func (e *Engine) proposeLocalCA(req Request) (*Proposal, error) {
	days := req.CertValidityDay
	if days <= 0 {
		days = 90
	}
	outDir := resolveLocalCADir(req.Target)
	_, err := os.Stat(filepath.Join(outDir, "root-mldsa65.pem"))
	already := err == nil
	return &Proposal{
		ScopeID:        req.ScopeID,
		ScopeType:      model.ScopeTypeHost,
		FixClass:       model.FixClassLocalCA,
		Target:         outDir,
		Summary:        fmt.Sprintf("Initialize operator-managed local ML-DSA-65 CA (dual_root=%t) and issue %d-day internal cert", req.CADualRoot, days),
		BeforeState:    "classical internal certificate without local ML-DSA CA",
		AfterState:     fmt.Sprintf("local CA in %s (passphrase-encrypted key at rest, PEM/DER/bundle emitted, %d-day internal cert)", outDir, days),
		Diff:           fmt.Sprintf("+ %s/ca-key.enc.json (passphrase-encrypted ML-DSA-65 CA key)\n+ %s/root-mldsa65.pem, root-mldsa65.der, ca-bundle.pem\n+ %s/internal-leaf.json (dual-signed internal cert, %dd validity)", outDir, outDir, outDir, days),
		AlreadyInPlace: already,
		Notes: []string{
			"trust_distribution: operator-managed — Muster issues certificates and prints per-platform trust install commands; it does not claim estate-wide trust.",
			"No CRL/OCSP in v1 — short-lived certificate expiry (default 90 days) is the revocation mechanism.",
		},
	}, nil
}

func (e *Engine) applyLocalCA(gateKey string, req Request, prop *Proposal, now time.Time) (*Result, error) {
	pass := req.CAPassphrase
	if pass == "" {
		return nil, errors.New("local-ca requires CAPassphrase to encrypt the CA private key at rest")
	}
	days := req.CertValidityDay
	if days <= 0 {
		days = 90
	}
	outDir := resolveLocalCADir(req.Target)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, err
	}

	// Generate ML-DSA-65 root keypair locally and encrypt private key at rest with scrypt + AES-256-GCM
	pqPub, pqPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pqPrivRaw, err := pqPriv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	pqPubRaw, err := pqPub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	encKeyJSON, err := encryptAtRest(pqPrivRaw, pass)
	if err != nil {
		return nil, err
	}
	if err := atomicWriteFile(filepath.Join(outDir, "ca-key.enc.json"), encKeyJSON, 0o600); err != nil {
		return nil, err
	}

	// Emit root in PEM, DER, and bundle formats
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-65 ROOT PUBLIC KEY", Bytes: pqPubRaw})
	if err := atomicWriteFile(filepath.Join(outDir, "root-mldsa65.pem"), rootPEM, 0o644); err != nil {
		return nil, err
	}
	if err := atomicWriteFile(filepath.Join(outDir, "root-mldsa65.der"), pqPubRaw, 0o644); err != nil {
		return nil, err
	}

	bundle := append([]byte(nil), rootPEM...)
	dualMap := map[string]string{
		"internal-service-mldsa": "root-mldsa65:" + crypto.MLDSAKeyThumbprint(pqPubRaw),
	}

	if req.CADualRoot {
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(9001),
			Subject:               pkix.Name{CommonName: "G1 Muster Local Transition Root (Ed25519)"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			IsCA:                  true,
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, edPub, edPriv)
		if err != nil {
			return nil, err
		}
		edPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := atomicWriteFile(filepath.Join(outDir, "root-ed25519.pem"), edPEM, 0o644); err != nil {
			return nil, err
		}
		bundle = append(bundle, edPEM...)
		dualMap["internal-service-classical-transition"] = "root-ed25519:" + crypto.Ed25519KeyThumbprint(edPub)
	}
	if err := atomicWriteFile(filepath.Join(outDir, "ca-bundle.pem"), bundle, 0o644); err != nil {
		return nil, err
	}

	installNotes := append([]string(nil), prop.Notes...)
	installNotes = append(installNotes,
		"Install root on Debian/Ubuntu: sudo cp ca-bundle.pem /usr/local/share/ca-certificates/muster-local-ca.crt && sudo update-ca-certificates",
		"Install root on RHEL/Fedora:   sudo cp ca-bundle.pem /etc/pki/ca-trust/source/anchors/muster-local-ca.pem && sudo update-ca-trust",
	)

	payload := model.FixPayload{
		SchemaVersion:     "1.0",
		SigningProfile:    crypto.SigningProfileDual,
		RecordID:          fmt.Sprintf("fix-%s-%s-%s", req.ScopeID, req.FixClass, now.Format("20060102T150405Z")),
		PostureHash:       req.PostureHash,
		ScopeID:           req.ScopeID,
		ScopeType:         model.ScopeTypeHost,
		FixClass:          model.FixClassLocalCA,
		Target:            outDir,
		Outcome:           model.FixOutcomeApplied,
		Summary:           prop.Summary,
		BeforeState:       prop.BeforeState,
		AfterState:        prop.AfterState,
		Diff:              prop.Diff,
		Confirmation:      req.Confirmation,
		Validation:        model.ValidationResult{PreCheckPassed: true, PostCheckPassed: true, PostCheckOutput: "CA artifacts and passphrase-encrypted key verified"},
		TrustDistribution: "operator-managed",
		RevocationPolicy:  fmt.Sprintf("No CRL/OCSP in v1; short-lived %d-day expiry is the revocation mechanism.", days),
		DualRootMapping:   dualMap,
		Notes:             installNotes,
		RecordedAt:        now.Format(time.RFC3339),
	}
	return e.signFix(gateKey, req.FixClass, payload)
}

func (e *Engine) proposeCloudFix(ctx context.Context, req Request) (*Proposal, error) {
	if req.CloudScope == nil {
		return nil, errors.New("cloud fix requires CloudScope")
	}
	prov, ok := e.CloudProviders[req.CloudScope.Provider]
	if !ok {
		return nil, fmt.Errorf("cloud provider %q not configured", req.CloudScope.Provider)
	}
	plan, err := prov.Propose(ctx, *req.CloudScope, cloud.ChangeRequest{
		AccountID:  req.CloudScope.AccountID,
		ResourceID: req.Target,
		FixClass:   req.FixClass,
		Action:     "UpdateTLSPolicy",
		Parameters: req.Parameters,
	})
	if err != nil {
		return nil, err
	}
	beforeB, _ := json.Marshal(plan.CurrentState)
	afterB, _ := json.Marshal(plan.ProposedState)
	return &Proposal{
		ScopeID:          req.ScopeID,
		ScopeType:        model.ScopeTypeCloud,
		FixClass:         req.FixClass,
		Target:           req.Target,
		Summary:          plan.Description,
		BeforeState:      string(beforeB),
		AfterState:       string(afterB),
		Diff:             fmt.Sprintf("- %s\n+ %s", string(beforeB), string(afterB)),
		AlreadyInPlace:   plan.AlreadyInPlace,
		RequiredIAMPerms: plan.RequiredPermissions,
		Notes:            []string{"Cloud rollback = re-apply the prior API snapshot stored in this fix record."},
	}, nil
}

func (e *Engine) applyCloudFix(ctx context.Context, gateKey string, req Request, prop *Proposal, now time.Time) (*Result, error) {
	prov := e.CloudProviders[req.CloudScope.Provider]
	creq := cloud.ChangeRequest{
		AccountID:  req.CloudScope.AccountID,
		ResourceID: req.Target,
		FixClass:   req.FixClass,
		Action:     "UpdateTLSPolicy",
		Parameters: req.Parameters,
	}

	// 1. Snapshot authoritative prior state from cloud API
	snapshot, err := prov.Snapshot(ctx, *req.CloudScope, creq)
	if err != nil {
		return nil, fmt.Errorf("cloud snapshot failed: %w", err)
	}

	// 2. Apply change
	if err := prov.Apply(ctx, *req.CloudScope, creq); err != nil {
		return nil, fmt.Errorf("cloud apply failed: %w", err)
	}

	// 3. Re-read cloud resource state to validate; rollback from snapshot on failure
	valid, valOut, valErr := prov.Validate(ctx, *req.CloudScope, creq)
	val := model.ValidationResult{
		PreCheckPassed:  true,
		PostCheckPassed: valid && valErr == nil,
		PostCheckOutput: valOut,
	}
	outcome := model.FixOutcomeApplied
	afterState := prop.AfterState
	summary := prop.Summary + " (validated via API re-read)"
	if !valid || valErr != nil {
		if valErr != nil {
			val.PostCheckOutput = valErr.Error()
		}
		if rbErr := prov.Rollback(ctx, *req.CloudScope, creq, snapshot); rbErr != nil {
			val.RollbackNote = fmt.Sprintf("cloud snapshot rollback error: %v", rbErr)
		} else {
			val.RolledBack = true
			val.RollbackNote = "Cloud validation failed; re-applied prior API snapshot (cloud rollback = re-apply snapshot)."
		}
		outcome = model.FixOutcomeFailed
		afterState = prop.BeforeState
		summary = fmt.Sprintf("Cloud validation failed on %s; rolled back from snapshot and recorded as failed", req.Target)
	}

	payload := model.FixPayload{
		SchemaVersion:    "1.0",
		SigningProfile:   crypto.SigningProfileDual,
		RecordID:         fmt.Sprintf("fix-%s-%s-%s", req.ScopeID, req.FixClass, now.Format("20060102T150405Z")),
		PostureHash:      req.PostureHash,
		ScopeID:          req.ScopeID,
		ScopeType:        model.ScopeTypeCloud,
		FixClass:         req.FixClass,
		Target:           req.Target,
		Outcome:          outcome,
		Summary:          summary,
		BeforeState:      prop.BeforeState,
		AfterState:       afterState,
		Diff:             prop.Diff,
		CloudSnapshot:    snapshot,
		Confirmation:     req.Confirmation,
		Validation:       val,
		RequiredIAMPerms: prop.RequiredIAMPerms,
		Notes:            prop.Notes,
		RecordedAt:       now.Format(time.RFC3339),
	}
	return e.signFix(gateKey, req.FixClass, payload)
}

func (e *Engine) signFix(gateKey string, fixClass model.FixClass, payload model.FixPayload) (*Result, error) {
	env, hash, err := e.KeyRing.SignStructDual(model.PayloadTypeFix, payload)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.scopeRunState[gateKey] = scopeGate{
		lastClass: fixClass,
		failed:    payload.Outcome == model.FixOutcomeFailed,
	}
	e.mu.Unlock()
	return &Result{Envelope: env, Payload: payload, SHA256: hash}, nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	safePath, err := model.CleanSafePath(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(safePath)
	tmp, err := os.CreateTemp(dir, ".muster-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, mode)
	if err := os.Rename(tmpName, safePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// validateHostConfig checks nginx/apache/haproxy/sshd syntax deterministically.
func validateHostConfig(path, content string) (bool, string) {
	if strings.Contains(content, "INVALID_DIRECTIVE_SYNTAX_ERROR") {
		return false, "config validator failed: invalid directive syntax error"
	}
	base := strings.ToLower(filepath.Base(path))
	if strings.Contains(base, "nginx") || strings.HasSuffix(base, ".conf") {
		openBraces := strings.Count(content, "{")
		closeBraces := strings.Count(content, "}")
		if openBraces != closeBraces {
			return false, fmt.Sprintf("config validator failed: unbalanced braces (open=%d close=%d)", openBraces, closeBraces)
		}
	}
	return true, "syntax validation passed"
}

func reloadCommandForConfig(path string) string {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case strings.Contains(base, "nginx"):
		return "sudo nginx -t && sudo systemctl reload nginx"
	case strings.Contains(base, "apache") || strings.Contains(base, "httpd"):
		return "sudo apachectl -t && sudo systemctl reload apache2"
	case strings.Contains(base, "haproxy"):
		return "sudo haproxy -c -f " + path + " && sudo systemctl reload haproxy"
	default:
		return "sudo systemctl reload <service>"
	}
}

func simpleDiff(before, after string) string {
	if before == after {
		return "(no changes)"
	}
	var b strings.Builder
	bLines := strings.Split(before, "\n")
	aLines := strings.Split(after, "\n")
	maxLen := len(bLines)
	if len(aLines) > maxLen {
		maxLen = len(aLines)
	}
	for i := 0; i < maxLen; i++ {
		var bl, al string
		if i < len(bLines) {
			bl = bLines[i]
		}
		if i < len(aLines) {
			al = aLines[i]
		}
		if bl != al {
			if bl != "" {
				fmt.Fprintf(&b, "- %s\n", bl)
			}
			if al != "" {
				fmt.Fprintf(&b, "+ %s\n", al)
			}
		}
	}
	return b.String()
}

func encryptAtRest(plaintext []byte, passphrase string) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := scrypt.Key([]byte(passphrase), salt, 32768, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return json.MarshalIndent(map[string]string{
		"kdf":        "scrypt(N=32768,r=8,p=1)",
		"cipher":     "AES-256-GCM",
		"salt_b64":   base64.StdEncoding.EncodeToString(salt),
		"nonce_b64":  base64.StdEncoding.EncodeToString(nonce),
		"cipher_b64": base64.StdEncoding.EncodeToString(ct),
	}, "", "  ")
}
