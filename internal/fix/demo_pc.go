package fix

import (
	"fmt"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

const demoWindowsPCScopeID = "demo-windows-pc"

func isSimulatedDemoPCScope(scopeID string) bool {
	return strings.EqualFold(strings.TrimSpace(scopeID), demoWindowsPCScopeID)
}

func proposeSimulatedDemoPCFix(req Request) (*Proposal, error) {
	prop := &Proposal{
		ScopeID:   req.ScopeID,
		ScopeType: req.ScopeType,
		FixClass:  req.FixClass,
		Target:    req.Target,
		Notes: []string{
			"Simulated PC Fast Scan demo target — no real workstation files are modified.",
		},
	}

	switch req.FixClass {
	case model.FixClassSSHHybridKEX:
		prop.Summary = "[DEMO] Enable post-quantum hybrid SSH KEX (mlkem768x25519-sha256) in Windows OpenSSH sshd_config"
		prop.BeforeState = "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n"
		prop.AfterState = "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
		prop.Diff = "--- " + req.Target + " (before)\n+++ " + req.Target + " (after)\n@@ -1 +1 @@\n-KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
		prop.ReloadCommand = "Restart-Service sshd"

	case model.FixClassHybridTLS:
		prop.Summary = "[DEMO] Enable hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768) in nginx.conf"
		prop.BeforeState = "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\n"
		prop.AfterState = "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"
		prop.Diff = "--- " + req.Target + " (before)\n+++ " + req.Target + " (after)\n@@ -1,2 +1,2 @@\n ssl_protocols TLSv1.3;\n-ssl_ecdh_curve X25519:prime256v1;\n+ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"
		prop.ReloadCommand = "nginx -t && nginx -s reload"

	case model.FixClassKeyPairing:
		if strings.Contains(strings.ToLower(req.Target), "release_sign") {
			prop.AlreadyInPlace = true
			prop.Summary = "[DEMO] ML-DSA-65 companion key is already paired alongside " + req.Target
			prop.BeforeState = req.Target + " + " + req.Target + ".mldsa65"
			prop.AfterState = prop.BeforeState
			prop.Diff = "(no changes required)"
		} else {
			paired := req.Target + ".mldsa65"
			prop.Summary = fmt.Sprintf("[DEMO] Generate companion ML-DSA-65 (FIPS 204) signing key at %s without altering %s", paired, req.Target)
			prop.BeforeState = req.Target + " (classical Ed25519 only)"
			prop.AfterState = req.Target + " + " + paired + " (dual Ed25519 + ML-DSA-65)"
			prop.Diff = fmt.Sprintf("+ CREATE %s (ML-DSA-65 FIPS 204 private/public key pair, mode 0600)\n  KEEP   %s (untouched)", paired, req.Target)
		}

	case model.FixClassLocalCA:
		if strings.Contains(req.Target, "LocalMachine/Root") || strings.Contains(strings.ToLower(req.Target), "ca-bundle.crt") {
			prop.Summary = "[DEMO] Public CA root certificate — cannot be replaced locally (vendor/browser root program move)"
			prop.BeforeState = req.Target + " (Public Root CA)"
			prop.AfterState = prop.BeforeState
			prop.AlreadyInPlace = true
			prop.Diff = "(vendor-blocked: public CA root cannot be rewritten locally; tracked in Vendor-Gap Ledger)"
			prop.Notes = append(prop.Notes, "Public CA certificates are classified as providers-move; run Investigate Gaps to view the Vendor-Gap Ledger.")
		} else {
			prop.Summary = "[DEMO] Issue replacement internal certificate from operator-managed ML-DSA-65 local CA"
			prop.BeforeState = req.Target + " (classical RSA/ECDSA internal cert)"
			prop.AfterState = req.Target + " (re-issued under dual Ed25519 + ML-DSA-65 local CA)"
			prop.Diff = "+ GENERATE local-ca/root-mldsa65.pem (FIPS 204 ML-DSA-65)\n+ GENERATE local-ca/root-ed25519.pem (classical transition root)\n+ ISSUE    replacement internal cert for " + req.Target
			prop.Notes = append(prop.Notes, "In production on Windows, import the new root into LocalMachine\\Root and rebind the local service certificate.")
		}

	default:
		prop.Summary = fmt.Sprintf("[DEMO] Simulated %s proposal for %s", req.FixClass, req.Target)
		prop.BeforeState = req.Target + " (classical-only)"
		prop.AfterState = req.Target + " (hybrid post-quantum)"
		prop.Diff = fmt.Sprintf("- %s (classical-only)\n+ %s (hybrid post-quantum)", req.Target, req.Target)
	}

	return prop, nil
}

func (e *Engine) applySimulatedDemoPCFix(gateKey string, req Request, prop *Proposal, now time.Time) (*Result, error) {
	payload := model.FixPayload{
		SchemaVersion:    "1.0",
		SigningProfile:   crypto.SigningProfileDual,
		RecordID:         fmt.Sprintf("fix-%s-%s-%s", req.ScopeID, req.FixClass, now.Format("20060102T150405Z")),
		PostureHash:      req.PostureHash,
		ScopeID:          req.ScopeID,
		ScopeType:        req.ScopeType,
		FixClass:         req.FixClass,
		Target:           req.Target,
		Outcome:          model.FixOutcomeApplied,
		Summary:          prop.Summary + " (simulated demo applied cleanly)",
		BeforeState:      prop.BeforeState,
		AfterState:       prop.AfterState,
		Diff:             prop.Diff,
		Confirmation:     req.Confirmation,
		Validation:       model.ValidationResult{PreCheckPassed: true, PostCheckPassed: true},
		ReloadCommand:    prop.ReloadCommand,
		RequiredIAMPerms: prop.RequiredIAMPerms,
		Notes:            prop.Notes,
		RecordedAt:       now.Format(time.RFC3339),
	}
	return e.signFix(gateKey, req.FixClass, payload)
}
