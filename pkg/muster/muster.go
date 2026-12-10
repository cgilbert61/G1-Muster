// Package muster provides the public Go SDK for G1 Muster (Post-Quantum Estate Scanner & Fixer).
//
// Callers can either:
//   - Embed the scanner, posture builder, investigator, and fixer in-process via NewLocalSDK, or
//   - Connect to a running `muster gui` server over HTTP+JSON via NewHTTPClient.
package muster

import (
	"context"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	awscloud "github.com/cgilbert61/G1-Muster/internal/cloud/aws"
	azurecloud "github.com/cgilbert61/G1-Muster/internal/cloud/azure"
	gcpcloud "github.com/cgilbert61/G1-Muster/internal/cloud/gcp"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fix"
	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/kb"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/render"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

// Re-exported core domain types so external Go programs do not need to import internal packages.
type (
	ScopeDeclaration    = model.ScopeDeclaration
	HostScope           = model.HostScope
	NetworkScope        = model.NetworkScope
	EndpointTarget      = model.EndpointTarget
	CloudScope          = model.CloudScope
	Finding             = model.Finding
	CoverageStatement   = model.CoverageStatement
	PosturePayload      = model.PosturePayload
	ClassCounts         = model.ClassCounts
	ExposureCounts      = model.ExposureCounts
	FixClass            = model.FixClass
	ConfirmationRecord  = model.ConfirmationRecord
	DSSEEnvelope        = crypto.DSSEEnvelope
	KeyRing             = crypto.KeyRing
	ReportDocument      = render.ReportDocument
	FixRequest          = fix.Request
	FixProposal         = fix.Proposal
	FixResult           = fix.Result
	InvestigationReport = investigate.InvestigationReport
	VerificationReport  = posture.VerificationReport
)

// Re-exported fix class constants.
const (
	FixClassKeyPairing   = model.FixClassKeyPairing
	FixClassLocalCA      = model.FixClassLocalCA
	FixClassHybridTLS    = model.FixClassHybridTLS
	FixClassSSHHybridKEX = model.FixClassSSHHybridKEX
	FixClassAWSKeyCert   = model.FixClassAWSKeyCert
)

// ScanResponse bundles the dual-signed DSSE posture envelope with rendered human and JSON views.
type ScanResponse struct {
	PostureSHA256 string         `json:"posture_sha256"`
	Envelope      DSSEEnvelope   `json:"envelope"`
	Payload       PosturePayload `json:"-"`
	Report        ReportDocument `json:"report"`
	Human         string         `json:"human"`
}

// FastScanOptions configures a fast targeted PC scan.
type FastScanOptions struct {
	EstateName       string
	LocalRoot        string
	ExtraDirs        []string
	IncludeCertStore bool
	Expiry           time.Duration
}

// LocalSDK embeds G1 Muster's dual-signed scan, investigate, fix, and verify engines in-process.
type LocalSDK struct {
	KeyRing    *crypto.KeyRing
	ScanEngine *scan.Engine
	FixEngine  *fix.Engine
	LoadedKB   *kb.LoadedKB
}

// NewLocalSDK initializes an in-process G1 Muster SDK instance.
// If kr is nil, an ephemeral Ed25519 + ML-DSA-65 KeyRing is generated automatically.
func NewLocalSDK(kr *KeyRing) (*LocalSDK, error) {
	if kr == nil {
		var err error
		kr, err = crypto.GenerateKeyRing()
		if err != nil {
			return nil, err
		}
	}
	provs := map[string]cloud.Provider{
		"aws":   awscloud.NewProvider(nil),
		"azure": azurecloud.NewProvider(nil),
		"gcp":   gcpcloud.NewProvider(nil),
	}
	return &LocalSDK{
		KeyRing:    kr,
		ScanEngine: scan.NewEngine(provs, nil),
		FixEngine:  fix.NewEngine(kr, provs),
	}, nil
}

// LoadOrCreateKeyFile loads an existing dual-signed keypair or creates a new one at path.
func LoadOrCreateKeyFile(path string) (*KeyRing, error) {
	return crypto.LoadOrCreateKeyFile(path)
}

// KnownCryptoDirs returns the existing known cryptographic directories on this host.
func KnownCryptoDirs(localRoot string, extraDirs []string) []string {
	return scan.KnownCryptoDirs(localRoot, extraDirs)
}

// Scan runs a declared-scope estate scan and returns a dual-signed posture record.
func (s *LocalSDK) Scan(ctx context.Context, scope ScopeDeclaration, expiry time.Duration) (*ScanResponse, error) {
	if expiry <= 0 {
		expiry = model.DefaultPostureExpiry()
	}
	out, err := s.ScanEngine.Run(ctx, scope)
	if err != nil {
		return nil, err
	}
	return s.buildScanResponse(out, expiry)
}

// FastScanPC runs a targeted scan of known OS/user crypto locations (plus Windows Certificate Stores on Windows).
func (s *LocalSDK) FastScanPC(ctx context.Context, opts FastScanOptions) (*ScanResponse, error) {
	estate := opts.EstateName
	if estate == "" {
		estate = "local-pc-fast-scan"
	}
	scope := ScopeDeclaration{
		EstateName: estate,
		Hosts: []HostScope{{
			ID:               "local-pc",
			LocalRoot:        opts.LocalRoot,
			ScanMode:         "targeted",
			IncludeCertStore: opts.IncludeCertStore,
			ExtraDirs:        opts.ExtraDirs,
		}},
		Unscoped: []string{"full-disk-sweep-not-run"},
	}
	return s.Scan(ctx, scope, opts.Expiry)
}

// SimulatePCFastScan generates a clearly labeled, dual-signed simulated Windows PC Fast Scan demo record.
func (s *LocalSDK) SimulatePCFastScan() (*ScanResponse, error) {
	return s.buildScanResponse(scan.SimulatePCFastScan(), model.DefaultPostureExpiry())
}

// ProposeFix computes a non-destructive remediation diff without modifying any files or cloud resources.
func (s *LocalSDK) ProposeFix(ctx context.Context, req FixRequest) (*FixProposal, error) {
	return s.FixEngine.Propose(ctx, req)
}

// ApplyFix applies a confirmed fix with snapshot, validation, rollback on failure, and dual-signed FixRecord.
func (s *LocalSDK) ApplyFix(ctx context.Context, req FixRequest) (*FixResult, error) {
	return s.FixEngine.Apply(ctx, req)
}

// Verify checks dual signatures (Ed25519 + ML-DSA-65), currency, and coverage of a posture envelope.
func (s *LocalSDK) Verify(env DSSEEnvelope) *VerificationReport {
	return posture.VerifyPostureEnvelope(s.KeyRing, env, time.Now().UTC())
}

// ExportCBOM exports a CycloneDX 1.6 Cryptography Bill of Materials JSON document from a signed posture envelope.
func (s *LocalSDK) ExportCBOM(env DSSEEnvelope) ([]byte, error) {
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		return nil, err
	}
	return render.RenderCBOM(p, hash)
}

// ExportSARIF exports a SARIF 2.1.0 JSON report from a signed posture envelope.
func (s *LocalSDK) ExportSARIF(env DSSEEnvelope) ([]byte, error) {
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		return nil, err
	}
	return render.RenderSARIF(p, hash)
}

// ExportOSCAL exports an OSCAL 1.1.2 Assessment Results & POA&M JSON document from a signed posture envelope.
func (s *LocalSDK) ExportOSCAL(env DSSEEnvelope) ([]byte, error) {
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		return nil, err
	}
	return render.RenderOSCAL(p, hash)
}

// Rollup combines multiple dual-signed per-host posture envelopes into a single fleet posture record.
func (s *LocalSDK) Rollup(estateName string, envelopes []DSSEEnvelope, verifyInputs bool, expiry time.Duration) (*ScanResponse, error) {
	var verifier *KeyRing
	if verifyInputs {
		verifier = s.KeyRing
	}
	built, err := posture.RollupEnvelopes(s.KeyRing, estateName, envelopes, verifier, expiry, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return &ScanResponse{
		PostureSHA256: built.PostureSHA256,
		Envelope:      built.PostureEnvelope,
		Payload:       built.PosturePayload,
		Report:        render.BuildReportDocument(built.PosturePayload, built.PostureSHA256),
		Human:         render.RenderHuman(built.PosturePayload, built.PostureSHA256),
	}, nil
}

func (s *LocalSDK) buildScanResponse(out *scan.EstateScanOutput, expiry time.Duration) (*ScanResponse, error) {
	built, err := posture.BuildEstatePosture(s.KeyRing, out, expiry, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return &ScanResponse{
		PostureSHA256: built.PostureSHA256,
		Envelope:      built.PostureEnvelope,
		Payload:       built.PosturePayload,
		Report:        render.BuildReportDocument(built.PosturePayload, built.PostureSHA256),
		Human:         render.RenderHuman(built.PosturePayload, built.PostureSHA256),
	}, nil
}
