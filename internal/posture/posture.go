package posture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

// SignedComponent bundles a dual-signed per-scope component record and its SHA-256 hash.
type SignedComponent struct {
	ScopeID  string
	Envelope crypto.DSSEEnvelope
	SHA256   string
	Payload  model.ComponentPayload
}

// SignedEstatePosture bundles all per-scope component records and the rolled-up estate posture record.
type SignedEstatePosture struct {
	Components      []SignedComponent
	PostureEnvelope crypto.DSSEEnvelope
	PostureSHA256   string
	PosturePayload  model.PosturePayload
}

// VerificationReport is the plain-language answer returned by first-class verify mode.
type VerificationReport struct {
	Genuine               bool                    `json:"genuine"`
	SignatureBasis        string                  `json:"signature_basis"`
	VerifyError           string                  `json:"verify_error,omitempty"`
	Current               bool                    `json:"current"`
	Expired               bool                    `json:"expired"`
	RecordID              string                  `json:"record_id"`
	PostureSHA256         string                  `json:"posture_sha256"`
	EstateName            string                  `json:"estate_name"`
	IssuedAt              string                  `json:"issued_at"`
	ExpiresAt             string                  `json:"expires_at"`
	Covers                []string                `json:"covers"`
	RegionsScanned        []string                `json:"regions_scanned,omitempty"`
	DeclaredButNotReached []string                `json:"declared_but_not_reached"`
	NeverDeclared         []string                `json:"never_declared"`
	Counts                model.ClassCounts       `json:"counts"`
	ExposureCounts        model.ExposureCounts    `json:"exposure_counts"`
}

// BuildEstatePosture emits dual-signed per-scope component records and rolls them up by SHA-256
// hash reference into a dual-signed, expiring estate posture record.
func BuildEstatePosture(kr *crypto.KeyRing, scanOut *scan.EstateScanOutput, expiry time.Duration, now time.Time) (*SignedEstatePosture, error) {
	if kr == nil {
		return nil, fmt.Errorf("signing keyring is required")
	}
	if scanOut == nil {
		return nil, fmt.Errorf("scan output is required")
	}
	if expiry <= 0 {
		expiry = model.DefaultPostureExpiry()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()

	res := &SignedEstatePosture{}
	var refs []model.ComponentRef
	var allFindings []model.Finding

	for i, c := range scanOut.Components {
		compPayload := model.ComponentPayload{
			SchemaVersion:  "1.0",
			SigningProfile: crypto.SigningProfileDual,
			RecordID:       fmt.Sprintf("comp-%s-%d", c.ScopeID, i+1),
			EstateName:     scanOut.EstateName,
			ScopeID:        c.ScopeID,
			ScopeType:      c.ScopeType,
			ScannedAt:      scanOut.ScannedAt,
			Reachable:      c.Reachable,
			UnreachableMsg: c.UnreachableMsg,
			Findings:       c.Findings,
			Disagreements:  c.Disagreements,
			Counts:         c.Counts,
			ExposureCounts: c.ExposureCounts,
			LatencyCounts:  c.LatencyCounts,
		}
		if compPayload.Findings == nil {
			compPayload.Findings = []model.Finding{}
		}
		env, hash, err := kr.SignStructDual(model.PayloadTypeComponent, compPayload)
		if err != nil {
			return nil, fmt.Errorf("sign component %s: %w", c.ScopeID, err)
		}
		res.Components = append(res.Components, SignedComponent{
			ScopeID:  c.ScopeID,
			Envelope: env,
			SHA256:   hash,
			Payload:  compPayload,
		})
		refs = append(refs, model.ComponentRef{
			ScopeID:   c.ScopeID,
			ScopeType: c.ScopeType,
			RecordID:  compPayload.RecordID,
			SHA256:    hash,
			Reachable: c.Reachable,
		})
		allFindings = append(allFindings, c.Findings...)
	}

	if allFindings == nil {
		allFindings = []model.Finding{}
	}
	posturePayload := model.PosturePayload{
		SchemaVersion:  "1.0",
		SigningProfile: crypto.SigningProfileDual,
		RecordID:       fmt.Sprintf("posture-%s-%s", scanOut.EstateName, now.Format("20060102T150405Z")),
		EstateName:     scanOut.EstateName,
		IssuedAt:       now.Format(time.RFC3339),
		ExpiresAt:      now.Add(expiry).Format(time.RFC3339),
		Coverage:       scanOut.Coverage,
		Components:     refs,
		Findings:       allFindings,
		Disagreements:  scanOut.Disagreements,
		Counts:         scanOut.Counts,
		ExposureCounts: scanOut.ExposureCounts,
		LatencyCounts:  scanOut.LatencyCounts,
		PrivilegeNote:  "Scan mode: read-only mounts and read-only cloud inventory; zero estate modifications.",
	}
	env, hash, err := kr.SignStructDual(model.PayloadTypePosture, posturePayload)
	if err != nil {
		return nil, fmt.Errorf("sign estate posture: %w", err)
	}
	res.PostureEnvelope = env
	res.PostureSHA256 = hash
	res.PosturePayload = posturePayload
	return res, nil
}

// DecodePosture decodes a DSSE posture envelope into its payload and SHA-256 digest.
func DecodePosture(env crypto.DSSEEnvelope) (model.PosturePayload, string, error) {
	raw, err := env.DecodePayload()
	if err != nil {
		return model.PosturePayload{}, "", err
	}
	var p model.PosturePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.PosturePayload{}, "", fmt.Errorf("unmarshal posture payload: %w", err)
	}
	return p, crypto.SHA256Hex(raw), nil
}

// VerifyPostureEnvelope performs first-class verification of a posture record, answering
// whether it is genuine, current or expired, what it covers, and what it does not cover.
func VerifyPostureEnvelope(kr *crypto.KeyRing, env crypto.DSSEEnvelope, now time.Time) *VerificationReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rep := &VerificationReport{}

	vres, err := kr.VerifyDSSEWithPolicy(env, true)
	rep.SignatureBasis = vres.SignatureBasis
	if err != nil {
		rep.Genuine = false
		rep.VerifyError = err.Error()
	} else {
		rep.Genuine = true
	}

	p, hash, decErr := DecodePosture(env)
	if decErr != nil {
		if rep.VerifyError == "" {
			rep.VerifyError = decErr.Error()
		}
		return rep
	}
	rep.RecordID = p.RecordID
	rep.PostureSHA256 = hash
	rep.EstateName = p.EstateName
	rep.IssuedAt = p.IssuedAt
	rep.ExpiresAt = p.ExpiresAt
	rep.Covers = p.Coverage.Scanned
	rep.RegionsScanned = p.Coverage.RegionsScanned
	rep.DeclaredButNotReached = p.Coverage.DeclaredButNotReached
	rep.NeverDeclared = p.Coverage.NeverDeclared
	rep.Counts = p.Counts
	rep.ExposureCounts = p.ExposureCounts

	if expTime, parseErr := time.Parse(time.RFC3339, p.ExpiresAt); parseErr == nil {
		if now.After(expTime) {
			rep.Expired = true
			rep.Current = false
		} else {
			rep.Expired = false
			rep.Current = true
		}
	}
	return rep
}

// SaveEnvelope writes a DSSE envelope to disk as formatted JSON.
func SaveEnvelope(path string, env crypto.DSSEEnvelope) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// LoadEnvelope reads a DSSE envelope JSON file from disk.
func LoadEnvelope(path string) (crypto.DSSEEnvelope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return crypto.DSSEEnvelope{}, err
	}
	var env crypto.DSSEEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return crypto.DSSEEnvelope{}, fmt.Errorf("parse DSSE envelope %s: %w", path, err)
	}
	return env, nil
}
