package posture

import (
	"fmt"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

// RollupEnvelopes combines multiple per-host / per-site dual-signed DSSE posture envelopes
// into a single rolled-up fleet estate posture record, hash-linking each input posture.
// When verifier is non-nil, every input envelope's dual Ed25519 + ML-DSA-65 signature is
// verified before inclusion (refusing forged or tampered host records).
func RollupEnvelopes(
	kr *crypto.KeyRing,
	estateName string,
	envelopes []crypto.DSSEEnvelope,
	verifier *crypto.KeyRing,
	expiry time.Duration,
	now time.Time,
) (*SignedEstatePosture, error) {
	if kr == nil {
		return nil, fmt.Errorf("signing keyring is required for rollup")
	}
	if len(envelopes) == 0 {
		return nil, fmt.Errorf("rollup requires at least one signed posture envelope")
	}
	if estateName == "" {
		estateName = "fleet-rollup"
	}
	if expiry <= 0 {
		expiry = model.DefaultPostureExpiry()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var (
		allFindings      []model.Finding
		allDisagreements []model.DisagreementFinding
		compRefs         []model.ComponentRef
		cov              = model.CoverageStatement{
			Scanned:               []string{},
			DeclaredButNotReached: []string{},
			NeverDeclared:         []string{},
		}
	)

	seenScanned := map[string]bool{}
	seenUnreached := map[string]bool{}
	seenNever := map[string]bool{}
	seenRegions := map[string]bool{}
	seenSkipped := map[string]bool{}
	seenTargeted := map[string]bool{}
	seenStores := map[string]bool{}

	appendUnique := func(dst *[]string, seen map[string]bool, items []string) {
		for _, it := range items {
			if it != "" && !seen[it] {
				seen[it] = true
				*dst = append(*dst, it)
			}
		}
	}

	for idx, env := range envelopes {
		if verifier != nil {
			if vres, err := verifier.VerifyDSSEWithPolicy(env, true); err != nil {
				return nil, fmt.Errorf("input posture #%d failed dual-signature verification (%s): %w", idx+1, vres.SignatureBasis, err)
			}
		}
		p, hash, err := DecodePosture(env)
		if err != nil {
			return nil, fmt.Errorf("decode input posture #%d: %w", idx+1, err)
		}

		compRefs = append(compRefs, model.ComponentRef{
			ScopeID:   p.EstateName,
			ScopeType: model.ScopeTypeHost,
			RecordID:  p.RecordID,
			SHA256:    hash,
			Reachable: true,
		})
		allFindings = append(allFindings, p.Findings...)
		allDisagreements = append(allDisagreements, p.Disagreements...)

		appendUnique(&cov.Scanned, seenScanned, p.Coverage.Scanned)
		appendUnique(&cov.DeclaredButNotReached, seenUnreached, p.Coverage.DeclaredButNotReached)
		appendUnique(&cov.NeverDeclared, seenNever, p.Coverage.NeverDeclared)
		appendUnique(&cov.RegionsScanned, seenRegions, p.Coverage.RegionsScanned)
		appendUnique(&cov.SkippedDirs, seenSkipped, p.Coverage.SkippedDirs)
		appendUnique(&cov.TargetedPaths, seenTargeted, p.Coverage.TargetedPaths)
		appendUnique(&cov.CertStoresScanned, seenStores, p.Coverage.CertStoresScanned)
		if p.Coverage.ScanMode != "" && cov.ScanMode == "" {
			cov.ScanMode = p.Coverage.ScanMode
		}
	}

	counts, expCounts := scan.CountFindings(allFindings)
	latCounts := scan.CountLatency(allFindings)
	payload := model.PosturePayload{
		SchemaVersion:  "1.0",
		SigningProfile: crypto.SigningProfileDual,
		RecordID:       fmt.Sprintf("rollup-%s-%s", estateName, now.Format("20060102T150405Z")),
		EstateName:     estateName,
		IssuedAt:       now.Format(time.RFC3339),
		ExpiresAt:      now.Add(expiry).Format(time.RFC3339),
		Coverage:       cov,
		Components:     compRefs,
		Findings:       allFindings,
		Disagreements:  allDisagreements,
		Counts:         counts,
		ExposureCounts: expCounts,
		LatencyCounts:  latCounts,
		PrivilegeNote:  fmt.Sprintf("fleet-rollup: combined %d signed per-host posture records with zero central host credentials", len(envelopes)),
	}

	env, hash, err := kr.SignStructDual(model.PayloadTypePosture, payload)
	if err != nil {
		return nil, fmt.Errorf("sign rolled-up posture: %w", err)
	}
	return &SignedEstatePosture{
		PostureEnvelope: env,
		PostureSHA256:   hash,
		PosturePayload:  payload,
	}, nil
}
