package crypto_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// TestStep0GoldenVectorFIPS204 verifies byte-for-byte compatibility with the
// December 7, 2026 G1 family dual-signing Step 0 golden vector (final FIPS 204, ctx = "").
func TestStep0GoldenVectorFIPS204(t *testing.T) {
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal pk: %v", err)
	}
	pkHash := sha256.Sum256(pkBytes)
	const wantPK = "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
	if hex.EncodeToString(pkHash[:]) != wantPK {
		t.Fatalf("pk sha256 mismatch: got %x want %s", pkHash, wantPK)
	}

	pae := crypto.DSSEPAE(
		"application/vnd.g1163rt.dual-signing-vector.v1+json",
		[]byte(`{"record_id":"g1-step0-golden-vector","signing_profile":"dual:ed25519+ml-dsa-65"}`),
	)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, pae, nil, false, sig); err != nil {
		t.Fatalf("sign: %v", err)
	}
	sigHash := sha256.Sum256(sig)
	const wantSig = "8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7"
	if hex.EncodeToString(sigHash[:]) != wantSig {
		t.Fatalf("sig sha256 mismatch: got %x want %s", sigHash, wantSig)
	}
	if !mldsa65.Verify(pk, pae, nil, sig) {
		t.Fatal("golden vector verify failed")
	}
	if mldsa65.Verify(pk, pae, []byte("non-empty"), sig) {
		t.Fatal("non-empty ctx must fail verification")
	}
}

// TestMusterRecordsVerifyUnderFamilyContract proves that posture, fix, and projection
// DSSE envelopes produced by G1 Muster satisfy all family dual-signing contract rules.
func TestMusterRecordsVerifyUnderFamilyContract(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "muster-keys.json")
	kr, err := crypto.LoadOrCreateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyFile: %v", err)
	}

	// Reload from disk and export public bundle to verify offline
	krReloaded, err := crypto.LoadKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	pubPath := filepath.Join(dir, "muster-pub.json")
	if err := krReloaded.SavePublicBundle(pubPath); err != nil {
		t.Fatalf("SavePublicBundle: %v", err)
	}
	verifier, err := crypto.LoadPublicBundle(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicBundle: %v", err)
	}

	records := []struct {
		name        string
		payloadType string
		payload     any
	}{
		{
			name:        "posture",
			payloadType: model.PayloadTypePosture,
			payload: model.PosturePayload{
				SchemaVersion:  "1.0",
				SigningProfile: crypto.SigningProfileDual,
				RecordID:       "posture-test-1",
				EstateName:     "fixture-estate",
				IssuedAt:       "2026-12-07T18:00:00Z",
				ExpiresAt:      "2027-01-06T18:00:00Z",
				Coverage: model.CoverageStatement{
					Scanned:               []string{"host-modern"},
					DeclaredButNotReached: []string{"host-unreachable"},
					NeverDeclared:         []string{"corporate-workstations"},
				},
			},
		},
		{
			name:        "fix",
			payloadType: model.PayloadTypeFix,
			payload: model.FixPayload{
				SchemaVersion:  "1.0",
				SigningProfile: crypto.SigningProfileDual,
				RecordID:       "fix-test-1",
				PostureHash:    "abc123",
				ScopeID:        "host-modern",
				ScopeType:      model.ScopeTypeHost,
				FixClass:       model.FixClassHybridTLS,
				Outcome:        model.FixOutcomeWrittenNotLive,
				RecordedAt:     "2026-12-07T18:05:00Z",
			},
		},
		{
			name:        "projection",
			payloadType: model.PayloadTypeProjection,
			payload: model.ProjectionPayload{
				SchemaVersion:    "1.0",
				SigningProfile:   crypto.SigningProfileDual,
				IsProjection:     true,
				ProjectionNotice: "Paper projection only; not a scanned estate posture record.",
				RecordID:         "proj-test-1",
				BasePostureHash:  "abc123",
				ProjectedAt:      "2026-12-07T18:02:00Z",
			},
		},
	}

	for _, tc := range records {
		t.Run(tc.name, func(t *testing.T) {
			env, hash, err := kr.SignStructDual(tc.payloadType, tc.payload)
			if err != nil {
				t.Fatalf("SignStructDual(%s): %v", tc.name, err)
			}
			res, err := verifier.VerifyDSSEWithPolicy(env, true)
			if err != nil || res.SignatureBasis != crypto.SignatureBasisDualVerified {
				t.Fatalf("expected dual-verified for %s, got res=%+v err=%v", tc.name, res, err)
			}
			if res.PayloadSHA256 != hash {
				t.Fatalf("hash mismatch: got %s want %s", res.PayloadSHA256, hash)
			}

			// Tamper ML-DSA-65 signature -> dual-invalid-mldsa
			tamperedPQ := env
			tamperedPQ.Signatures = append([]crypto.DSSESignature(nil), env.Signatures...)
			rawPQ, _ := base64.StdEncoding.DecodeString(tamperedPQ.Signatures[1].Sig)
			rawPQ[0] ^= 0x01
			tamperedPQ.Signatures[1].Sig = base64.StdEncoding.EncodeToString(rawPQ)
			res, err = verifier.VerifyDSSEWithPolicy(tamperedPQ, false)
			if err == nil || res.SignatureBasis != crypto.SignatureBasisDualInvalidMLDSA {
				t.Fatalf("expected dual-invalid-mldsa, got res=%+v err=%v", res, err)
			}

			// Drop ML-DSA-65 signature while signing_profile claims dual -> dual-missing-mldsa
			missingPQ := env
			missingPQ.Signatures = []crypto.DSSESignature{env.Signatures[0]}
			res, err = verifier.VerifyDSSEWithPolicy(missingPQ, false)
			if err == nil || res.SignatureBasis != crypto.SignatureBasisDualMissingMLDSA {
				t.Fatalf("expected dual-missing-mldsa, got res=%+v err=%v", res, err)
			}
		})
	}

	// Legacy single-signed envelope verifies as single-verified when requireDual=false,
	// and fails closed with dual-required when requireDual=true.
	legacyCanon, err := crypto.CanonicalizeStruct(map[string]any{"record_id": "legacy-1"})
	if err != nil {
		t.Fatal(err)
	}
	legacyEnv, err := kr.SignDSSELegacy(model.PayloadTypePosture, legacyCanon)
	if err != nil {
		t.Fatal(err)
	}
	res, err := verifier.VerifyDSSEWithPolicy(legacyEnv, false)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisSingleVerified {
		t.Fatalf("expected single-verified, got res=%+v err=%v", res, err)
	}
	res, err = verifier.VerifyDSSEWithPolicy(legacyEnv, true)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualRequired {
		t.Fatalf("expected dual-required, got res=%+v err=%v", res, err)
	}
}
