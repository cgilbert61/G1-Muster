package posture_test

import (
	"testing"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func TestRollupEnvelopesMergesCountsCoverageAndRejectsTampering(t *testing.T) {
	kr, err := crypto.GenerateKeyRing()
	if err != nil {
		t.Fatalf("GenerateKeyRing: %v", err)
	}
	now := time.Now().UTC()

	hostA, err := posture.BuildEstatePosture(kr, scan.SimulatePCFastScan(), model.DefaultPostureExpiry(), now)
	if err != nil {
		t.Fatalf("BuildEstatePosture A: %v", err)
	}
	hostB, err := posture.BuildEstatePosture(kr, scan.SimulatePCFastScanAfterFixes(), model.DefaultPostureExpiry(), now)
	if err != nil {
		t.Fatalf("BuildEstatePosture B: %v", err)
	}

	rolled, err := posture.RollupEnvelopes(kr, "prod-fleet", []crypto.DSSEEnvelope{hostA.PostureEnvelope, hostB.PostureEnvelope}, kr, model.DefaultPostureExpiry(), now)
	if err != nil {
		t.Fatalf("RollupEnvelopes: %v", err)
	}
	if len(rolled.PosturePayload.Components) != 2 {
		t.Fatalf("expected 2 hash-linked component refs, got %d", len(rolled.PosturePayload.Components))
	}
	wantTotal := len(hostA.PosturePayload.Findings) + len(hostB.PosturePayload.Findings)
	if len(rolled.PosturePayload.Findings) != wantTotal {
		t.Fatalf("expected %d merged findings, got %d", wantTotal, len(rolled.PosturePayload.Findings))
	}
	if rolled.PosturePayload.Counts.PQC != 1 {
		t.Fatalf("expected 1 PQC finding across rolled-up fleet, got %d", rolled.PosturePayload.Counts.PQC)
	}

	ver := posture.VerifyPostureEnvelope(kr, rolled.PostureEnvelope, now)
	if !ver.Genuine || !ver.Current {
		t.Fatalf("expected rolled-up fleet posture to verify as genuine & current: %+v", ver)
	}

	// Tampering with an input envelope MUST be rejected when verifier is provided
	tampered := hostA.PostureEnvelope
	tampered.Payload = "e30=" // {}
	if _, err := posture.RollupEnvelopes(kr, "prod-fleet", []crypto.DSSEEnvelope{tampered}, kr, model.DefaultPostureExpiry(), now); err == nil {
		t.Fatal("expected tampered input posture envelope to be rejected during rollup")
	}
}
