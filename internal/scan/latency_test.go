package scan

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestEstimateHandshakeLatency_FixedVector_MeasuredAndDeclared(t *testing.T) {
	// Known 3-certificate ECDSA P-256 chain:
	// Each cert: 900 B DER, 72 B ECDSA sig, 91 B P-256 SPKI -> body = 737 B.
	// Under ML-DSA-65 (sig 3309 B, pubkey 1952 B):
	//   per cert = 737 + 3309 + 1952 = 5998 B
	//   3 certs  = 17,994 B (current = 2,700 B)
	//   server flight = 17,994 + 1,120 (X25519MLKEM768 server share) + 512 (overhead) = 19,626 B > 14,600 B ICW
	//   -> added_rtts = 1, LATENCY-PLUS-ONE-RTT, not oversize (<= 65,536 B)
	certs := []CertByteSpec{
		{TotalDERBytes: 900, ClassicalSigBytes: 72, ClassicalPubKeyBytes: 91},
		{TotalDERBytes: 900, ClassicalSigBytes: 72, ClassicalPubKeyBytes: 91},
		{TotalDERBytes: 900, ClassicalSigBytes: 72, ClassicalPubKeyBytes: 91},
	}

	// 1. Declared basis (must NOT emit measured_rtt_ms or estimated_added_ms)
	decl := EstimateHandshakeLatency(LatencyInput{
		Basis: "declared",
		Certs: certs,
	})
	if decl.Basis != "declared" {
		t.Fatalf("expected basis declared, got %q", decl.Basis)
	}
	if decl.ParameterSet != ParamMLDSA65 {
		t.Fatalf("expected ML-DSA-65 default, got %q", decl.ParameterSet)
	}
	if decl.CurrentChainBytes != 2700 {
		t.Fatalf("expected current_chain_bytes=2700, got %d", decl.CurrentChainBytes)
	}
	if decl.ProjectedChainBytes != 17994 {
		t.Fatalf("expected projected_chain_bytes=17994, got %d", decl.ProjectedChainBytes)
	}
	if decl.ClientKeyShareDeltaBytes != 1184 {
		t.Fatalf("expected client_key_share_delta_bytes=1184, got %d", decl.ClientKeyShareDeltaBytes)
	}
	if decl.ProjectedServerFlightBytes != 19626 {
		t.Fatalf("expected projected_server_flight_bytes=19626, got %d", decl.ProjectedServerFlightBytes)
	}
	if decl.AddedRTTs != 1 || decl.RTTClass != model.LatencyPlusOneRTT {
		t.Fatalf("expected +1 RTT / LATENCY-PLUS-ONE-RTT, got %d / %s", decl.AddedRTTs, decl.RTTClass)
	}
	if decl.ChainOversize {
		t.Fatalf("expected ChainOversize=false for 17,994 B chain")
	}
	if decl.MeasuredRTTMs != nil || decl.EstimatedAddedMs != nil {
		t.Fatalf("declared basis must NEVER emit measured_rtt_ms or estimated_added_ms")
	}

	// 2. Measured basis (same cert vector + measured RTT 22.5 ms -> estimated_added_ms = 22.5)
	rtt := 22.5
	meas := EstimateHandshakeLatency(LatencyInput{
		Basis:         "measured",
		Certs:         certs,
		MeasuredRTTMs: &rtt,
	})
	if meas.Basis != "measured" {
		t.Fatalf("expected basis measured, got %q", meas.Basis)
	}
	if meas.ProjectedChainBytes != 17994 || meas.AddedRTTs != 1 || meas.RTTClass != model.LatencyPlusOneRTT {
		t.Fatalf("measured vector mismatch: %+v", meas)
	}
	if meas.MeasuredRTTMs == nil || *meas.MeasuredRTTMs != 22.5 {
		t.Fatalf("expected measured_rtt_ms=22.5, got %v", meas.MeasuredRTTMs)
	}
	if meas.EstimatedAddedMs == nil || *meas.EstimatedAddedMs != 22.5 {
		t.Fatalf("expected estimated_added_ms=22.5, got %v", meas.EstimatedAddedMs)
	}
}

func TestEstimateHandshakeLatency_ParameterSetsAndDeterminism(t *testing.T) {
	certs := DefaultDeclaredECDSAChain(3)
	// ML-DSA-44: per cert = 737 + 2420 + 1312 = 4469; 3 certs = 13,407 B
	e44 := EstimateHandshakeLatency(LatencyInput{Basis: "declared", Certs: certs, Options: LatencyOptions{ParameterSet: ParamMLDSA44}})
	if e44.ProjectedChainBytes != 13407 {
		t.Fatalf("ML-DSA-44 projected chain: want 13407, got %d", e44.ProjectedChainBytes)
	}
	// ML-DSA-87: per cert = 737 + 4627 + 2592 = 7956; 3 certs = 23,868 B
	e87 := EstimateHandshakeLatency(LatencyInput{Basis: "declared", Certs: certs, Options: LatencyOptions{ParameterSet: ParamMLDSA87}})
	if e87.ProjectedChainBytes != 23868 {
		t.Fatalf("ML-DSA-87 projected chain: want 23868, got %d", e87.ProjectedChainBytes)
	}

	// Byte-for-byte determinism across repeated runs
	rtt := 18.75
	first, _ := json.Marshal(EstimateHandshakeLatency(LatencyInput{Basis: "measured", Certs: certs, MeasuredRTTMs: &rtt}))
	for i := 0; i < 10; i++ {
		again, _ := json.Marshal(EstimateHandshakeLatency(LatencyInput{Basis: "measured", Certs: certs, MeasuredRTTMs: &rtt}))
		if !reflect.DeepEqual(first, again) {
			t.Fatalf("non-deterministic output on run %d: %s vs %s", i, first, again)
		}
	}
}

func TestEstimateHandshakeLatency_FitsICW_NeverAboveLatencyNone(t *testing.T) {
	// 2-cert ECDSA chain under ML-DSA-65:
	// projected_chain = 2 * 5998 = 11,996 B
	// server_flight = 11,996 + 1,120 + 512 = 13,628 B <= 14,600 B ICW -> LATENCY-NONE
	rtt := 30.0
	est := EstimateHandshakeLatency(LatencyInput{
		Basis:         "measured",
		Certs:         DefaultDeclaredECDSAChain(2),
		MeasuredRTTMs: &rtt,
	})
	if est.ProjectedServerFlightBytes > DefaultICWBytes {
		t.Fatalf("expected flight <= %d, got %d", DefaultICWBytes, est.ProjectedServerFlightBytes)
	}
	if est.AddedRTTs != 0 || est.RTTClass != model.LatencyNone {
		t.Fatalf("endpoint fitting ICW must be LATENCY-NONE (0 added RTTs), got %s (%d)", est.RTTClass, est.AddedRTTs)
	}
	if est.EstimatedAddedMs == nil || *est.EstimatedAddedMs != 0 {
		t.Fatalf("expected estimated_added_ms=0 for 0 added RTTs, got %v", est.EstimatedAddedMs)
	}
}

func TestEstimateHandshakeLatency_ChainOversizeCoexistsWithEitherRTTClass(t *testing.T) {
	// 12-cert ECDSA chain under ML-DSA-65 -> 71,976 B > 65,536 B (64 KB)
	certs := DefaultDeclaredECDSAChain(12)

	// Case A: default ICW (14,600 B) -> LATENCY-PLUS-ONE-RTT + LATENCY-CHAIN-OVERSIZE
	estA := EstimateHandshakeLatency(LatencyInput{Basis: "declared", Certs: certs})
	if !estA.ChainOversize || estA.RTTClass != model.LatencyPlusOneRTT {
		t.Fatalf("expected LATENCY-PLUS-ONE-RTT + LATENCY-CHAIN-OVERSIZE, got %+v", estA)
	}
	if len(estA.Classes) != 2 || estA.Classes[0] != model.LatencyPlusOneRTT || estA.Classes[1] != model.LatencyChainOversize {
		t.Fatalf("unexpected classes for Case A: %v", estA.Classes)
	}

	// Case B: operator overrides ICW to 100,000 B -> LATENCY-NONE + LATENCY-CHAIN-OVERSIZE
	estB := EstimateHandshakeLatency(LatencyInput{
		Basis:   "declared",
		Certs:   certs,
		Options: LatencyOptions{ICWBytes: 100000},
	})
	if !estB.ChainOversize || estB.RTTClass != model.LatencyNone || estB.AddedRTTs != 0 {
		t.Fatalf("expected LATENCY-NONE + LATENCY-CHAIN-OVERSIZE under large ICW, got %+v", estB)
	}
	if len(estB.Classes) != 2 || estB.Classes[0] != model.LatencyNone || estB.Classes[1] != model.LatencyChainOversize {
		t.Fatalf("unexpected classes for Case B: %v", estB.Classes)
	}
}

func TestDemoScans_UseProductionLatencyCalculator(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  *EstateScanOutput
	}{
		{"SimulatePCFastScan", SimulatePCFastScan()},
		{"SimulatePCFastScanAfterFixes", SimulatePCFastScanAfterFixes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.out.LatencyCounts.PlusOneRTT < 1 {
				t.Fatalf("%s: expected >= 1 LATENCY-PLUS-ONE-RTT, got %+v", tc.name, tc.out.LatencyCounts)
			}
			if tc.out.LatencyCounts.ChainOversize < 1 {
				t.Fatalf("%s: expected >= 1 LATENCY-CHAIN-OVERSIZE, got %+v", tc.name, tc.out.LatencyCounts)
			}
			if tc.out.LatencyCounts.None < 1 {
				t.Fatalf("%s: expected >= 1 LATENCY-NONE, got %+v", tc.name, tc.out.LatencyCounts)
			}
			// Re-verify exact equality with CountLatency across component findings
			recounted := CountLatency(tc.out.Components[0].Findings)
			if recounted != tc.out.LatencyCounts {
				t.Fatalf("%s: LatencyCounts %+v != recounted %+v", tc.name, tc.out.LatencyCounts, recounted)
			}
		})
	}
}
