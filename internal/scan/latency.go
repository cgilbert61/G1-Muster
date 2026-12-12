package scan

import (
	"crypto/x509"
	"math"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// Deterministic PQC TLS handshake size constants (NIST FIPS 204 ML-DSA & hybrid X25519MLKEM768).
const (
	DefaultICWBytes               = 14600 // 10 * 1,460 B MSS (RFC 6928)
	ChainOversizeThresholdBytes   = 65536 // 64 KB
	HybridClientKeyShareDelta     = 1184  // ML-KEM-768 encapsulation key delta over X25519
	HybridServerKeyShareBytes     = 1120  // X25519 (32 B) + ML-KEM-768 ciphertext (1,088 B)
	DefaultHandshakeOverheadBytes = 512   // TLS 1.3 ServerHello + EncryptedExtensions + Certificate framing + Finished

	ParamMLDSA44 = "ML-DSA-44"
	ParamMLDSA65 = "ML-DSA-65"
	ParamMLDSA87 = "ML-DSA-87"
)

// MLDSASizes holds exact NIST FIPS 204 signature and public key byte lengths.
type MLDSASizes struct {
	ParameterSet string
	SigBytes     int
	PubKeyBytes  int
}

// MLDSAParameterSizes returns the exact NIST FIPS 204 sizes for the requested parameter set.
// Defaults to ML-DSA-65 if empty or unrecognized.
func MLDSAParameterSizes(paramSet string) MLDSASizes {
	switch strings.ToUpper(strings.TrimSpace(paramSet)) {
	case ParamMLDSA44:
		return MLDSASizes{ParameterSet: ParamMLDSA44, SigBytes: 2420, PubKeyBytes: 1312}
	case ParamMLDSA87:
		return MLDSASizes{ParameterSet: ParamMLDSA87, SigBytes: 4627, PubKeyBytes: 2592}
	default:
		return MLDSASizes{ParameterSet: ParamMLDSA65, SigBytes: 3309, PubKeyBytes: 1952}
	}
}

// CertByteSpec describes the raw DER, classical signature, and classical public key
// byte lengths of one certificate in a TLS chain.
type CertByteSpec struct {
	TotalDERBytes        int
	ClassicalSigBytes    int
	ClassicalPubKeyBytes int
}

// LatencyOptions configures the deterministic handshake latency calculation.
type LatencyOptions struct {
	ParameterSet string // "ML-DSA-44", "ML-DSA-65" (default), "ML-DSA-87"
	ICWBytes     int    // default 14600 (10 * 1460 B MSS)
}

// LatencyInput is the pure input to EstimateHandshakeLatency.
type LatencyInput struct {
	Basis         string         // "measured" or "declared"
	Certs         []CertByteSpec // certificates in the served/declared chain
	MeasuredRTTMs *float64       // non-nil ONLY for live-probed endpoints with measured TCP/TLS RTT
	Options       LatencyOptions
}

// CertSpecsFromX509 extracts exact raw DER, signature, and SubjectPublicKeyInfo byte lengths
// from live-probed or locally parsed X.509 certificates.
func CertSpecsFromX509(certs []*x509.Certificate) []CertByteSpec {
	if len(certs) == 0 {
		return nil
	}
	out := make([]CertByteSpec, 0, len(certs))
	for _, c := range certs {
		if c == nil {
			continue
		}
		out = append(out, CertByteSpec{
			TotalDERBytes:        len(c.Raw),
			ClassicalSigBytes:    len(c.Signature),
			ClassicalPubKeyBytes: len(c.RawSubjectPublicKeyInfo),
		})
	}
	return out
}

// DefaultDeclaredECDSAChain returns a standard declared 3-certificate ECDSA P-256 chain
// (leaf + 2 intermediates, 900 B DER each, 72 B sig, 91 B SPKI) used when a TLS config or
// cloud TLS termination policy does not expose raw DER cert files locally.
func DefaultDeclaredECDSAChain(depth int) []CertByteSpec {
	if depth <= 0 {
		depth = 3
	}
	out := make([]CertByteSpec, 0, depth)
	for i := 0; i < depth; i++ {
		out = append(out, CertByteSpec{
			TotalDERBytes:        900,
			ClassicalSigBytes:    72,
			ClassicalPubKeyBytes: 91,
		})
	}
	return out
}

// EstimateHandshakeLatency performs a pure, deterministic, offline calculation of
// post-quantum TLS handshake size growth and RTT impact.
//
// Rules:
//   - For each certificate in the chain, classical signature and public-key byte lengths
//     are replaced with the target ML-DSA parameter set sizes, keeping the rest of each cert unchanged.
//   - projected_server_flight_bytes = projected_chain_bytes + server_key_share_bytes + handshake_overhead_bytes.
//   - If projected_server_flight_bytes > icw_bytes -> added_rtts = 1 (LATENCY-PLUS-ONE-RTT);
//     otherwise added_rtts = 0 (LATENCY-NONE).
//   - Independently, if projected_chain_bytes > 65,536 B (64 KB) -> also attach LATENCY-CHAIN-OVERSIZE.
//   - estimated_added_ms is emitted ONLY when measured_rtt_ms is present.
func EstimateHandshakeLatency(in LatencyInput) *model.HandshakeLatencyEstimate {
	basis := strings.ToLower(strings.TrimSpace(in.Basis))
	if basis != "measured" {
		basis = "declared"
	}
	sizes := MLDSAParameterSizes(in.Options.ParameterSet)
	icw := in.Options.ICWBytes
	if icw <= 0 {
		icw = DefaultICWBytes
	}

	certs := in.Certs
	if len(certs) == 0 {
		certs = DefaultDeclaredECDSAChain(3)
	}

	currentChain := 0
	projectedChain := 0
	for _, c := range certs {
		total := c.TotalDERBytes
		if total < 0 {
			total = 0
		}
		currentChain += total

		body := total - c.ClassicalSigBytes - c.ClassicalPubKeyBytes
		if body < 0 {
			body = 0
		}
		projectedChain += body + sizes.SigBytes + sizes.PubKeyBytes
	}

	serverFlight := projectedChain + HybridServerKeyShareBytes + DefaultHandshakeOverheadBytes

	addedRTTs := 0
	rttClass := model.LatencyNone
	if serverFlight > icw {
		addedRTTs = 1
		rttClass = model.LatencyPlusOneRTT
	}

	classes := []model.LatencyClass{rttClass}
	oversize := projectedChain > ChainOversizeThresholdBytes
	if oversize {
		classes = append(classes, model.LatencyChainOversize)
	}

	est := &model.HandshakeLatencyEstimate{
		Basis:                      basis,
		ParameterSet:               sizes.ParameterSet,
		ChainDepth:                 len(certs),
		CurrentChainBytes:          currentChain,
		ProjectedChainBytes:        projectedChain,
		ClientKeyShareDeltaBytes:   HybridClientKeyShareDelta,
		ServerKeyShareBytes:        HybridServerKeyShareBytes,
		HandshakeOverheadBytes:     DefaultHandshakeOverheadBytes,
		ProjectedServerFlightBytes: serverFlight,
		ICWBytes:                   icw,
		AddedRTTs:                  addedRTTs,
		RTTClass:                   rttClass,
		Classes:                    classes,
		ChainOversize:              oversize,
	}

	// Never emit estimated_added_ms unless measured_rtt_ms is present and shown alongside it.
	if basis == "measured" && in.MeasuredRTTMs != nil && *in.MeasuredRTTMs >= 0 {
		rtt := round2(*in.MeasuredRTTMs)
		addedMs := round2(float64(addedRTTs) * rtt)
		est.MeasuredRTTMs = &rtt
		est.EstimatedAddedMs = &addedMs
	}

	return est
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// CountLatency tallies exact TLS endpoint/config counts per latency class across findings.
func CountLatency(findings []model.Finding) model.LatencyCounts {
	var lc model.LatencyCounts
	for _, f := range findings {
		if f.HandshakeLatency == nil {
			continue
		}
		switch f.HandshakeLatency.RTTClass {
		case model.LatencyPlusOneRTT:
			lc.PlusOneRTT++
		case model.LatencyNone:
			lc.None++
		}
		if f.HandshakeLatency.ChainOversize {
			lc.ChainOversize++
		}
	}
	return lc
}
