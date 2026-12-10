package scan

import (
	"encoding/asn1"
	"encoding/pem"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// PQCDetection captures a post-quantum or hybrid/composite cryptographic algorithm
// identified directly from raw ASN.1 DER OIDs or PEM headers (independent of whether
// Go's crypto/x509 supports parsing that signature algorithm).
type PQCDetection struct {
	Matched   bool
	Class     model.CryptoClass
	Algorithm string
	Standard  string
}

type pqcOIDSpec struct {
	OID       asn1.ObjectIdentifier
	Algorithm string
	Standard  string
	Class     model.CryptoClass
}

// Official NIST CSOR (2.16.840.1.101.3.4.*) and IETF LAMPS Composite OIDs.
var knownPQCOIDs = []pqcOIDSpec{
	// FIPS 204 — ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, Algorithm: "ML-DSA-44", Standard: "FIPS 204", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, Algorithm: "ML-DSA-65", Standard: "FIPS 204", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, Algorithm: "ML-DSA-87", Standard: "FIPS 204", Class: model.ClassPQC},

	// FIPS 205 — SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, Algorithm: "SLH-DSA-SHA2-128s", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}, Algorithm: "SLH-DSA-SHA2-128f", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 22}, Algorithm: "SLH-DSA-SHA2-192s", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 23}, Algorithm: "SLH-DSA-SHA2-192f", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24}, Algorithm: "SLH-DSA-SHA2-256s", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}, Algorithm: "SLH-DSA-SHA2-256f", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 26}, Algorithm: "SLH-DSA-SHAKE-128s", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}, Algorithm: "SLH-DSA-SHAKE-128f", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 28}, Algorithm: "SLH-DSA-SHAKE-192s", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 29}, Algorithm: "SLH-DSA-SHAKE-192f", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 30}, Algorithm: "SLH-DSA-SHAKE-256s", Standard: "FIPS 205", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, Algorithm: "SLH-DSA-SHAKE-256f", Standard: "FIPS 205", Class: model.ClassPQC},

	// FIPS 203 — ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}, Algorithm: "ML-KEM-512", Standard: "FIPS 203", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, Algorithm: "ML-KEM-768", Standard: "FIPS 203", Class: model.ClassPQC},
	{OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}, Algorithm: "ML-KEM-1024", Standard: "FIPS 203", Class: model.ClassPQC},

	// IETF LAMPS Composite / Hybrid X.509 Signatures (draft-ietf-lamps-pq-composite-sigs)
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 37}, Algorithm: "ML-DSA-44+RSA2048", Standard: "IETF Composite", Class: model.ClassHybrid},
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}, Algorithm: "ML-DSA-44+Ed25519", Standard: "IETF Composite", Class: model.ClassHybrid},
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 41}, Algorithm: "ML-DSA-44+ECDSA-P256", Standard: "IETF Composite", Class: model.ClassHybrid},
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 42}, Algorithm: "ML-DSA-65+RSA3072", Standard: "IETF Composite", Class: model.ClassHybrid},
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 45}, Algorithm: "ML-DSA-65+ECDSA-P256", Standard: "IETF Composite", Class: model.ClassHybrid},
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 46}, Algorithm: "ML-DSA-65+ECDSA-P384", Standard: "IETF Composite", Class: model.ClassHybrid},
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 48}, Algorithm: "ML-DSA-65+Ed25519", Standard: "IETF Composite", Class: model.ClassHybrid},
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 49}, Algorithm: "ML-DSA-87+ECDSA-P384", Standard: "IETF Composite", Class: model.ClassHybrid},
	{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 51}, Algorithm: "ML-DSA-87+Ed448", Standard: "IETF Composite", Class: model.ClassHybrid},
}

// DetectPQCFromBytes inspects raw PEM or DER bytes for NIST FIPS 203/204/205 or IETF
// Composite OIDs, plus operator-managed ML-DSA PEM headers.
func DetectPQCFromBytes(raw []byte) PQCDetection {
	if len(raw) == 0 {
		return PQCDetection{}
	}
	text := string(raw)
	if strings.Contains(text, "ML-DSA-65 ROOT PUBLIC KEY") {
		return PQCDetection{Matched: true, Class: model.ClassPQC, Algorithm: "ML-DSA-65", Standard: "FIPS 204"}
	}
	if strings.Contains(text, "ML-DSA-87") && strings.Contains(text, "-----BEGIN ") {
		return PQCDetection{Matched: true, Class: model.ClassPQC, Algorithm: "ML-DSA-87", Standard: "FIPS 204"}
	}
	if strings.Contains(text, "ML-DSA-44") && strings.Contains(text, "-----BEGIN ") {
		return PQCDetection{Matched: true, Class: model.ClassPQC, Algorithm: "ML-DSA-44", Standard: "FIPS 204"}
	}

	// Decode all PEM blocks if PEM-encoded; otherwise inspect raw DER directly.
	rest := raw
	sawPEM := false
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		if det := DetectPQCFromDER(block.Bytes); det.Matched {
			return det
		}
		rest = next
	}
	if !sawPEM {
		return DetectPQCFromDER(raw)
	}
	return PQCDetection{}
}

// DetectPQCFromDER walks ASN.1 TLV structures inside a DER certificate or key
// and returns the first matching NIST PQC or IETF Composite OID.
func DetectPQCFromDER(der []byte) PQCDetection {
	var best PQCDetection
	walkASN1OIDs(der, 0, func(oid asn1.ObjectIdentifier) {
		if best.Matched {
			return
		}
		for _, spec := range knownPQCOIDs {
			if oid.Equal(spec.OID) {
				best = PQCDetection{
					Matched:   true,
					Class:     spec.Class,
					Algorithm: spec.Algorithm,
					Standard:  spec.Standard,
				}
				return
			}
		}
	})
	return best
}

func walkASN1OIDs(data []byte, depth int, visit func(asn1.ObjectIdentifier)) {
	if depth > 12 || len(data) == 0 {
		return
	}
	rest := data
	for len(rest) > 0 {
		var raw asn1.RawValue
		next, err := asn1.Unmarshal(rest, &raw)
		if err != nil {
			return
		}
		if raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagOID && !raw.IsCompound {
			var oid asn1.ObjectIdentifier
			if _, oErr := asn1.Unmarshal(raw.FullBytes, &oid); oErr == nil {
				visit(oid)
			}
		} else if raw.IsCompound && len(raw.Bytes) > 0 {
			walkASN1OIDs(raw.Bytes, depth+1, visit)
		}
		rest = next
	}
}

// HasHybridTLSKEX reports whether a TLS server configuration text enables any
// standardized or transition post-quantum hybrid key exchange group.
func HasHybridTLSKEX(text string) (bool, string) {
	groups := []string{
		"X25519MLKEM768",
		"SecP256r1MLKEM768",
		"SecP384r1MLKEM1024",
		"X25519Kyber768Draft00",
	}
	low := strings.ToLower(text)
	for _, g := range groups {
		if strings.Contains(low, strings.ToLower(g)) {
			return true, g
		}
	}
	return false, ""
}

// HasHybridSSHKEX reports whether an OpenSSH configuration or `ssh -Q kex` output
// includes any post-quantum hybrid key exchange algorithm.
func HasHybridSSHKEX(text string) (bool, string) {
	algs := []string{
		"mlkem768x25519-sha256",
		"mlkem768nistp256-sha256",
		"mlkem1024nistp384-sha384",
		"sntrup761x25519-sha512",
		"mlkem768x25519",
		"sntrup761x25519",
	}
	low := strings.ToLower(text)
	for _, a := range algs {
		if strings.Contains(low, a) {
			return true, a
		}
	}
	return false, ""
}
