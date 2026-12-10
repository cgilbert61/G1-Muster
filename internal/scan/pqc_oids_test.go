package scan_test

import (
	"encoding/asn1"
	"encoding/pem"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func buildSyntheticAlgDER(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	type algID struct {
		Algorithm asn1.ObjectIdentifier
	}
	type fakeCert struct {
		Alg algID
		Pub []byte
	}
	der, err := asn1.Marshal(fakeCert{Alg: algID{Algorithm: oid}, Pub: []byte{1, 2, 3, 4}})
	if err != nil {
		t.Fatalf("asn1.Marshal: %v", err)
	}
	return der
}

func TestDetectPQCFromBytesNISTAndCompositeOIDs(t *testing.T) {
	cases := []struct {
		name      string
		oid       asn1.ObjectIdentifier
		wantClass model.CryptoClass
		wantAlg   string
	}{
		{"ML-DSA-44", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, model.ClassPQC, "ML-DSA-44"},
		{"ML-DSA-65", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, model.ClassPQC, "ML-DSA-65"},
		{"ML-DSA-87", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, model.ClassPQC, "ML-DSA-87"},
		{"SLH-DSA-SHA2-128s", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, model.ClassPQC, "SLH-DSA-SHA2-128s"},
		{"ML-KEM-768", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, model.ClassPQC, "ML-KEM-768"},
		{"Composite ML-DSA-65+Ed25519", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 48}, model.ClassHybrid, "ML-DSA-65+Ed25519"},
	}

	for _, tc := range cases {
		der := buildSyntheticAlgDER(t, tc.oid)
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

		detDER := scan.DetectPQCFromDER(der)
		if !detDER.Matched || detDER.Class != tc.wantClass || detDER.Algorithm != tc.wantAlg {
			t.Errorf("%s (DER): got %+v, want class=%s alg=%s", tc.name, detDER, tc.wantClass, tc.wantAlg)
		}
		detPEM := scan.DetectPQCFromBytes(pemBytes)
		if !detPEM.Matched || detPEM.Class != tc.wantClass || detPEM.Algorithm != tc.wantAlg {
			t.Errorf("%s (PEM): got %+v, want class=%s alg=%s", tc.name, detPEM, tc.wantClass, tc.wantAlg)
		}
	}
}

func TestHasHybridTLSAndSSHKEX(t *testing.T) {
	if ok, g := scan.HasHybridTLSKEX("ssl_ecdh_curve SecP256r1MLKEM768:X25519;"); !ok || g != "SecP256r1MLKEM768" {
		t.Fatalf("expected SecP256r1MLKEM768 match, got ok=%t g=%q", ok, g)
	}
	if ok, g := scan.HasHybridTLSKEX("ssl_ecdh_curve SecP384r1MLKEM1024:P-384;"); !ok || g != "SecP384r1MLKEM1024" {
		t.Fatalf("expected SecP384r1MLKEM1024 match, got ok=%t g=%q", ok, g)
	}
	if ok, _ := scan.HasHybridTLSKEX("ssl_ecdh_curve X25519:prime256v1;"); ok {
		t.Fatal("classical TLS curves should not match hybrid KEX")
	}

	if ok, a := scan.HasHybridSSHKEX("KexAlgorithms mlkem768nistp256-sha256,curve25519-sha256"); !ok || a != "mlkem768nistp256-sha256" {
		t.Fatalf("expected mlkem768nistp256-sha256 match, got ok=%t a=%q", ok, a)
	}
	if ok, a := scan.HasHybridSSHKEX("KexAlgorithms mlkem1024nistp384-sha384"); !ok || a != "mlkem1024nistp384-sha384" {
		t.Fatalf("expected mlkem1024nistp384-sha384 match, got ok=%t a=%q", ok, a)
	}
}
