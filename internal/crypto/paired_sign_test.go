package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestPairedKeySignAndVerifyArtifact(t *testing.T) {
	dir := t.TempDir()

	// 1. Create a classical PKCS#8 Ed25519 key
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	classicalPath := filepath.Join(dir, "release.key")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes})
	if err := os.WriteFile(classicalPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write classical key: %v", err)
	}

	// Missing companion key must fail cleanly
	if _, err := LoadPairedKeyRing(classicalPath); err == nil {
		t.Fatalf("expected LoadPairedKeyRing to fail without .mldsa65 companion key")
	}

	// 2. Write companion ML-DSA-65 private key (<key>.mldsa65) in the exact format emitted by key-pairing
	_, pqPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate mldsa65: %v", err)
	}
	pqRaw, err := pqPriv.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal mldsa65: %v", err)
	}
	if err := os.WriteFile(classicalPath+".mldsa65", []byte(base64.StdEncoding.EncodeToString(pqRaw)), 0o600); err != nil {
		t.Fatalf("write paired mldsa65 key: %v", err)
	}

	// 3. Load paired keyring and export public verification bundle
	kr, err := LoadPairedKeyRing(classicalPath)
	if err != nil {
		t.Fatalf("LoadPairedKeyRing failed: %v", err)
	}
	pubPath := filepath.Join(dir, "release-pub.json")
	if err := kr.SavePublicBundle(pubPath); err != nil {
		t.Fatalf("SavePublicBundle failed: %v", err)
	}
	verifier, err := LoadPublicBundle(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicBundle failed: %v", err)
	}

	// 4. Sign a release artifact
	artifactPath := filepath.Join(dir, "app-v2.1.0.tar.gz")
	if err := os.WriteFile(artifactPath, []byte("release-tarball-bytes-v2.1.0"), 0o644); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	env, payload, err := SignArtifactFile(kr, artifactPath, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignArtifactFile failed: %v", err)
	}
	if payload.FileName != "app-v2.1.0.tar.gz" || payload.FileSHA256 == "" {
		t.Fatalf("unexpected payload: %+v", payload)
	}

	// 5. Verify genuine artifact
	res, err := VerifyArtifactFile(verifier, artifactPath, env)
	if err != nil {
		t.Fatalf("VerifyArtifactFile failed: %v", err)
	}
	if !res.Genuine || res.SignatureBasis != SignatureBasisDualVerified {
		t.Fatalf("expected Genuine=true and dual-verified, got %+v", res)
	}

	// 6. Tamper with artifact -> must reject
	if err := os.WriteFile(artifactPath, []byte("tampered-tarball-bytes"), 0o644); err != nil {
		t.Fatalf("overwrite artifact: %v", err)
	}
	tamperedRes, err := VerifyArtifactFile(verifier, artifactPath, env)
	if err != nil {
		t.Fatalf("VerifyArtifactFile on tampered file returned error: %v", err)
	}
	if tamperedRes.Genuine {
		t.Fatalf("expected tampered artifact to be rejected, got Genuine=true")
	}

	// 7. Restore artifact and tamper with DSSE signature -> must reject
	if err := os.WriteFile(artifactPath, []byte("release-tarball-bytes-v2.1.0"), 0o644); err != nil {
		t.Fatalf("restore artifact: %v", err)
	}
	badEnv := env
	badEnv.Signatures = append([]DSSESignature(nil), env.Signatures...)
	badEnv.Signatures[0].Sig = "AAAA" + badEnv.Signatures[0].Sig[4:]
	badSigRes, err := VerifyArtifactFile(verifier, artifactPath, badEnv)
	if err != nil {
		t.Fatalf("VerifyArtifactFile on bad sig returned error: %v", err)
	}
	if badSigRes.Genuine {
		t.Fatalf("expected tampered signature to be rejected, got Genuine=true")
	}
}
