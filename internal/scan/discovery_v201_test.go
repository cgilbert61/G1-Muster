package scan_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func generateTestCertDER(t *testing.T, cn string) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return der, pemBytes
}

func buildUnencryptedPKCS12(t *testing.T, certDER []byte) []byte {
	t.Helper()
	type certBag struct {
		CertID    asn1.ObjectIdentifier
		CertValue []byte `asn1:"explicit,tag:0"`
	}
	type safeBag struct {
		BagID    asn1.ObjectIdentifier
		BagValue asn1.RawValue `asn1:"explicit,tag:0"`
	}
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	type pfx struct {
		Version  int
		AuthSafe contentInfo
	}

	cbBytes, err := asn1.Marshal(certBag{
		CertID:    asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1},
		CertValue: certDER,
	})
	if err != nil {
		t.Fatal(err)
	}
	bagsBytes, err := asn1.Marshal([]safeBag{{
		BagID:    asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3},
		BagValue: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cbBytes},
	}})
	if err != nil {
		t.Fatal(err)
	}
	bagsOctet, err := asn1.Marshal(bagsBytes)
	if err != nil {
		t.Fatal(err)
	}
	cisBytes, err := asn1.Marshal([]contentInfo{{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: bagsOctet},
	}})
	if err != nil {
		t.Fatal(err)
	}
	cisOctet, err := asn1.Marshal(cisBytes)
	if err != nil {
		t.Fatal(err)
	}
	pfxBytes, err := asn1.Marshal(pfx{
		Version: 3,
		AuthSafe: contentInfo{
			ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cisOctet},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return pfxBytes
}

func TestKubeconfigAndPKCS12Discovery(t *testing.T) {
	root := t.TempDir()
	kubeDir := filepath.Join(root, ".kube")
	certsDir := filepath.Join(root, "certs")
	_ = os.MkdirAll(kubeDir, 0o755)
	_ = os.MkdirAll(certsDir, 0o755)

	_, caPEM := generateTestCertDER(t, "k8s-cluster-ca")
	clientDER, clientPEM := generateTestCertDER(t, "k8s-admin-client")

	kubeYAML := "apiVersion: v1\nkind: Config\nclusters:\n- name: dev-cluster\n  cluster:\n    certificate-authority-data: " +
		base64.StdEncoding.EncodeToString(caPEM) +
		"\nusers:\n- name: dev-admin\n  user:\n    client-certificate-data: " +
		base64.StdEncoding.EncodeToString(clientPEM) + "\n"
	if err := os.WriteFile(filepath.Join(kubeDir, "config"), []byte(kubeYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	p12Bytes := buildUnencryptedPKCS12(t, clientDER)
	if err := os.WriteFile(filepath.Join(certsDir, "bundle.p12"), p12Bytes, 0o600); err != nil {
		t.Fatal(err)
	}

	eng := scan.NewEngine(nil, nil)
	out, err := eng.Run(context.Background(), model.ScopeDeclaration{
		EstateName: "v201-discovery-test",
		Hosts: []model.HostScope{{
			ID:        "dev-pc",
			LocalRoot: root,
			ScanMode:  "targeted",
		}},
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	var sawKubeCA, sawKubeClient, sawP12 bool
	for _, c := range out.Components {
		for _, f := range c.Findings {
			if f.Evidence.Source == "kubeconfig" && f.Evidence.Details["kubeconfig_role"] == "cluster-ca" {
				sawKubeCA = true
			}
			if f.Evidence.Source == "kubeconfig" && f.Evidence.Details["kubeconfig_role"] == "client-cert" {
				sawKubeClient = true
			}
			if f.Evidence.Source == "pkcs12-bundle" && f.Class == model.ClassClassicalOnly {
				sawP12 = true
			}
		}
	}
	if !sawKubeCA || !sawKubeClient || !sawP12 {
		t.Fatalf("missing expected v2.0.1 discoveries: kubeCA=%t kubeClient=%t p12=%t", sawKubeCA, sawKubeClient, sawP12)
	}
}

func TestValidateScopeContainerValidation(t *testing.T) {
	if err := scan.ValidateScope(model.ScopeDeclaration{
		EstateName: "ctr-ok",
		Containers: []model.ContainerScope{{ID: "pg", Name: "g1-pedigree-pgvector"}},
	}); err != nil {
		t.Fatalf("expected valid container scope, got: %v", err)
	}
	if err := scan.ValidateScope(model.ScopeDeclaration{
		EstateName: "ctr-bad",
		Containers: []model.ContainerScope{{ID: "bad", Name: "foo;rm -rf /"}},
	}); err == nil {
		t.Fatal("expected shell metacharacters in container name to be rejected")
	}
}
