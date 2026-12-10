package scan_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func buildTestJKS(t *testing.T, certDER []byte, includePrivKey bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	writeUTF := func(s string) {
		_ = binary.Write(&buf, binary.BigEndian, uint16(len(s)))
		buf.WriteString(s)
	}
	count := uint32(1)
	if includePrivKey {
		count = 2
	}
	_ = binary.Write(&buf, binary.BigEndian, uint32(0xFEEDFEED))
	_ = binary.Write(&buf, binary.BigEndian, uint32(2))
	_ = binary.Write(&buf, binary.BigEndian, count)

	// Entry 1: TrustedCertEntry (tag 2)
	_ = binary.Write(&buf, binary.BigEndian, uint32(2))
	writeUTF("trusted-root-alias")
	_ = binary.Write(&buf, binary.BigEndian, int64(1700000000000))
	writeUTF("X.509")
	_ = binary.Write(&buf, binary.BigEndian, int32(len(certDER)))
	buf.Write(certDER)

	if includePrivKey {
		// Entry 2: Password-protected PrivateKeyEntry (tag 1)
		_ = binary.Write(&buf, binary.BigEndian, uint32(1))
		writeUTF("app-signing-key")
		_ = binary.Write(&buf, binary.BigEndian, int64(1700000000000))
		encKey := []byte("encrypted-private-key-blob")
		_ = binary.Write(&buf, binary.BigEndian, int32(len(encKey)))
		buf.Write(encKey)
		_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // empty chain
	}
	return buf.Bytes()
}

func TestJavaKeystoreDiscoveryCacertsAndPrivateKey(t *testing.T) {
	root := t.TempDir()
	certsDir := filepath.Join(root, "certs")
	_ = os.MkdirAll(certsDir, 0o755)

	certDER, _ := generateTestCertDER(t, "java-demo-root")
	jksBytes := buildTestJKS(t, certDER, true)
	cacertsBytes := buildTestJKS(t, certDER, false)

	if err := os.WriteFile(filepath.Join(certsDir, "app.jks"), jksBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "cacerts"), cacertsBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	eng := scan.NewEngine(nil, nil)
	out, err := eng.Run(context.Background(), model.ScopeDeclaration{
		EstateName: "jks-test",
		Hosts: []model.HostScope{{
			ID:        "java-host",
			LocalRoot: root,
			ScanMode:  "targeted",
		}},
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	var sawAppCert, sawPrivUnknown, sawCacertsPublic bool
	for _, c := range out.Components {
		for _, f := range c.Findings {
			if f.Evidence.Source != "java-keystore" {
				continue
			}
			if f.Category == "signing-key" && f.Class == model.ClassUnknown {
				sawPrivUnknown = true
			}
			if f.Category == "certificate" && f.Evidence.PublicCA && f.Evidence.Provider == "public-ca-root-store" {
				sawCacertsPublic = true
			}
			if f.Category == "certificate" && !f.Evidence.PublicCA && f.Class == model.ClassClassicalOnly {
				sawAppCert = true
			}
		}
	}
	if !sawAppCert || !sawPrivUnknown || !sawCacertsPublic {
		t.Fatalf("expected JKS discoveries: appCert=%t privUnknown=%t cacertsPublic=%t", sawAppCert, sawPrivUnknown, sawCacertsPublic)
	}
}
