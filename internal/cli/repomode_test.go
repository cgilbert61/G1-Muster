package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/posture"
)

func TestCLIRepoMode_PlantedFaultsAndCleanRepoAndUnsignedSARIF(t *testing.T) {
	repoDir := t.TempDir()
	outDir := t.TempDir()

	// 1. Plant classical signing key + legacy TLS YAML + Spring Boot .properties + nginx.conf
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyFile := filepath.Join(repoDir, "deploy.key")
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600)

	yamlFile := filepath.Join(repoDir, "ingress-tls.yaml")
	_ = os.WriteFile(yamlFile, []byte("tls:\n  minVersion: VersionTLS12\n"), 0o600)

	propsFile := filepath.Join(repoDir, "application.properties")
	_ = os.WriteFile(propsFile, []byte("server.ssl.enabled-protocols=TLSv1.2\n"), 0o600)

	nginxFile := filepath.Join(repoDir, "nginx.conf")
	_ = os.WriteFile(nginxFile, []byte("ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n"), 0o600)

	// Reject combining <dir> with --scope
	var oBad, eBad bytes.Buffer
	if code := Run([]string{"scan", repoDir, "--scope", "scope.json"}, &oBad, &eBad); code != 2 {
		t.Fatalf("expected exit 2 when combining <dir> and --scope, got %d", code)
	}

	// 2. Signed repo scan -> verify CoverageStatement attests repoDir + everything-outside
	postureOut := filepath.Join(outDir, "repo-posture.dsse.json")
	sarifOut := filepath.Join(outDir, "repo.sarif.json")
	keyOut := filepath.Join(outDir, "keys.json")
	var out1, err1 bytes.Buffer
	code := Run([]string{"scan", repoDir, "--key", keyOut, "--out", postureOut, "--sarif-out", sarifOut}, &out1, &err1)
	if code != 0 {
		t.Fatalf("repo scan failed (exit %d): %s", code, err1.String())
	}
	env, err := posture.LoadEnvelope(postureOut)
	if err != nil {
		t.Fatalf("load posture: %v", err)
	}
	p, _, err := posture.DecodePosture(env)
	if err != nil {
		t.Fatalf("decode posture: %v", err)
	}
	absRepo, _ := filepath.Abs(repoDir)
	repoSlash := filepath.ToSlash(absRepo)
	if len(p.Coverage.Scanned) == 0 || !strings.Contains(p.Coverage.Scanned[0], repoSlash) {
		t.Fatalf("expected CoverageStatement.Scanned to name repo dir %s, got %v", repoSlash, p.Coverage.Scanned)
	}
	if len(p.Coverage.NeverDeclared) == 0 || !strings.Contains(p.Coverage.NeverDeclared[0], "everything-outside:"+repoSlash) {
		t.Fatalf("expected CoverageStatement.NeverDeclared to attest everything-outside:%s, got %v", repoSlash, p.Coverage.NeverDeclared)
	}
	if p.ExposureCounts.HarvestableNow < 3 || p.Counts.ClassicalOnly < 4 {
		t.Fatalf("expected >=3 harvestable-now and >=4 classical-only findings, got exp=%+v counts=%+v", p.ExposureCounts, p.Counts)
	}

	// 3. Gate with --fail-on harvestable-now -> exit 3 (policy breach)
	var gOut, gErr bytes.Buffer
	if code := Run([]string{"gate", "--in", postureOut, "--fail-on", "harvestable-now"}, &gOut, &gErr); code != 3 {
		t.Fatalf("expected gate --fail-on harvestable-now exit 3, got %d (%s)", code, gOut.String())
	}
	// Gate with --fail-on none -> exit 0
	gOut.Reset()
	gErr.Reset()
	if code := Run([]string{"gate", "--in", postureOut, "--fail-on", "none"}, &gOut, &gErr); code != 0 {
		t.Fatalf("expected gate --fail-on none exit 0, got %d (%s)", code, gOut.String())
	}

	// 4. Unsigned SARIF-only mode -> emits SARIF, prints explicit notice, no signed posture file, and gate enforces on SARIF
	unsignedSarif := filepath.Join(outDir, "unsigned.sarif.json")
	var uOut, uErr bytes.Buffer
	code = Run([]string{"scan", repoDir, "--unsigned-sarif-only", "--sarif-out", unsignedSarif}, &uOut, &uErr)
	if code != 0 {
		t.Fatalf("unsigned sarif scan failed (exit %d): %s", code, uErr.String())
	}
	if !strings.Contains(uErr.String(), "no dual-signed posture record was produced") {
		t.Fatalf("expected explicit unsigned notice on stderr, got: %s", uErr.String())
	}
	if code := Run([]string{"gate", "--in", unsignedSarif, "--fail-on", "harvestable-now"}, &gOut, &gErr); code != 3 {
		t.Fatalf("expected gate on unsigned SARIF to exit 3, got %d", code)
	}

	// 5. Remove planted faults -> clean repo passes gate with exit 0
	_ = os.Remove(keyFile)
	_ = os.Remove(yamlFile)
	_ = os.Remove(propsFile)
	_ = os.Remove(nginxFile)

	cleanPosture := filepath.Join(outDir, "clean-posture.dsse.json")
	out1.Reset()
	err1.Reset()
	if code := Run([]string{"scan", repoDir, "--key", keyOut, "--out", cleanPosture}, &out1, &err1); code != 0 {
		t.Fatalf("clean repo scan failed: %d %s", code, err1.String())
	}
	gOut.Reset()
	gErr.Reset()
	if code := Run([]string{"gate", "--in", cleanPosture, "--fail-on", "classical-only"}, &gOut, &gErr); code != 0 {
		t.Fatalf("expected clean repo to pass gate --fail-on classical-only (exit 0), got %d (%s)", code, gOut.String())
	}
}
