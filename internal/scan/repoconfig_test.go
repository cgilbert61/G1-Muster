package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestParseRepoTLSConfigs_YAML_JSON_Properties(t *testing.T) {
	dir := t.TempDir()

	// 1. Spring Boot application.properties (classical-only)
	propsPath := filepath.Join(dir, "application.properties")
	propsContent := "server.port=8443\nserver.ssl.enabled-protocols=TLSv1.2\nserver.ssl.ciphers=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n"
	if err := os.WriteFile(propsPath, []byte(propsContent), 0o600); err != nil {
		t.Fatalf("write properties: %v", err)
	}
	fProps := parseRepoTLSConfig("repo", propsPath, "classical-only", false)
	if len(fProps) != 1 || fProps[0].Class != model.ClassClassicalOnly || fProps[0].ExposureClass != model.ExposureHarvestableNow {
		t.Fatalf("expected 1 classical-only harvestable-now finding from properties, got %+v", fProps)
	}

	// 2. Traefik / K8s YAML (classical-only)
	yamlPath := filepath.Join(dir, "tls-options.yaml")
	yamlContent := "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      cipherSuites:\n        - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	fYAML := parseRepoTLSConfig("repo", yamlPath, "classical-only", false)
	if len(fYAML) != 1 || fYAML[0].Class != model.ClassClassicalOnly || fYAML[0].ExposureClass != model.ExposureHarvestableNow {
		t.Fatalf("expected 1 classical-only harvestable-now finding from yaml, got %+v", fYAML)
	}

	// 3. Envoy / JSON config with hybrid X25519MLKEM768 -> hybrid
	jsonPath := filepath.Join(dir, "envoy-tls.json")
	jsonContent := `{"tls_min_version": "TLSv1.3", "ecdh_curves": ["X25519MLKEM768", "X25519"]}`
	if err := os.WriteFile(jsonPath, []byte(jsonContent), 0o600); err != nil {
		t.Fatalf("write json: %v", err)
	}
	fJSON := parseRepoTLSConfig("repo", jsonPath, "X25519MLKEM768", true)
	if len(fJSON) != 1 || fJSON[0].Class != model.ClassHybrid || fJSON[0].ExposureClass != model.ExposureHarvestableNow {
		t.Fatalf("expected 1 hybrid finding from json, got %+v", fJSON)
	}

	// 4. Non-TLS YAML & application source code MUST NOT produce findings
	nonTLS := filepath.Join(dir, "config.yaml")
	_ = os.WriteFile(nonTLS, []byte("app:\n  name: demo\n  port: 8080\n"), 0o600)
	if got := parseRepoTLSConfig("repo", nonTLS, "", false); len(got) != 0 {
		t.Fatalf("expected 0 findings for non-TLS YAML, got %+v", got)
	}
	goSrc := filepath.Join(dir, "main.go")
	_ = os.WriteFile(goSrc, []byte("package main\n// rsa.GenerateKey(rand.Reader, 2048)\n"), 0o600)
	if isRepoTLSConfigCandidate(goSrc) {
		t.Fatalf("application source file main.go must not be a repo TLS config candidate")
	}
}
