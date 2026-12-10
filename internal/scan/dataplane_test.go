package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestParseDataPlaneConfigs_ClassicalAndHybrid(t *testing.T) {
	dir := t.TempDir()

	files := map[string]struct {
		content   string
		wantClass model.CryptoClass
		wantStack string
	}{
		"postgresql.conf": {
			content:   "ssl = on\nssl_ciphers = 'HIGH:MEDIUM:+3DES:!aNULL'\nssl_cert_file = '/etc/ssl/pg.crt'\n",
			wantClass: model.ClassClassicalOnly,
			wantStack: "postgresql",
		},
		"my.cnf": {
			content:   "[mysqld]\ntls_version = TLSv1.3\nssl_cipher = ECDHE-RSA-AES256-GCM-SHA384\n",
			wantClass: model.ClassClassicalOnly,
			wantStack: "mysql",
		},
		"redis.conf": {
			content:   "tls-port 6379\ntls-protocols \"TLSv1.3\"\ntls-ciphersuites TLS_AES_256_GCM_SHA384\n# hybrid group\ntls-curves X25519MLKEM768:X25519\n",
			wantClass: model.ClassHybrid,
			wantStack: "redis",
		},
		"vault.hcl": {
			content:   "listener \"tcp\" {\n  tls_min_version = \"tls13\"\n  tls_cert_file = \"/etc/vault.d/vault.crt\"\n}\n",
			wantClass: model.ClassClassicalOnly,
			wantStack: "vault",
		},
	}

	for name, tc := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if !isDataPlaneConfig(p) {
			t.Fatalf("expected isDataPlaneConfig(%s) == true", name)
		}
		findings := parseDataPlaneConfig("db-01", p, "classical-only", false)
		if len(findings) != 1 {
			t.Fatalf("%s: expected 1 finding, got %d", name, len(findings))
		}
		f := findings[0]
		if f.Class != tc.wantClass {
			t.Fatalf("%s: expected class %s, got %s", name, tc.wantClass, f.Class)
		}
		if f.ExposureClass != model.ExposureHarvestableNow {
			t.Fatalf("%s: expected exposure harvestable-now, got %s", name, f.ExposureClass)
		}
		if f.Evidence.Details["server_stack"] != tc.wantStack {
			t.Fatalf("%s: expected stack %s, got %s", name, tc.wantStack, f.Evidence.Details["server_stack"])
		}
	}

	// Verify full host scan discovers all 4 data-plane configs automatically
	hRes := scanLocalHost(model.HostScope{
		ID:        "db-01",
		LocalRoot: dir,
		ScanMode:  "targeted",
	})
	if len(hRes.Findings) != 4 {
		t.Fatalf("expected targeted host scan to find 4 data-plane configs, got %d", len(hRes.Findings))
	}
}
