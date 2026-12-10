package scan

import (
	"strings"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestParseRemoteWinCertJSONAndVendorClassification(t *testing.T) {
	sample := `[
		{"Store":"LocalMachine/My","Subject":"CN=app-server-01","Issuer":"CN=Internal CA","SigAlg":"sha256RSA","KeyType":"RSA","KeySize":2048,"NotAfter":"2027-01-01T00:00:00Z","Thumbprint":"AABBCCDD11223344"},
		{"Store":"LocalMachine/Root","Subject":"CN=DigiCert Global Root G2","Issuer":"CN=DigiCert Global Root G2","SigAlg":"sha256RSA","KeyType":"RSA","KeySize":2048,"NotAfter":"2038-01-15T00:00:00Z","Thumbprint":"9988776655443322"}
	]`
	findings, stores := parseRemoteWinCertJSON("win-srv-01", sample)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if len(stores) != 2 {
		t.Fatalf("expected 2 stores, got %v", stores)
	}
	var sawMy, sawRoot bool
	for _, f := range findings {
		if strings.Contains(f.Target, "LocalMachine/My") {
			sawMy = true
			if f.Evidence.PublicCA {
				t.Fatal("LocalMachine/My leaf cert should NOT be marked PublicCA")
			}
		}
		if strings.Contains(f.Target, "LocalMachine/Root") {
			sawRoot = true
			if !f.Evidence.PublicCA || f.Evidence.Provider != "public-ca-root-store" {
				t.Fatalf("LocalMachine/Root should be marked PublicCA/public-ca-root-store: %+v", f.Evidence)
			}
		}
	}
	if !sawMy || !sawRoot {
		t.Fatalf("expected both My (%t) and Root (%t) findings", sawMy, sawRoot)
	}
}

func TestCollectRemoteLinuxFindingsMockRunner(t *testing.T) {
	mockRun := func(cmd string) string {
		switch {
		case strings.Contains(cmd, "/etc/nginx/nginx.conf") && strings.HasPrefix(cmd, "for p"):
			return "/etc/nginx/nginx.conf\n"
		case strings.Contains(cmd, "cat \"/etc/nginx/nginx.conf\""):
			return "ssl_ecdh_curve X25519MLKEM768:X25519;\n"
		case strings.HasPrefix(cmd, "for k in /etc/ssh/ssh_host_"):
			return "SINGLE|/etc/ssh/ssh_host_ed25519_key\nPAIRED|/root/.ssh/id_ed25519\n"
		default:
			return ""
		}
	}

	findings := collectRemoteLinuxFindings("linux-01", "X25519MLKEM768 supported", "mlkem768x25519 supported", true, true, mockRun)
	if len(findings) != 3 {
		t.Fatalf("expected 3 remote Linux findings (1 nginx + 2 keys), got %d", len(findings))
	}
	var sawHybridNginx, sawSingleKey, sawPairedKey bool
	for _, f := range findings {
		if f.Category == "tls-config" && f.Class == model.ClassHybrid {
			sawHybridNginx = true
		}
		if f.Category == "signing-key" && f.Class == model.ClassClassicalOnly {
			sawSingleKey = true
		}
		if f.Category == "signing-key" && f.Class == model.ClassHybrid {
			sawPairedKey = true
		}
	}
	if !sawHybridNginx || !sawSingleKey || !sawPairedKey {
		t.Fatalf("unexpected remote Linux classifications: nginx=%t single=%t paired=%t", sawHybridNginx, sawSingleKey, sawPairedKey)
	}
}
