package scan

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// isDataPlaneConfig reports whether path is a supported backend data-plane config file:
// PostgreSQL (postgresql.conf), MySQL (my.cnf / mysqld.cnf), Redis (redis.conf), or HashiCorp Vault (vault.hcl).
func isDataPlaneConfig(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "postgresql.conf", "my.cnf", "mysqld.cnf", "redis.conf", "vault.hcl":
		return true
	default:
		return strings.HasSuffix(base, ".hcl") && strings.Contains(base, "vault")
	}
}

// parseDataPlaneConfig inspects a backend data-plane TLS configuration file using
// confined file reads (os.OpenRoot) and classifies classical-only TLS as harvestable-now
// and hybrid X25519MLKEM768 TLS as hybrid.
func parseDataPlaneConfig(scopeID, cfgPath, opensslCap string, opensslMLKEM bool) []model.Finding {
	raw, err := model.ReadFileConfined(cfgPath)
	if err != nil {
		return nil
	}
	text := string(raw)
	base := strings.ToLower(filepath.Base(cfgPath))

	var stack, configured string
	var tlsConfigured bool

	switch {
	case base == "postgresql.conf":
		stack = "postgresql"
		sslLine := extractLineContaining(text, "ssl =", "ssl=")
		cipherLine := extractLineContaining(text, "ssl_ciphers", "ssl_groups")
		certLine := extractLineContaining(text, "ssl_cert_file")
		if strings.Contains(strings.ToLower(sslLine), "off") && cipherLine == "" && certLine == "" {
			return nil
		}
		if sslLine != "" || cipherLine != "" || certLine != "" {
			tlsConfigured = true
			configured = joinNonEmpty("; ", sslLine, cipherLine, certLine)
		}

	case base == "my.cnf" || base == "mysqld.cnf":
		stack = "mysql"
		tlsLine := extractLineContaining(text, "tls_version", "tls-version")
		cipherLine := extractLineContaining(text, "ssl_cipher", "tls_ciphersuites", "ssl-cipher")
		certLine := extractLineContaining(text, "ssl_cert", "ssl-cert")
		if tlsLine != "" || cipherLine != "" || certLine != "" {
			tlsConfigured = true
			configured = joinNonEmpty("; ", tlsLine, cipherLine, certLine)
		}

	case base == "redis.conf":
		stack = "redis"
		portLine := extractLineContaining(text, "tls-port")
		protoLine := extractLineContaining(text, "tls-protocols")
		cipherLine := extractLineContaining(text, "tls-ciphersuites", "tls-ciphers")
		if portLine != "" || protoLine != "" || cipherLine != "" {
			tlsConfigured = true
			configured = joinNonEmpty("; ", portLine, protoLine, cipherLine)
		}

	case base == "vault.hcl" || (strings.HasSuffix(base, ".hcl") && strings.Contains(base, "vault")):
		stack = "vault"
		minVerLine := extractLineContaining(text, "tls_min_version")
		certLine := extractLineContaining(text, "tls_cert_file")
		cipherLine := extractLineContaining(text, "tls_cipher_suites", "tls_curves")
		if minVerLine != "" || certLine != "" || cipherLine != "" {
			tlsConfigured = true
			configured = joinNonEmpty("; ", minVerLine, certLine, cipherLine)
		}
	}

	if !tlsConfigured {
		return nil
	}

	hybrid, _ := HasHybridTLSKEX(text)
	class := model.ClassClassicalOnly
	if hybrid {
		class = model.ClassHybrid
	}

	return []model.Finding{{
		ID:            fmt.Sprintf("host-%s-dataplane-%s-%s", scopeID, stack, sanitizeID(base)),
		ScopeID:       scopeID,
		ScopeType:     model.ScopeTypeHost,
		Target:        cfgPath,
		Category:      "data-plane-tls",
		Summary:       fmt.Sprintf("%s data-plane TLS config %s (hybrid_kex=%t)", strings.ToUpper(stack), base, hybrid),
		Class:         class,
		ExposureClass: model.ExposureHarvestableNow,
		Evidence: model.Evidence{
			Source:          "host-config",
			Configured:      configured,
			HybridOffered:   &hybrid,
			StackCapability: opensslCap,
			Details: map[string]string{
				"server_stack":          stack,
				"openssl_mlkem_capable": fmt.Sprintf("%t", opensslMLKEM),
			},
		},
	}}
}

func joinNonEmpty(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, sep)
}
