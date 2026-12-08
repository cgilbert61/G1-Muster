package cloud

import (
	"fmt"
	"net/url"
	"strings"
)

// ValidateProviderURL enforces an allowlist of official cloud API hosts (HTTPS only)
// plus loopback addresses (127.0.0.1, localhost, ::1) for local emulators/tests.
// Prevents SSRF when cloud scopes originate from HTTP/API requests.
func ValidateProviderURL(provider, rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", fmt.Errorf("invalid %s URL: %w", provider, err)
	}
	if u.User != nil {
		return "", fmt.Errorf("userinfo not permitted in %s URL", provider)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("missing host in %s URL", provider)
	}

	// Allow loopback only for local fixtures/emulators
	if host == "127.0.0.1" || host == "localhost" || host == "::1" {
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", fmt.Errorf("unsupported scheme %q for loopback %s URL", u.Scheme, provider)
		}
		return u.String(), nil
	}

	if u.Scheme != "https" {
		return "", fmt.Errorf("%s API URL must use https (got %q)", provider, u.Scheme)
	}

	switch strings.ToLower(provider) {
	case "aws":
		if !strings.HasSuffix(host, ".amazonaws.com") {
			return "", fmt.Errorf("disallowed AWS API host %q (must end with .amazonaws.com)", host)
		}
	case "azure":
		if host != "management.azure.com" && !strings.HasSuffix(host, ".management.azure.com") && !strings.HasSuffix(host, ".vault.azure.net") {
			return "", fmt.Errorf("disallowed Azure API host %q", host)
		}
	case "gcp":
		if host != "cloudkms.googleapis.com" && host != "compute.googleapis.com" && host != "storage.googleapis.com" {
			return "", fmt.Errorf("disallowed GCP API host %q", host)
		}
	default:
		return "", fmt.Errorf("unsupported cloud provider %q", provider)
	}

	return u.String(), nil
}
