package cloud_test

import (
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestValidateProviderURLBlocksSSRF(t *testing.T) {
	allowed := [][2]string{
		{"aws", "https://kms.us-east-1.amazonaws.com/"},
		{"aws", "http://127.0.0.1:4566/"},
		{"azure", "https://management.azure.com/subscriptions/123"},
		{"gcp", "https://cloudkms.googleapis.com/v1/projects/p"},
		{"gcp", "https://compute.googleapis.com/compute/v1/projects/p"},
		{"gcp", "https://storage.googleapis.com/storage/v1/b/bkt"},
	}
	for _, tc := range allowed {
		if _, err := cloud.ValidateProviderURL(tc[0], tc[1]); err != nil {
			t.Errorf("expected allowed %s URL %s, got error: %v", tc[0], tc[1], err)
		}
	}

	blocked := [][2]string{
		{"aws", "http://169.254.169.254/latest/meta-data/"},
		{"aws", "https://evil.example.com/"},
		{"aws", "http://kms.us-east-1.amazonaws.com/"},
		{"azure", "https://evil.example.com/"},
		{"gcp", "http://metadata.google.internal/computeMetadata/v1/"},
		{"aws", "https://user:pass@kms.us-east-1.amazonaws.com/"},
	}
	for _, tc := range blocked {
		if _, err := cloud.ValidateProviderURL(tc[0], tc[1]); err == nil {
			t.Errorf("expected SSRF URL %s for %s to be rejected", tc[1], tc[0])
		}
	}
}

func TestCleanSafePathBlocksTraversal(t *testing.T) {
	if _, err := model.CleanSafePath("../../etc/passwd"); err == nil {
		t.Fatal("expected parent directory traversal to be rejected")
	}
	if _, err := model.CleanSafePath("foo\x00bar"); err == nil {
		t.Fatal("expected NUL byte in path to be rejected")
	}
	if _, err := model.EnsureWithinRoots("/etc/passwd", []string{"/demo-estate"}); err == nil {
		t.Fatal("expected out-of-root path to be rejected")
	}
}
