//go:build !windows && !darwin

package scan

import "github.com/cgilbert61/G1-Muster/internal/model"

// scanOSCertStores is a no-op on Linux/other platforms where OS certificates
// reside as files under /etc/ssl, /etc/pki, etc.
func scanOSCertStores(hostID string) ([]model.Finding, []string) {
	return nil, nil
}
