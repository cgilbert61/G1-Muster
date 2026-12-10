//go:build darwin

package scan

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os/exec"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

type darwinKeychainSpec struct {
	Label string
	Args  []string
}

var defaultDarwinKeychains = []darwinKeychainSpec{
	{Label: "macOS/SystemRoots", Args: []string{"find-certificate", "-a", "-p", "/System/Library/Keychains/SystemRootCertificates.keychain"}},
	{Label: "macOS/System", Args: []string{"find-certificate", "-a", "-p", "/Library/Keychains/System.keychain"}},
	{Label: "macOS/Login", Args: []string{"find-certificate", "-a", "-p"}},
}

// scanOSCertStores inspects native macOS Keychain certificate stores (read-only)
// via the system `security` CLI and returns deduplicated certificate findings.
func scanOSCertStores(hostID string) ([]model.Finding, []string) {
	var findings []model.Finding
	var storesScanned []string

	for _, spec := range defaultDarwinKeychains {
		out, err := exec.Command("/usr/bin/security", spec.Args...).Output()
		if err != nil || len(out) == 0 {
			continue
		}
		storesScanned = append(storesScanned, spec.Label)
		seenThumb := make(map[string]bool)
		rest := out
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			c, pErr := x509.ParseCertificate(block.Bytes)
			if pErr != nil {
				continue
			}
			sum := sha256.Sum256(c.Raw)
			thumb := hex.EncodeToString(sum[:])
			if seenThumb[thumb] {
				continue
			}
			seenThumb[thumb] = true

			subject := c.Subject.CommonName
			if subject == "" && len(c.Subject.Organization) > 0 {
				subject = c.Subject.Organization[0]
			}
			if subject == "" {
				subject = thumb[:12]
			}
			keyType, keySize := pubKeyInfo(c.PublicKey)
			isPublicRoot := spec.Label == "macOS/SystemRoots"
			prov := ""
			if isPublicRoot {
				prov = "public-ca-root-store"
			}
			certClass := model.ClassClassicalOnly
			expClass := model.ExposureForgeLater
			alg := c.SignatureAlgorithm.String()
			if det := DetectPQCFromDER(block.Bytes); det.Matched {
				certClass = det.Class
				alg = det.Algorithm
				if det.Class == model.ClassPQC {
					expClass = ""
				}
			}
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-mac-%s-%s", hostID, sanitizeID(spec.Label), thumb[:12]),
				ScopeID:       hostID,
				ScopeType:     model.ScopeTypeHost,
				Target:        fmt.Sprintf("keychain://%s/%s", spec.Label, subject),
				Category:      "certificate",
				Summary:       fmt.Sprintf("macOS Keychain [%s] %s (%s %d-bit, sig=%s)", spec.Label, subject, keyType, keySize, alg),
				Class:         certClass,
				ExposureClass: expClass,
				Evidence: model.Evidence{
					Source:    "macos-keychain",
					Algorithm: alg,
					KeyType:   keyType,
					KeySize:   keySize,
					Issuer:    c.Issuer.CommonName,
					ExpiresAt: c.NotAfter.UTC().Format(time.RFC3339),
					PublicCA:  isPublicRoot,
					Provider:  prov,
					Details: map[string]string{
						"store":             spec.Label,
						"thumbprint_sha256": thumb,
					},
				},
			})
		}
	}
	return findings, storesScanned
}
