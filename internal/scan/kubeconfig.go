package scan

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"gopkg.in/yaml.v3"
)

type kubeconfigDoc struct {
	Clusters []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			CertificateAuthorityData string `yaml:"certificate-authority-data"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			ClientCertificateData string `yaml:"client-certificate-data"`
		} `yaml:"user"`
	} `yaml:"users"`
}

func isKubeconfigPath(path string) bool {
	clean := strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
	base := filepath.Base(clean)
	return (base == "config" && strings.Contains(clean, "/.kube/")) ||
		strings.HasSuffix(base, ".kubeconfig") ||
		base == "kubeconfig"
}

// parseKubeconfigCerts extracts embedded base64 X.509 certificates from a YAML kubeconfig
// (certificate-authority-data and client-certificate-data) in read-only mode.
func parseKubeconfigCerts(hostID, path string) []model.Finding {
	safePath, sErr := model.CleanSafePath(path)
	if sErr != nil {
		return nil
	}
	root, rErr := os.OpenRoot(filepath.Dir(safePath))
	if rErr != nil {
		return nil
	}
	defer root.Close()
	raw, err := root.ReadFile(filepath.Base(safePath))
	if err != nil {
		return nil
	}
	var doc kubeconfigDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil
	}

	var findings []model.Finding
	seenThumb := make(map[string]bool)

	processB64 := func(role, entryName, b64 string) {
		trimmed := strings.TrimSpace(b64)
		if trimmed == "" {
			return
		}
		decoded, dErr := base64.StdEncoding.DecodeString(trimmed)
		if dErr != nil {
			return
		}
		certs, cErr := parseCertFile(decoded)
		if cErr != nil {
			return
		}
		for _, c := range certs {
			sum := sha256.Sum256(c.Raw)
			thumb := hex.EncodeToString(sum[:])
			if seenThumb[thumb] {
				continue
			}
			seenThumb[thumb] = true

			keyType, keySize := pubKeyInfo(c.PublicKey)
			subj := c.Subject.CommonName
			if subj == "" {
				subj = entryName
			}
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-kube-%s-%s", hostID, sanitizeID(role), thumb[:12]),
				ScopeID:       hostID,
				ScopeType:     model.ScopeTypeHost,
				Target:        fmt.Sprintf("%s#%s:%s", path, role, entryName),
				Category:      "certificate",
				Summary:       fmt.Sprintf("Kubeconfig %s cert %s (%s %d-bit, sig=%s)", role, subj, keyType, keySize, c.SignatureAlgorithm),
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureForgeLater,
				Evidence: model.Evidence{
					Source:    "kubeconfig",
					Algorithm: c.SignatureAlgorithm.String(),
					KeyType:   keyType,
					KeySize:   keySize,
					Issuer:    c.Issuer.CommonName,
					ExpiresAt: c.NotAfter.UTC().Format(time.RFC3339),
					Details: map[string]string{
						"kubeconfig_role":   role,
						"kubeconfig_entry":  entryName,
						"thumbprint_sha256": thumb,
					},
				},
			})
		}
	}

	for _, cl := range doc.Clusters {
		processB64("cluster-ca", cl.Name, cl.Cluster.CertificateAuthorityData)
	}
	for _, u := range doc.Users {
		processB64("client-cert", u.Name, u.User.ClientCertificateData)
	}
	return findings
}
