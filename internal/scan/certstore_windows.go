//go:build windows

package scan

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

const (
	certStoreProvSystem          = 10
	certSystemStoreCurrentUser   = 0x00010000
	certSystemStoreLocalMachine  = 0x00020000
	certStoreReadOnlyFlag        = 0x00008000
)

type windowsStoreSpec struct {
	Label    string
	Location uint32
	Name     string
}

var defaultWindowsCertStores = []windowsStoreSpec{
	{Label: "CurrentUser/My", Location: certSystemStoreCurrentUser, Name: "MY"},
	{Label: "LocalMachine/My", Location: certSystemStoreLocalMachine, Name: "MY"},
	{Label: "LocalMachine/Root", Location: certSystemStoreLocalMachine, Name: "ROOT"},
	{Label: "LocalMachine/CA", Location: certSystemStoreLocalMachine, Name: "CA"},
}

// scanOSCertStores inspects the native Windows CryptoAPI certificate stores
// (read-only) and returns certificate findings plus the list of stores reached.
func scanOSCertStores(hostID string) ([]model.Finding, []string) {
	var findings []model.Finding
	var storesScanned []string

	for _, spec := range defaultWindowsCertStores {
		namePtr, err := syscall.UTF16PtrFromString(spec.Name)
		if err != nil {
			continue
		}
		store, err := syscall.CertOpenStore(
			certStoreProvSystem,
			0,
			0,
			spec.Location|certStoreReadOnlyFlag,
			uintptr(unsafe.Pointer(namePtr)),
		)
		if err != nil || store == 0 {
			continue
		}
		storesScanned = append(storesScanned, spec.Label)

		seenThumb := make(map[string]bool)
		var prev *syscall.CertContext
		for {
			ctx, err := syscall.CertEnumCertificatesInStore(store, prev)
			if err != nil || ctx == nil {
				break
			}
			prev = ctx
			if ctx.EncodedCert == nil || ctx.Length == 0 {
				continue
			}
			der := unsafe.Slice(ctx.EncodedCert, ctx.Length)
			c, pErr := x509.ParseCertificate(der)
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
			isPublicRoot := spec.Name == "ROOT" || spec.Name == "CA"
			prov := ""
			if isPublicRoot {
				prov = "public-ca-root-store"
			}
			certClass := model.ClassClassicalOnly
			expClass := model.ExposureForgeLater
			alg := c.SignatureAlgorithm.String()
			if det := DetectPQCFromDER(der); det.Matched {
				certClass = det.Class
				alg = det.Algorithm
				if det.Class == model.ClassPQC {
					expClass = ""
				}
			}
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-wincert-%s-%s", hostID, sanitizeID(spec.Label), thumb[:12]),
				ScopeID:       hostID,
				ScopeType:     model.ScopeTypeHost,
				Target:        fmt.Sprintf("certstore://%s/%s", spec.Label, subject),
				Category:      "certificate",
				Summary:       fmt.Sprintf("Windows Cert Store [%s] %s (%s %d-bit, sig=%s)", spec.Label, subject, keyType, keySize, alg),
				Class:         certClass,
				ExposureClass: expClass,
				Evidence: model.Evidence{
					Source:    "windows-cert-store",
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
		_ = syscall.CertCloseStore(store, 0)
	}
	return findings, storesScanned
}
