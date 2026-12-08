package scan

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

var (
	oidPKCS7Data         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS12CertBag     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidPKCS12X509CertBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
)

type pkcs12PFX struct {
	Version  int
	AuthSafe pkcs12ContentInfo
}

type pkcs12ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type pkcs12SafeBag struct {
	BagID    asn1.ObjectIdentifier
	BagValue asn1.RawValue `asn1:"explicit,tag:0"`
}

type pkcs12CertBag struct {
	CertID    asn1.ObjectIdentifier
	CertValue []byte `asn1:"explicit,tag:0"`
}

// parsePKCS12Certs inspects a PKCS#12 (.p12/.pfx) bundle using Go stdlib ASN.1.
// Unencrypted/passwordless X.509 certificate bags are parsed into standard certificate findings;
// password-protected bundles are honestly classified as unknown (never guessed).
func parsePKCS12Certs(hostID, path string) []model.Finding {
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
	if err != nil || len(raw) == 0 {
		return nil
	}

	certs := extractUnencryptedPKCS12Certs(raw)
	if len(certs) == 0 {
		// Valid .p12/.pfx file that is encrypted or requires a password -> classify unknown honestly
		var pfx pkcs12PFX
		if _, uErr := asn1.Unmarshal(raw, &pfx); uErr != nil || pfx.Version != 3 {
			return nil
		}
		return []model.Finding{{
			ID:            fmt.Sprintf("host-%s-p12-%s-enc", hostID, sanitizeID(filepath.Base(path))),
			ScopeID:       hostID,
			ScopeType:     model.ScopeTypeHost,
			Target:        path,
			Category:      "certificate",
			Summary:       fmt.Sprintf("Encrypted PKCS#12 bundle %s requires passphrase for offline certificate inspection", filepath.Base(path)),
			Class:         model.ClassUnknown,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:   "pkcs12-bundle",
				Observed: "encrypted-pkcs12-passphrase-required",
			},
		}}
	}

	var findings []model.Finding
	seenThumb := make(map[string]bool)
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
			subj = filepath.Base(path)
		}
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("host-%s-p12-%s", hostID, thumb[:12]),
			ScopeID:       hostID,
			ScopeType:     model.ScopeTypeHost,
			Target:        path,
			Category:      "certificate",
			Summary:       fmt.Sprintf("PKCS#12 bundle certificate %s (%s %d-bit, sig=%s)", subj, keyType, keySize, c.SignatureAlgorithm),
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "pkcs12-bundle",
				Algorithm: c.SignatureAlgorithm.String(),
				KeyType:   keyType,
				KeySize:   keySize,
				Issuer:    c.Issuer.CommonName,
				ExpiresAt: c.NotAfter.UTC().Format(time.RFC3339),
				Details: map[string]string{
					"thumbprint_sha256": thumb,
				},
			},
		})
	}
	return findings
}

func extractUnencryptedPKCS12Certs(raw []byte) []*x509.Certificate {
	var pfx pkcs12PFX
	if _, err := asn1.Unmarshal(raw, &pfx); err != nil || !pfx.AuthSafe.ContentType.Equal(oidPKCS7Data) {
		return nil
	}
	var authSafeBytes []byte
	if _, err := asn1.Unmarshal(pfx.AuthSafe.Content.Bytes, &authSafeBytes); err != nil {
		return nil
	}
	var contentInfos []pkcs12ContentInfo
	if _, err := asn1.Unmarshal(authSafeBytes, &contentInfos); err != nil {
		return nil
	}
	var out []*x509.Certificate
	for _, ci := range contentInfos {
		if !ci.ContentType.Equal(oidPKCS7Data) {
			continue
		}
		var safeContentsBytes []byte
		if _, err := asn1.Unmarshal(ci.Content.Bytes, &safeContentsBytes); err != nil {
			continue
		}
		var bags []pkcs12SafeBag
		if _, err := asn1.Unmarshal(safeContentsBytes, &bags); err != nil {
			continue
		}
		for _, bag := range bags {
			if !bag.BagID.Equal(oidPKCS12CertBag) {
				continue
			}
			var cb pkcs12CertBag
			if _, err := asn1.Unmarshal(bag.BagValue.Bytes, &cb); err != nil {
				continue
			}
			if !cb.CertID.Equal(oidPKCS12X509CertBag) {
				continue
			}
			if cert, err := x509.ParseCertificate(cb.CertValue); err == nil {
				out = append(out, cert)
			}
		}
	}
	return out
}
