package scan

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

const jksMagic uint32 = 0xFEEDFEED

func isJKSPath(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(base))
	return ext == ".jks" || base == "cacerts"
}

func isJavaCacertsPath(path string) bool {
	clean := strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
	base := filepath.Base(clean)
	return base == "cacerts" || strings.Contains(clean, "/lib/security/cacerts")
}

// parseJKSCerts reads a Java Keystore (.jks / cacerts) via os.OpenRoot confinement
// without requiring a keystore password. Parses TrustedCertEntry (tag 2) X.509 certificates,
// tags cacerts as PublicCA/public-ca-root-store, and honestly records password-protected
// PrivateKeyEntry (tag 1) items as unknown (never guessed).
func parseJKSCerts(hostID, path string) []model.Finding {
	raw, err := model.ReadFileConfined(path)
	if err != nil || len(raw) < 12 {
		return nil
	}
	r := bytes.NewReader(raw)
	var magic, version, count uint32
	if binary.Read(r, binary.BigEndian, &magic) != nil || magic != jksMagic {
		return nil
	}
	if binary.Read(r, binary.BigEndian, &version) != nil || (version != 1 && version != 2) {
		return nil
	}
	if binary.Read(r, binary.BigEndian, &count) != nil || count > 10000 {
		return nil
	}

	isCacerts := isJavaCacertsPath(path)
	prov := ""
	if isCacerts {
		prov = "public-ca-root-store"
	}

	var findings []model.Finding
	seenThumb := map[string]bool{}

	readUTF := func() (string, error) {
		var n uint16
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return "", err
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	}

	readCert := func() (*x509.Certificate, error) {
		if version == 2 {
			if _, err := readUTF(); err != nil {
				return nil, err
			}
		}
		var certLen int32
		if err := binary.Read(r, binary.BigEndian, &certLen); err != nil {
			return nil, err
		}
		if certLen <= 0 || certLen > 2*1024*1024 {
			return nil, fmt.Errorf("invalid JKS cert length %d", certLen)
		}
		der := make([]byte, certLen)
		if _, err := io.ReadFull(r, der); err != nil {
			return nil, err
		}
		return x509.ParseCertificate(der)
	}

	for i := uint32(0); i < count; i++ {
		var tag uint32
		if err := binary.Read(r, binary.BigEndian, &tag); err != nil {
			break
		}
		alias, err := readUTF()
		if err != nil {
			break
		}
		var ts int64
		if err := binary.Read(r, binary.BigEndian, &ts); err != nil {
			break
		}

		switch tag {
		case 1: // PrivateKeyEntry (encrypted private key + unencrypted cert chain)
			var keyLen int32
			if err := binary.Read(r, binary.BigEndian, &keyLen); err != nil || keyLen < 0 || keyLen > 2*1024*1024 {
				return findings
			}
			if _, err := r.Seek(int64(keyLen), io.SeekCurrent); err != nil {
				return findings
			}
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-jks-priv-%s-%d", hostID, sanitizeID(alias), i),
				ScopeID:       hostID,
				ScopeType:     model.ScopeTypeHost,
				Target:        fmt.Sprintf("%s#%s", path, alias),
				Category:      "signing-key",
				Summary:       fmt.Sprintf("Password-protected JKS private key entry %q requires passphrase for offline inspection", alias),
				Class:         model.ClassUnknown,
				ExposureClass: model.ExposureForgeLater,
				Evidence: model.Evidence{
					Source:   "java-keystore",
					Observed: "encrypted-jks-private-key-passphrase-required",
					Details:  map[string]string{"jks_alias": alias},
				},
			})
			var chainLen uint32
			if err := binary.Read(r, binary.BigEndian, &chainLen); err != nil || chainLen > 64 {
				return findings
			}
			for j := uint32(0); j < chainLen; j++ {
				if _, err := readCert(); err != nil {
					return findings
				}
			}

		case 2: // TrustedCertEntry (unencrypted X.509 certificate)
			c, cErr := readCert()
			if cErr != nil {
				continue
			}
			sum := sha256.Sum256(c.Raw)
			thumb := hex.EncodeToString(sum[:])
			if seenThumb[thumb] {
				continue
			}
			seenThumb[thumb] = true
			keyType, keySize := pubKeyInfo(c.PublicKey)
			subj := c.Subject.CommonName
			if subj == "" {
				subj = alias
			}
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-jks-%s", hostID, thumb[:12]),
				ScopeID:       hostID,
				ScopeType:     model.ScopeTypeHost,
				Target:        fmt.Sprintf("%s#%s", path, alias),
				Category:      "certificate",
				Summary:       fmt.Sprintf("Java Keystore [%s] cert %s (%s %d-bit, sig=%s)", filepath.Base(path), subj, keyType, keySize, c.SignatureAlgorithm),
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureForgeLater,
				Evidence: model.Evidence{
					Source:    "java-keystore",
					Algorithm: c.SignatureAlgorithm.String(),
					KeyType:   keyType,
					KeySize:   keySize,
					Issuer:    c.Issuer.CommonName,
					ExpiresAt: c.NotAfter.UTC().Format(time.RFC3339),
					PublicCA:  isCacerts,
					Provider:  prov,
					Details: map[string]string{
						"jks_alias":         alias,
						"thumbprint_sha256": thumb,
					},
				},
			})

		default:
			return findings
		}
	}

	return findings
}
