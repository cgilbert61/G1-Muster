package scan

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"golang.org/x/crypto/ssh"
)

// HostScanResult captures the findings and reachability of a single declared Linux/Windows host.
type HostScanResult struct {
	HostID            string
	Reachable         bool
	UnreachableErr    string
	OpenSSLHasMLKEM   bool
	OpenSSHHasHyb     bool
	ScanMode          string
	TargetedPaths     []string
	CertStoresScanned []string
	Findings          []model.Finding
}

func parseSinglePEMCert(blockBytes []byte) (*x509.Certificate, error) {
	p, _ := pem.Decode(blockBytes)
	if p == nil {
		return nil, errors.New("invalid PEM block")
	}
	return x509.ParseCertificate(p.Bytes)
}

// ScanHost inspects a declared host either via local filesystem (LocalRoot / targeted mode / OS cert store)
// or agentlessly over SSH using the operator's credentials.
func ScanHost(ctx context.Context, h model.HostScope, dialFn DialFunc) HostScanResult {
	if h.LocalRoot != "" || h.ScanMode == "targeted" || h.IncludeCertStore {
		return scanLocalHost(h)
	}
	return scanSSHHost(ctx, h, dialFn)
}

func scanLocalHost(h model.HostScope) HostScanResult {
	res := HostScanResult{HostID: h.ID}
	if h.LocalRoot != "" {
		if _, err := os.Stat(h.LocalRoot); err != nil {
			res.Reachable = false
			res.UnreachableErr = fmt.Sprintf("local_root %s unreachable: %v", h.LocalRoot, err)
			return res
		}
	}
	res.Reachable = true

	// 1. Probe stack capability (never inferred from version strings)
	res.OpenSSLHasMLKEM = probeLocalOpenSSLCapability(h.LocalRoot, h.OpenSSLCmd)
	res.OpenSSHHasHyb = probeLocalOpenSSHCapability(h.LocalRoot, h.SSHCmd)

	opensslCap := "classical-only (no ML-KEM in probed OpenSSL providers)"
	if res.OpenSSLHasMLKEM {
		opensslCap = "X25519MLKEM768 supported (probed OpenSSL 3.5+ capability)"
	}
	sshCap := "classical-only (no hybrid KEX in probed OpenSSH)"
	if res.OpenSSHHasHyb {
		sshCap = "mlkem768x25519-sha256 supported (probed OpenSSH capability)"
	}

	// 1b. Discover certificates, server configs, and signing keys using either
	// fast targeted known-locations mode or full recursive directory sweep.
	configPaths := h.ConfigPaths
	certPaths := h.CertPaths
	signingKeys := h.SigningKeys
	if len(configPaths) == 0 && len(certPaths) == 0 && len(signingKeys) == 0 {
		if h.ScanMode == "targeted" {
			res.ScanMode = "targeted"
			configPaths, certPaths, signingKeys, res.TargetedPaths = discoverTargetedDirs(h.LocalRoot, h.ExtraDirs, h.SkipDirs)
		} else if h.LocalRoot != "" {
			res.ScanMode = "full"
			configPaths, certPaths, signingKeys = discoverDeclaredLocalDir(h.LocalRoot, h.SkipDirs, h.OnlyDirs)
		}
	}

	// 2. Inspect declared config files (nginx, apache, haproxy, sshd_config, ssh_config, data-plane, and YAML/JSON/.properties TLS configs)
	for _, cfgPath := range configPaths {
		if isDataPlaneConfig(cfgPath) {
			res.Findings = append(res.Findings, parseDataPlaneConfig(h.ID, cfgPath, opensslCap, res.OpenSSLHasMLKEM)...)
			continue
		}
		if isRepoTLSConfigCandidate(cfgPath) {
			res.Findings = append(res.Findings, parseRepoTLSConfig(h.ID, cfgPath, opensslCap, res.OpenSSLHasMLKEM)...)
			continue
		}
		data, err := model.ReadFileConfined(cfgPath)
		if err != nil {
			continue
		}
		text := string(data)
		base := strings.ToLower(filepath.Base(cfgPath))
		switch {
		case strings.Contains(base, "sshd_config") || strings.Contains(base, "ssh_config"):
			hybrid, _ := HasHybridSSHKEX(text)
			class := model.ClassClassicalOnly
			if hybrid {
				class = model.ClassHybrid
			}
			res.Findings = append(res.Findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-cfg-%s", h.ID, sanitizeID(base)),
				ScopeID:       h.ID,
				ScopeType:     model.ScopeTypeHost,
				Target:        cfgPath,
				Category:      "sshd-config",
				Summary:       fmt.Sprintf("SSH config %s (hybrid_kex=%t)", base, hybrid),
				Class:         class,
				ExposureClass: model.ExposureHarvestableNow,
				Evidence: model.Evidence{
					Source:          "host-config",
					Configured:      extractLineContaining(text, "KexAlgorithms"),
					HybridOffered:   &hybrid,
					StackCapability: sshCap,
					Details: map[string]string{
						"openssh_hybrid_capable": fmt.Sprintf("%t", res.OpenSSHHasHyb),
					},
				},
			})
		case strings.Contains(base, "nginx") || strings.Contains(base, "apache") || strings.Contains(base, "httpd") || strings.Contains(base, "haproxy") || strings.HasSuffix(base, ".conf") || strings.HasSuffix(base, ".cfg"):
			hybrid, _ := HasHybridTLSKEX(text)
			class := model.ClassClassicalOnly
			if hybrid {
				class = model.ClassHybrid
			}
			res.Findings = append(res.Findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-cfg-%s", h.ID, sanitizeID(base)),
				ScopeID:       h.ID,
				ScopeType:     model.ScopeTypeHost,
				Target:        cfgPath,
				Category:      "tls-config",
				Summary:       fmt.Sprintf("TLS server config %s (hybrid_kex=%t)", base, hybrid),
				Class:         class,
				ExposureClass: model.ExposureHarvestableNow,
				Evidence: model.Evidence{
					Source:          "host-config",
					Configured:      extractLineContaining(text, "ssl_ecdh_curve", "SSLOpenSSLConfCmd", "curves"),
					HybridOffered:   &hybrid,
					StackCapability: opensslCap,
					Details: map[string]string{
						"openssl_mlkem_capable": fmt.Sprintf("%t", res.OpenSSLHasMLKEM),
						"server_stack":          detectServerStack(base, text),
					},
				},
			})
		}
	}

	// 3. Inspect PEM/DER certificates, kubeconfig embedded certs, and PKCS#12 (.p12/.pfx) bundles
	for _, certPath := range certPaths {
		ext := strings.ToLower(filepath.Ext(certPath))
		if isKubeconfigPath(certPath) {
			res.Findings = append(res.Findings, parseKubeconfigCerts(h.ID, certPath)...)
			continue
		}
		if ext == ".p12" || ext == ".pfx" {
			res.Findings = append(res.Findings, parsePKCS12Certs(h.ID, certPath)...)
			continue
		}
		if isJKSPath(certPath) {
			res.Findings = append(res.Findings, parseJKSCerts(h.ID, certPath)...)
			continue
		}
		raw, err := model.ReadFileConfined(certPath)
		if err != nil {
			continue
		}
		// Recognize NIST FIPS 203/204/205 (ML-DSA, SLH-DSA, ML-KEM) or IETF Composite certs/roots
		// directly from raw ASN.1 OIDs or PEM headers (even when Go's crypto/x509 cannot parse them).
		if det := DetectPQCFromBytes(raw); det.Matched && !strings.Contains(string(raw), "BEGIN CERTIFICATE") {
			expCls := model.ExposureClass("")
			if det.Class != model.ClassPQC {
				expCls = model.ExposureForgeLater
			}
			res.Findings = append(res.Findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-pqc-%s", h.ID, sanitizeID(filepath.Base(certPath))),
				ScopeID:       h.ID,
				ScopeType:     model.ScopeTypeHost,
				Target:        certPath,
				Category:      "certificate",
				Summary:       fmt.Sprintf("Post-quantum %s (%s) asset (%s)", det.Algorithm, det.Standard, filepath.Base(certPath)),
				Class:         det.Class,
				ExposureClass: expCls,
				Evidence: model.Evidence{
					Source:    "host-cert",
					Algorithm: det.Algorithm,
					KeyType:   det.Algorithm,
				},
			})
			continue
		}
		certs, err := parseCertFile(raw)
		if err != nil {
			// If Go's x509.ParseCertificate failed (e.g. OpenSSL 3.5 ML-DSA/SLH-DSA/Composite X.509 cert),
			// still classify it accurately using raw ASN.1 OID detection.
			if det := DetectPQCFromBytes(raw); det.Matched {
				expCls := model.ExposureClass("")
				if det.Class != model.ClassPQC {
					expCls = model.ExposureForgeLater
				}
				res.Findings = append(res.Findings, model.Finding{
					ID:            fmt.Sprintf("host-%s-pqc-cert-%s", h.ID, sanitizeID(filepath.Base(certPath))),
					ScopeID:       h.ID,
					ScopeType:     model.ScopeTypeHost,
					Target:        certPath,
					Category:      "certificate",
					Summary:       fmt.Sprintf("Host certificate %s (%s, %s)", filepath.Base(certPath), det.Algorithm, det.Standard),
					Class:         det.Class,
					ExposureClass: expCls,
					Evidence: model.Evidence{
						Source:    "host-cert",
						Algorithm: det.Algorithm,
						KeyType:   det.Algorithm,
					},
				})
			}
			continue
		}
		isPublicBundle := isPublicCABundlePath(certPath)
		prov := ""
		if isPublicBundle {
			prov = "public-ca-root-store"
		}
		_, hasSiblingMLDSA := model.StatConfined(filepath.Join(filepath.Dir(certPath), "root-mldsa65.pem"))
		isDualRooted := hasSiblingMLDSA == nil && !isPublicBundle
		for i, c := range certs {
			keyType, keySize := pubKeyInfo(c.PublicKey)
			certClass := model.ClassClassicalOnly
			alg := c.SignatureAlgorithm.String()
			summary := fmt.Sprintf("Host certificate %s (%s %d-bit, sig=%s)", c.Subject.CommonName, keyType, keySize, alg)
			if isDualRooted {
				certClass = model.ClassHybrid
				alg = alg + "+ML-DSA-65"
				summary = fmt.Sprintf("Host certificate %s (%s %d-bit, dual-rooted with ML-DSA-65)", c.Subject.CommonName, keyType, keySize)
			}
			res.Findings = append(res.Findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-cert-%s-%d", h.ID, sanitizeID(filepath.Base(certPath)), i),
				ScopeID:       h.ID,
				ScopeType:     model.ScopeTypeHost,
				Target:        certPath,
				Category:      "certificate",
				Summary:       summary,
				Class:         certClass,
				ExposureClass: model.ExposureForgeLater,
				Evidence: model.Evidence{
					Source:    "host-cert",
					Algorithm: alg,
					KeyType:   keyType,
					KeySize:   keySize,
					Issuer:    c.Issuer.CommonName,
					ExpiresAt: c.NotAfter.UTC().Format(time.RFC3339),
					PublicCA:  isPublicBundle,
					Provider:  prov,
				},
			})
		}
	}

	// 4. Inspect local signing keys (forge-later exposure unless paired with ML-DSA-65)
	for _, keyPath := range signingKeys {
		if _, err := os.Stat(keyPath); err != nil {
			continue
		}
		pairedPath := keyPath + ".mldsa65"
		_, hasPair := os.Stat(pairedPath)
		class := model.ClassClassicalOnly
		summary := fmt.Sprintf("Signing key %s has no paired ML-DSA-65 key", filepath.Base(keyPath))
		if hasPair == nil {
			class = model.ClassHybrid
			summary = fmt.Sprintf("Signing key %s is paired with ML-DSA-65 (%s)", filepath.Base(keyPath), filepath.Base(pairedPath))
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:            fmt.Sprintf("host-%s-key-%s", h.ID, sanitizeID(filepath.Base(keyPath))),
			ScopeID:       h.ID,
			ScopeType:     model.ScopeTypeHost,
			Target:        keyPath,
			Category:      "signing-key",
			Summary:       summary,
			Class:         class,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "host-key",
				Algorithm: "Ed25519",
				KeyType:   "Ed25519",
				KeySize:   256,
				Details: map[string]string{
					"mldsa65_paired": fmt.Sprintf("%t", hasPair == nil),
				},
			},
		})
	}

	// 5. Inspect native OS certificate stores (Windows CryptoAPI: CurrentUser\My, LocalMachine\My/Root/CA)
	if h.IncludeCertStore {
		storeFindings, stores := scanOSCertStores(h.ID)
		res.Findings = append(res.Findings, storeFindings...)
		res.CertStoresScanned = append(res.CertStoresScanned, stores...)
	}

	return res
}

func scanSSHHost(ctx context.Context, h model.HostScope, dialFn DialFunc) HostScanResult {
	res := HostScanResult{HostID: h.ID}
	if dialFn == nil {
		d := &net.Dialer{Timeout: 4 * time.Second}
		dialFn = d.DialContext
	}
	rawConn, err := dialFn(ctx, "tcp", h.Address)
	if err != nil {
		res.Reachable = false
		res.UnreachableErr = err.Error()
		return res
	}
	defer rawConn.Close()

	var authMethods []ssh.AuthMethod
	if h.SSHKeyPath != "" {
		if keyBytes, err := os.ReadFile(h.SSHKeyPath); err == nil {
			if signer, err := ssh.ParsePrivateKey(keyBytes); err == nil {
				authMethods = append(authMethods, ssh.PublicKeys(signer))
			}
		}
	}
	user := h.SSHUser
	if user == "" {
		user = "root"
	}
	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         4 * time.Second,
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, h.Address, sshCfg)
	if err != nil {
		res.Reachable = false
		res.UnreachableErr = fmt.Sprintf("SSH handshake/auth to %s failed: %v", h.Address, err)
		return res
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	res.Reachable = true

	runRemote := func(cmd string) string {
		sess, err := client.NewSession()
		if err != nil {
			return ""
		}
		defer sess.Close()
		out, _ := sess.CombinedOutput(cmd)
		return string(out)
	}

	unameOut := strings.TrimSpace(runRemote("uname -s 2>/dev/null || echo WINDOWS"))
	isRemoteWindows := strings.EqualFold(unameOut, "WINDOWS") || strings.Contains(strings.ToLower(unameOut), "not recognized")

	if isRemoteWindows {
		winFindings, winStores := collectRemoteWindowsFindings(h.ID, runRemote)
		res.Findings = append(res.Findings, winFindings...)
		res.CertStoresScanned = append(res.CertStoresScanned, winStores...)
		return res
	}

	opensslOut := runRemote("openssl list -kem-algorithms 2>/dev/null || true")
	sshOut := runRemote("ssh -Q kex 2>/dev/null || true")
	res.OpenSSLHasMLKEM = strings.Contains(opensslOut, "MLKEM") || strings.Contains(opensslOut, "ML-KEM")
	res.OpenSSHHasHyb = strings.Contains(sshOut, "mlkem768x25519") || strings.Contains(sshOut, "sntrup761x25519")

	opensslCap := "classical-only (no ML-KEM in probed OpenSSL providers)"
	if res.OpenSSLHasMLKEM {
		opensslCap = "X25519MLKEM768 supported (probed OpenSSL 3.5+ capability)"
	}
	sshCap := "classical-only (no hybrid KEX in probed OpenSSH)"
	if res.OpenSSHHasHyb {
		sshCap = "mlkem768x25519-sha256 supported (probed OpenSSH capability)"
	}

	sshdText := runRemote("cat /etc/ssh/sshd_config 2>/dev/null || true")
	if sshdText != "" {
		hybrid := strings.Contains(strings.ToLower(sshdText), "mlkem768x25519") || strings.Contains(strings.ToLower(sshdText), "sntrup761x25519")
		class := model.ClassClassicalOnly
		if hybrid {
			class = model.ClassHybrid
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:            fmt.Sprintf("host-%s-sshd", h.ID),
			ScopeID:       h.ID,
			ScopeType:     model.ScopeTypeHost,
			Target:        "/etc/ssh/sshd_config",
			Category:      "sshd-config",
			Summary:       fmt.Sprintf("Remote sshd_config on %s (hybrid_kex=%t)", h.ID, hybrid),
			Class:         class,
			ExposureClass: model.ExposureHarvestableNow,
			Evidence: model.Evidence{
				Source:          "host-config",
				Configured:      extractLineContaining(sshdText, "KexAlgorithms"),
				HybridOffered:   &hybrid,
				StackCapability: sshCap,
				Details: map[string]string{
					"openssh_hybrid_capable": fmt.Sprintf("%t", res.OpenSSHHasHyb),
					"transport":              "ssh-agentless",
				},
			},
		})
	}

	// Collect remote Linux TLS configs, certificates, and SSH signing keys over the same SSH channel
	res.Findings = append(res.Findings, collectRemoteLinuxFindings(h.ID, opensslCap, sshCap, res.OpenSSLHasMLKEM, res.OpenSSHHasHyb, runRemote)...)
	return res
}

func probeLocalOpenSSLCapability(localRoot, _ string) bool {
	// Fixture/probe marker takes precedence when scanning a mounted/simulated host root
	if localRoot != "" {
		if data, err := os.ReadFile(filepath.Join(filepath.Clean(localRoot), ".muster-cap", "openssl_kem.txt")); err == nil {
			return hasUncommentedMatch(string(data), "X25519MLKEM768", "ML-KEM")
		}
	}
	out, err := exec.Command("openssl", "list", "-kem-algorithms").CombinedOutput()
	if err != nil {
		return false
	}
	return hasUncommentedMatch(string(out), "X25519MLKEM768", "ML-KEM")
}

func probeLocalOpenSSHCapability(localRoot, _ string) bool {
	if localRoot != "" {
		if data, err := os.ReadFile(filepath.Join(filepath.Clean(localRoot), ".muster-cap", "ssh_kex.txt")); err == nil {
			return hasUncommentedMatch(string(data), "mlkem768x25519", "sntrup761x25519")
		}
	}
	out, err := exec.Command("ssh", "-Q", "kex").CombinedOutput()
	if err != nil {
		return false
	}
	return hasUncommentedMatch(string(out), "mlkem768x25519", "sntrup761x25519")
}

func hasUncommentedMatch(text string, needles ...string) bool {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, n := range needles {
			if strings.Contains(trimmed, n) {
				return true
			}
		}
	}
	return false
}

func extractLineContaining(text string, needles ...string) string {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, n := range needles {
			if strings.Contains(strings.ToLower(trimmed), strings.ToLower(n)) {
				return trimmed
			}
		}
	}
	return ""
}

func detectServerStack(base, text string) string {
	switch {
	case strings.Contains(base, "nginx") || strings.Contains(text, "ssl_ecdh_curve"):
		return "nginx"
	case strings.Contains(base, "apache") || strings.Contains(base, "httpd") || strings.Contains(text, "SSLOpenSSLConfCmd"):
		return "apache"
	case strings.Contains(base, "haproxy") || strings.Contains(text, "ssl-default-bind-ciphersuites"):
		return "haproxy"
	default:
		return "generic-tls"
	}
}

func sanitizeID(s string) string {
	r := strings.NewReplacer(".", "-", "/", "-", "\\", "-", " ", "-")
	return r.Replace(strings.ToLower(s))
}

// isPublicCABundlePath detects OS/tool-shipped public CA trust bundles (Git, Mozilla,
// Debian/RHEL ca-certificates) which are vendor-managed (providers-move), not operator-fixable.
func isPublicCABundlePath(path string) bool {
	p := strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
	base := filepath.Base(p)
	return strings.Contains(base, "ca-bundle") ||
		strings.Contains(base, "ca-certificates") ||
		strings.Contains(p, "/git/usr/ssl/") ||
		strings.Contains(p, "/etc/ssl/certs/") ||
		strings.Contains(p, "/etc/pki/ca-trust/") ||
		strings.Contains(p, "/usr/share/ca-certificates/")
}

// discoverDeclaredLocalDir walks only the operator-declared LocalRoot directory to locate
// certificates (.pem/.crt/.cer/.der), TLS/SSH server configs, and private signing keys.
// Only non-crypto VCS/trash/temp folders are skipped unconditionally; operator-chosen skipDirs
// and targeted onlyDirs filters are respected explicitly and attested in the coverage statement.
func discoverDeclaredLocalDir(root string, skipList, onlyList []string) (configs, certs, keys []string) {
	skipDirs := buildSkipDirSet(skipList)
	onlySet := map[string]bool{}
	for _, o := range onlyList {
		if v := strings.ToLower(strings.TrimSpace(o)); v != "" {
			onlySet[v] = true
			delete(skipDirs, v) // never skip a folder the operator explicitly asked to scan-only
		}
	}
	matchesOnly := func(fullPath string) bool {
		if len(onlySet) == 0 {
			return true
		}
		rel, err := filepath.Rel(root, fullPath)
		if err != nil {
			return false
		}
		for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
			if onlySet[strings.ToLower(seg)] {
				return true
			}
		}
		return false
	}

	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		if !matchesOnly(path) {
			return nil
		}
		classifyCryptoFile(path, d, func(kind, p string) {
			switch kind {
			case "config":
				configs = append(configs, p)
			case "cert":
				certs = append(certs, p)
			case "key":
				keys = append(keys, p)
			}
		})
		return nil
	})
	return configs, certs, keys
}
