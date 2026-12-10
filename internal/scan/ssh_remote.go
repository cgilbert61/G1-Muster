package scan

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// remoteWinCertRecord matches the read-only PowerShell JSON output from Windows Server OpenSSH.
type remoteWinCertRecord struct {
	Store       string `json:"Store"`
	Subject     string `json:"Subject"`
	Issuer      string `json:"Issuer"`
	SigAlg      string `json:"SigAlg"`
	KeyType     string `json:"KeyType"`
	KeySize     int    `json:"KeySize"`
	NotAfter    string `json:"NotAfter"`
	Thumbprint  string `json:"Thumbprint"`
}

// collectRemoteLinuxFindings inspects TLS server configs, certificates, and SSH signing keys
// on a remote Linux host using the caller-provided runRemote SSH command runner.
func collectRemoteLinuxFindings(hostID string, opensslCap, sshCap string, opensslHasMLKEM, opensshHasHyb bool, runRemote func(string) string) []model.Finding {
	var findings []model.Finding

	// 1. Remote TLS server configs (nginx, Apache, HAProxy)
	cfgList := runRemote(`for p in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/apache2/mods-enabled/ssl.conf /etc/httpd/conf.d/ssl.conf /etc/haproxy/haproxy.cfg; do [ -f "$p" ] && echo "$p"; done 2>/dev/null || true`)
	for _, line := range strings.Split(cfgList, "\n") {
		cfgPath := strings.TrimSpace(line)
		if cfgPath == "" || strings.Contains(cfgPath, "*") {
			continue
		}
		text := runRemote(fmt.Sprintf("cat %q 2>/dev/null || true", cfgPath))
		if strings.TrimSpace(text) == "" {
			continue
		}
		base := strings.ToLower(filepath.Base(cfgPath))
		hybrid := strings.Contains(text, "X25519MLKEM768")
		cls := model.ClassClassicalOnly
		if hybrid {
			cls = model.ClassHybrid
		}
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("host-%s-rcfg-%s", hostID, sanitizeID(cfgPath)),
			ScopeID:       hostID,
			ScopeType:     model.ScopeTypeHost,
			Target:        cfgPath,
			Category:      "tls-config",
			Summary:       fmt.Sprintf("Remote TLS config %s (hybrid_kex=%t)", cfgPath, hybrid),
			Class:         cls,
			ExposureClass: model.ExposureHarvestableNow,
			Evidence: model.Evidence{
				Source:          "host-config",
				Configured:      extractLineContaining(text, "ssl_ecdh_curve", "SSLOpenSSLConfCmd", "curves"),
				HybridOffered:   &hybrid,
				StackCapability: opensslCap,
				Details: map[string]string{
					"openssl_mlkem_capable": fmt.Sprintf("%t", opensslHasMLKEM),
					"server_stack":          detectServerStack(base, text),
					"transport":             "ssh-agentless",
				},
			},
		})
	}

	// 2. Remote service certificates (Let's Encrypt, /etc/ssl/private, /etc/pki/tls/certs — capped at 30)
	certList := runRemote(`find /etc/letsencrypt/live /etc/ssl/private /etc/pki/tls/certs -maxdepth 3 -type f \( -name '*.pem' -o -name '*.crt' \) 2>/dev/null | head -n 30 || true`)
	for _, line := range strings.Split(certList, "\n") {
		certPath := strings.TrimSpace(line)
		if certPath == "" {
			continue
		}
		raw := runRemote(fmt.Sprintf("cat %q 2>/dev/null || true", certPath))
		if !strings.Contains(raw, "BEGIN CERTIFICATE") {
			continue
		}
		certs, err := parseCertFile([]byte(raw))
		if err != nil {
			continue
		}
		isPub := isPublicCABundlePath(certPath)
		prov := ""
		if isPub {
			prov = "public-ca-root-store"
		}
		for i, c := range certs {
			if i >= 2 {
				break // cap chain depth per file to leaf + issuer
			}
			keyType, keySize := pubKeyInfo(c.PublicKey)
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("host-%s-rcert-%s-%d", hostID, sanitizeID(certPath), i),
				ScopeID:       hostID,
				ScopeType:     model.ScopeTypeHost,
				Target:        certPath,
				Category:      "certificate",
				Summary:       fmt.Sprintf("Remote certificate %s (%s %d-bit, sig=%s)", c.Subject.CommonName, keyType, keySize, c.SignatureAlgorithm),
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureForgeLater,
				Evidence: model.Evidence{
					Source:    "host-cert",
					Algorithm: c.SignatureAlgorithm.String(),
					KeyType:   keyType,
					KeySize:   keySize,
					Issuer:    c.Issuer.CommonName,
					ExpiresAt: c.NotAfter.UTC().Format(time.RFC3339),
					PublicCA:  isPub,
					Provider:  prov,
					Details:   map[string]string{"transport": "ssh-agentless"},
				},
			})
		}
	}

	// 3. Remote SSH host/user signing keys (checking for companion .mldsa65 paired key)
	keyList := runRemote(`for k in /etc/ssh/ssh_host_*_key "$HOME/.ssh/id_ed25519" "$HOME/.ssh/id_rsa" "$HOME/.ssh/id_ecdsa"; do [ -f "$k" ] && { [ -f "$k.mldsa65" ] && echo "PAIRED|$k" || echo "SINGLE|$k"; }; done 2>/dev/null || true`)
	for _, line := range strings.Split(keyList, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "|") {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		paired := parts[0] == "PAIRED"
		keyPath := strings.TrimSpace(parts[1])
		cls := model.ClassClassicalOnly
		summary := fmt.Sprintf("Remote signing key %s has no paired ML-DSA-65 key", keyPath)
		if paired {
			cls = model.ClassHybrid
			summary = fmt.Sprintf("Remote signing key %s is paired with ML-DSA-65", keyPath)
		}
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("host-%s-rkey-%s", hostID, sanitizeID(keyPath)),
			ScopeID:       hostID,
			ScopeType:     model.ScopeTypeHost,
			Target:        keyPath,
			Category:      "signing-key",
			Summary:       summary,
			Class:         cls,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "host-key",
				Algorithm: "Ed25519",
				KeyType:   "Ed25519",
				KeySize:   256,
				Details: map[string]string{
					"mldsa65_paired": fmt.Sprintf("%t", paired),
					"transport":      "ssh-agentless",
				},
			},
		})
	}

	_ = sshCap
	_ = opensshHasHyb
	return findings
}

// collectRemoteWindowsFindings inspects Windows Server Certificate Stores (Cert:\LocalMachine & CurrentUser)
// and C:\ProgramData\ssh\sshd_config agentlessly over Windows OpenSSH.
func collectRemoteWindowsFindings(hostID string, runRemote func(string) string) ([]model.Finding, []string) {
	var findings []model.Finding
	var stores []string

	// 1. Inspect Windows OpenSSH sshd_config
	sshdText := runRemote(`powershell -NoProfile -Command "if (Test-Path 'C:\ProgramData\ssh\sshd_config') { Get-Content -Raw 'C:\ProgramData\ssh\sshd_config' }"`)
	if strings.TrimSpace(sshdText) != "" {
		hybrid := strings.Contains(strings.ToLower(sshdText), "mlkem768x25519") || strings.Contains(strings.ToLower(sshdText), "sntrup761x25519")
		cls := model.ClassClassicalOnly
		if hybrid {
			cls = model.ClassHybrid
		}
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("host-%s-win-sshd", hostID),
			ScopeID:       hostID,
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\ProgramData\ssh\sshd_config`,
			Category:      "sshd-config",
			Summary:       fmt.Sprintf("Remote Windows sshd_config on %s (hybrid_kex=%t)", hostID, hybrid),
			Class:         cls,
			ExposureClass: model.ExposureHarvestableNow,
			Evidence: model.Evidence{
				Source:        "host-config",
				Configured:    extractLineContaining(sshdText, "KexAlgorithms"),
				HybridOffered: &hybrid,
				Details:       map[string]string{"transport": "ssh-agentless-windows"},
			},
		})
	}

	// 2. Query Windows Certificate Stores read-only via PowerShell -> JSON
	psCmd := `powershell -NoProfile -Command "$out=@(); foreach($s in @('CurrentUser/My','LocalMachine/My','LocalMachine/Root','LocalMachine/CA')){ $p='Cert:\'+($s -replace '/','\'); if(Test-Path $p){ Get-ChildItem $p -ErrorAction SilentlyContinue | ForEach-Object { $kt=$_.PublicKey.Oid.FriendlyName; $ks=0; try{$ks=$_.PublicKey.Key.KeySize}catch{}; $out += [PSCustomObject]@{Store=$s;Subject=$_.Subject;Issuer=$_.Issuer;SigAlg=$_.SignatureAlgorithm.FriendlyName;KeyType=$kt;KeySize=$ks;NotAfter=$_.NotAfter.ToUniversalTime().ToString('o');Thumbprint=$_.Thumbprint} } } }; $out | ConvertTo-Json -Compress"`
	rawJSON := strings.TrimSpace(runRemote(psCmd))
	parsed, seenStores := parseRemoteWinCertJSON(hostID, rawJSON)
	findings = append(findings, parsed...)
	stores = append(stores, seenStores...)

	return findings, stores
}

// parseRemoteWinCertJSON parses the PowerShell JSON output (object or array) into standard Findings.
func parseRemoteWinCertJSON(hostID, rawJSON string) ([]model.Finding, []string) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var records []remoteWinCertRecord
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &records); err != nil {
			return nil, nil
		}
	} else if strings.HasPrefix(trimmed, "{") {
		var single remoteWinCertRecord
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, nil
		}
		records = append(records, single)
	} else {
		return nil, nil
	}

	var findings []model.Finding
	storeSet := map[string]bool{}
	var stores []string
	seenThumb := map[string]bool{}

	for _, rec := range records {
		if rec.Store != "" && !storeSet[rec.Store] {
			storeSet[rec.Store] = true
			stores = append(stores, rec.Store)
		}
		dedupKey := rec.Store + "|" + rec.Thumbprint
		if rec.Thumbprint != "" && seenThumb[dedupKey] {
			continue
		}
		seenThumb[dedupKey] = true

		isPublicRoot := strings.HasSuffix(rec.Store, "/Root") || strings.HasSuffix(rec.Store, "/CA")
		prov := ""
		if isPublicRoot {
			prov = "public-ca-root-store"
		}
		subj := rec.Subject
		if subj == "" {
			subj = rec.Thumbprint
		}
		idSuffix := rec.Thumbprint
		if len(idSuffix) > 12 {
			idSuffix = idSuffix[:12]
		}
		_ = x509.UnknownSignatureAlgorithm
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("host-%s-rwincert-%s-%s", hostID, sanitizeID(rec.Store), strings.ToLower(idSuffix)),
			ScopeID:       hostID,
			ScopeType:     model.ScopeTypeHost,
			Target:        fmt.Sprintf("certstore://%s/%s", rec.Store, subj),
			Category:      "certificate",
			Summary:       fmt.Sprintf("Remote Windows Cert Store [%s] %s (%s %d-bit, sig=%s)", rec.Store, subj, rec.KeyType, rec.KeySize, rec.SigAlg),
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "windows-cert-store",
				Algorithm: rec.SigAlg,
				KeyType:   rec.KeyType,
				KeySize:   rec.KeySize,
				Issuer:    rec.Issuer,
				ExpiresAt: rec.NotAfter,
				PublicCA:  isPublicRoot,
				Provider:  prov,
				Details: map[string]string{
					"store":      rec.Store,
					"thumbprint": rec.Thumbprint,
					"transport":  "ssh-agentless-windows",
				},
			},
		})
	}
	return findings, stores
}
