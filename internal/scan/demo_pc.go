package scan

import (
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// SimulatePCFastScan builds a deterministic, clearly labeled simulated Windows PC Fast Scan
// output (known crypto locations + Windows Certificate Stores) for demonstrations in Docker
// or on non-Windows hosts. It touches zero real files and makes zero network calls.
func SimulatePCFastScan() *EstateScanOutput {
	now := time.Now().UTC()
	expSoon := now.Add(180 * 24 * time.Hour).Format(time.RFC3339)
	expLong := now.Add(1200 * 24 * time.Hour).Format(time.RFC3339)
	hybridFalse := false
	hybridTrue := true
	apiRTT := 24.5
	legacyRTT := 42.0

	// Compute all demo handshake latency estimates through the production calculator (never hardcoded).
	nginxLatency := EstimateHandshakeLatency(LatencyInput{
		Basis: "declared",
		Certs: DefaultDeclaredECDSAChain(2),
	})
	apiGatewayLatency := EstimateHandshakeLatency(LatencyInput{
		Basis:         "measured",
		Certs:         DefaultDeclaredECDSAChain(3),
		MeasuredRTTMs: &apiRTT,
	})
	legacyPortalLatency := EstimateHandshakeLatency(LatencyInput{
		Basis:         "measured",
		Certs:         DefaultDeclaredECDSAChain(12),
		MeasuredRTTMs: &legacyRTT,
	})

	findings := []model.Finding{
		{
			ID:            "demo-pc-sshd-config",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\ProgramData\ssh\sshd_config`,
			Category:      "sshd-config",
			Summary:       "[DEMO] Windows OpenSSH sshd_config uses classical curve25519-sha256 only (hybrid_kex=false)",
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureHarvestableNow,
			Evidence: model.Evidence{
				Source:          "host-config",
				Configured:      "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256",
				HybridOffered:   &hybridFalse,
				StackCapability: "mlkem768x25519-sha256 supported (OpenSSH 9.9+)",
				Details: map[string]string{
					"openssh_hybrid_capable": "true",
					"simulated_demo":         "true",
				},
			},
		},
		{
			ID:               "demo-pc-nginx-tls",
			ScopeID:          "demo-windows-pc",
			ScopeType:        model.ScopeTypeHost,
			Target:           `C:\nginx\conf\nginx.conf`,
			Category:         "tls-config",
			Summary:          "[DEMO] Local nginx reverse proxy TLS config offers classical X25519 only (hybrid_kex=false)",
			Class:            model.ClassClassicalOnly,
			ExposureClass:    model.ExposureHarvestableNow,
			HandshakeLatency: nginxLatency,
			Evidence: model.Evidence{
				Source:          "host-config",
				Configured:      "ssl_ecdh_curve X25519:prime256v1;",
				HybridOffered:   &hybridFalse,
				StackCapability: "X25519MLKEM768 supported (OpenSSL 3.5+)",
				Details: map[string]string{
					"openssl_mlkem_capable": "true",
					"server_stack":          "nginx",
					"simulated_demo":        "true",
				},
			},
		},
		{
			ID:               "demo-pc-tls-api-gateway",
			ScopeID:          "demo-windows-pc",
			ScopeType:        model.ScopeTypeNetwork,
			Target:           "api.demo-estate.internal:443",
			Category:         "tls-endpoint",
			Summary:          "[DEMO] TLS 1.3 endpoint api.demo-estate.internal:443 negotiated X25519 (3-cert ECDSA chain, measured RTT 24.5ms)",
			Class:            model.ClassClassicalOnly,
			ExposureClass:    model.ExposureHarvestableNow,
			HandshakeLatency: apiGatewayLatency,
			Evidence: model.Evidence{
				Source:           "tls-probe",
				Observed:         "TLS 1.3 / X25519",
				KEXGroup:         "X25519",
				HybridOffered:    &hybridFalse,
				HybridNegotiated: &hybridFalse,
				MinTLSVersion:    "TLS 1.3",
				Details:          map[string]string{"simulated_demo": "true"},
			},
		},
		{
			ID:               "demo-pc-tls-legacy-portal",
			ScopeID:          "demo-windows-pc",
			ScopeType:        model.ScopeTypeNetwork,
			Target:           "legacy-portal.demo-estate.internal:443",
			Category:         "tls-endpoint",
			Summary:          "[DEMO] TLS 1.3 endpoint legacy-portal.demo-estate.internal:443 negotiated X25519 (12-cert deep chain, measured RTT 42.0ms)",
			Class:            model.ClassClassicalOnly,
			ExposureClass:    model.ExposureHarvestableNow,
			HandshakeLatency: legacyPortalLatency,
			Evidence: model.Evidence{
				Source:           "tls-probe",
				Observed:         "TLS 1.3 / X25519",
				KEXGroup:         "X25519",
				HybridOffered:    &hybridFalse,
				HybridNegotiated: &hybridFalse,
				MinTLSVersion:    "TLS 1.3",
				Details:          map[string]string{"simulated_demo": "true"},
			},
		},
		{
			ID:            "demo-pc-wincert-personal",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        "certstore://CurrentUser/My/demo-workstation-client-auth",
			Category:      "certificate",
			Summary:       "[DEMO] Windows Cert Store [CurrentUser/My] demo-workstation-client-auth (RSA 2048-bit, sig=SHA256-RSA)",
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "windows-cert-store",
				Algorithm: "SHA256-RSA",
				KeyType:   "RSA",
				KeySize:   2048,
				Issuer:    "Demo Corp Issuing CA",
				ExpiresAt: expSoon,
				Details: map[string]string{
					"store":          "CurrentUser/My",
					"simulated_demo": "true",
				},
			},
		},
		{
			ID:            "demo-pc-wincert-machine",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        "certstore://LocalMachine/My/localhost-dev-tls",
			Category:      "certificate",
			Summary:       "[DEMO] Windows Cert Store [LocalMachine/My] localhost-dev-tls (ECDSA 256-bit, sig=ECDSA-SHA256)",
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "windows-cert-store",
				Algorithm: "ECDSA-SHA256",
				KeyType:   "ECDSA",
				KeySize:   256,
				Issuer:    "mkcert local development CA",
				ExpiresAt: expSoon,
				Details: map[string]string{
					"store":          "LocalMachine/My",
					"simulated_demo": "true",
				},
			},
		},
		{
			ID:            "demo-pc-wincert-root",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        "certstore://LocalMachine/Root/DigiCert Global Root G2",
			Category:      "certificate",
			Summary:       "[DEMO] Windows Cert Store [LocalMachine/Root] DigiCert Global Root G2 (RSA 2048-bit, sig=SHA256-RSA)",
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "windows-cert-store",
				Algorithm: "SHA256-RSA",
				KeyType:   "RSA",
				KeySize:   2048,
				Issuer:    "DigiCert Global Root G2",
				ExpiresAt: expLong,
				PublicCA:  true,
				Provider:  "public-ca-root-store",
				Details: map[string]string{
					"store":          "LocalMachine/Root",
					"simulated_demo": "true",
				},
			},
		},
		{
			ID:            "demo-pc-git-ca-bundle",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt`,
			Category:      "certificate",
			Summary:       "[DEMO] Git CA bundle root certificate (RSA 4096-bit, sig=SHA384-RSA)",
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "host-cert",
				Algorithm: "SHA384-RSA",
				KeyType:   "RSA",
				KeySize:   4096,
				Issuer:    "ISRG Root X1",
				ExpiresAt: expLong,
				PublicCA:  true,
				Details: map[string]string{
					"simulated_demo": "true",
				},
			},
		},
		{
			ID:            "demo-pc-ssh-key-unpaired",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\Users\demo\.ssh\id_ed25519`,
			Category:      "signing-key",
			Summary:       "[DEMO] Signing key id_ed25519 has no paired ML-DSA-65 key",
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "host-key",
				Algorithm: "Ed25519",
				KeyType:   "Ed25519",
				KeySize:   256,
				Details: map[string]string{
					"mldsa65_paired": "false",
					"simulated_demo": "true",
				},
			},
		},
		{
			ID:            "demo-pc-signing-key-paired",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\Users\demo\.ssh\release_sign.key`,
			Category:      "signing-key",
			Summary:       "[DEMO] Signing key release_sign.key is paired with ML-DSA-65 (release_sign.key.mldsa65)",
			Class:         model.ClassHybrid,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:        "host-key",
				Algorithm:     "Ed25519+ML-DSA-65",
				KeyType:       "Ed25519",
				KeySize:       256,
				HybridOffered: &hybridTrue,
				Details: map[string]string{
					"mldsa65_paired": "true",
					"simulated_demo": "true",
				},
			},
		},
	}

	cc, ec := CountFindings(findings)
	lc := CountLatency(findings)
	comp := ScopeScanResult{
		ScopeID:        "demo-windows-pc",
		ScopeType:      model.ScopeTypeHost,
		Reachable:      true,
		Findings:       findings,
		Counts:         cc,
		ExposureCounts: ec,
		LatencyCounts:  lc,
	}

	return &EstateScanOutput{
		EstateName: "demo-windows-pc-fast-scan",
		ScannedAt:  now.Format(time.RFC3339),
		Components: []ScopeScanResult{comp},
		Coverage: model.CoverageStatement{
			Scanned:               []string{"host:demo-windows-pc (SIMULATED DEMO)"},
			DeclaredButNotReached: []string{},
			NeverDeclared:         []string{"simulated-demo-dataset", "full-disk-sweep-not-run"},
			ScanMode:              "targeted",
			TargetedPaths: []string{
				`host:demo-windows-pc:C:\ProgramData\ssh`,
				`host:demo-windows-pc:C:\nginx\conf`,
				`host:demo-windows-pc:C:\Program Files\Git\usr\ssl`,
				`host:demo-windows-pc:C:\Users\demo\.ssh`,
			},
			CertStoresScanned: []string{
				"host:demo-windows-pc:CurrentUser/My",
				"host:demo-windows-pc:LocalMachine/My",
				"host:demo-windows-pc:LocalMachine/Root",
				"host:demo-windows-pc:LocalMachine/CA",
			},
		},
		Counts:         cc,
		ExposureCounts: ec,
		LatencyCounts:  lc,
	}
}

// SimulatePCFastScanAfterFixes returns the post-remediation state of SimulatePCFastScan
// after all operator-actionable items have been remediated (leaving only the 2 public
// CA root certificates as classical-only / providers-move).
func SimulatePCFastScanAfterFixes() *EstateScanOutput {
	now := time.Now().UTC()
	expSoon := now.Add(90 * 24 * time.Hour).Format(time.RFC3339)
	expLong := now.Add(1200 * 24 * time.Hour).Format(time.RFC3339)
	hybridTrue := true
	apiRTT := 24.5
	legacyRTT := 42.0

	// Compute all post-fix demo handshake latency estimates via the production calculator (never hardcoded).
	nginxLatency := EstimateHandshakeLatency(LatencyInput{
		Basis: "declared",
		Certs: DefaultDeclaredECDSAChain(2),
	})
	apiGatewayLatency := EstimateHandshakeLatency(LatencyInput{
		Basis:         "measured",
		Certs:         DefaultDeclaredECDSAChain(3),
		MeasuredRTTMs: &apiRTT,
	})
	legacyPortalLatency := EstimateHandshakeLatency(LatencyInput{
		Basis:         "measured",
		Certs:         DefaultDeclaredECDSAChain(12),
		MeasuredRTTMs: &legacyRTT,
	})

	findings := []model.Finding{
		{
			ID:        "demo-pc-local-ca-root",
			ScopeID:   "demo-windows-pc",
			ScopeType: model.ScopeTypeHost,
			Target:    `C:\Users\demo\.g1-muster\local-ca\root-mldsa65.pem`,
			Category:  "certificate",
			Summary:   "[DEMO] Operator-managed ML-DSA-65 (FIPS 204) local CA root (root-mldsa65.pem)",
			Class:     model.ClassPQC,
			Evidence: model.Evidence{
				Source:    "host-cert",
				Algorithm: "ML-DSA-65",
				KeyType:   "ML-DSA-65",
				KeySize:   1952,
				Details:   map[string]string{"simulated_demo": "true"},
			},
		},
		{
			ID:            "demo-pc-sshd-config",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\ProgramData\ssh\sshd_config`,
			Category:      "sshd-config",
			Summary:       "[DEMO] Windows OpenSSH sshd_config offers mlkem768x25519-sha256 (hybrid_kex=true)",
			Class:         model.ClassHybrid,
			ExposureClass: model.ExposureHarvestableNow,
			Evidence: model.Evidence{
				Source:          "host-config",
				Configured:      "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
				HybridOffered:   &hybridTrue,
				StackCapability: "mlkem768x25519-sha256 supported (OpenSSH 9.9+)",
				Details:         map[string]string{"openssh_hybrid_capable": "true", "simulated_demo": "true"},
			},
		},
		{
			ID:               "demo-pc-nginx-tls",
			ScopeID:          "demo-windows-pc",
			ScopeType:        model.ScopeTypeHost,
			Target:           `C:\nginx\conf\nginx.conf`,
			Category:         "tls-config",
			Summary:          "[DEMO] Local nginx reverse proxy TLS config offers X25519MLKEM768 (hybrid_kex=true)",
			Class:            model.ClassHybrid,
			ExposureClass:    model.ExposureHarvestableNow,
			HandshakeLatency: nginxLatency,
			Evidence: model.Evidence{
				Source:          "host-config",
				Configured:      "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
				HybridOffered:   &hybridTrue,
				StackCapability: "X25519MLKEM768 supported (OpenSSL 3.5+)",
				Details:         map[string]string{"openssl_mlkem_capable": "true", "server_stack": "nginx", "simulated_demo": "true"},
			},
		},
		{
			ID:               "demo-pc-tls-api-gateway",
			ScopeID:          "demo-windows-pc",
			ScopeType:        model.ScopeTypeNetwork,
			Target:           "api.demo-estate.internal:443",
			Category:         "tls-endpoint",
			Summary:          "[DEMO] TLS 1.3 endpoint api.demo-estate.internal:443 negotiated X25519MLKEM768 (3-cert ECDSA chain, measured RTT 24.5ms)",
			Class:            model.ClassHybrid,
			ExposureClass:    model.ExposureHarvestableNow,
			HandshakeLatency: apiGatewayLatency,
			Evidence: model.Evidence{
				Source:           "tls-probe",
				Observed:         "TLS 1.3 / X25519MLKEM768",
				KEXGroup:         "X25519MLKEM768",
				HybridOffered:    &hybridTrue,
				HybridNegotiated: &hybridTrue,
				MinTLSVersion:    "TLS 1.3",
				Details:          map[string]string{"simulated_demo": "true"},
			},
		},
		{
			ID:               "demo-pc-tls-legacy-portal",
			ScopeID:          "demo-windows-pc",
			ScopeType:        model.ScopeTypeNetwork,
			Target:           "legacy-portal.demo-estate.internal:443",
			Category:         "tls-endpoint",
			Summary:          "[DEMO] TLS 1.3 endpoint legacy-portal.demo-estate.internal:443 negotiated X25519MLKEM768 (12-cert deep chain, measured RTT 42.0ms)",
			Class:            model.ClassHybrid,
			ExposureClass:    model.ExposureHarvestableNow,
			HandshakeLatency: legacyPortalLatency,
			Evidence: model.Evidence{
				Source:           "tls-probe",
				Observed:         "TLS 1.3 / X25519MLKEM768",
				KEXGroup:         "X25519MLKEM768",
				HybridOffered:    &hybridTrue,
				HybridNegotiated: &hybridTrue,
				MinTLSVersion:    "TLS 1.3",
				Details:          map[string]string{"simulated_demo": "true"},
			},
		},
		{
			ID:            "demo-pc-wincert-personal",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        "certstore://CurrentUser/My/demo-workstation-client-auth",
			Category:      "certificate",
			Summary:       "[DEMO] Windows Cert Store [CurrentUser/My] demo-workstation-client-auth (re-issued under dual Ed25519+ML-DSA-65 local CA)",
			Class:         model.ClassHybrid,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:        "windows-cert-store",
				Algorithm:     "Ed25519+ML-DSA-65",
				KeyType:       "Ed25519",
				KeySize:       256,
				Issuer:        "G1 Muster Local ML-DSA-65 CA",
				ExpiresAt:     expSoon,
				HybridOffered: &hybridTrue,
				Details:       map[string]string{"store": "CurrentUser/My", "simulated_demo": "true"},
			},
		},
		{
			ID:            "demo-pc-wincert-machine",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        "certstore://LocalMachine/My/localhost-dev-tls",
			Category:      "certificate",
			Summary:       "[DEMO] Windows Cert Store [LocalMachine/My] localhost-dev-tls (re-issued under dual Ed25519+ML-DSA-65 local CA)",
			Class:         model.ClassHybrid,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:        "windows-cert-store",
				Algorithm:     "Ed25519+ML-DSA-65",
				KeyType:       "Ed25519",
				KeySize:       256,
				Issuer:        "G1 Muster Local ML-DSA-65 CA",
				ExpiresAt:     expSoon,
				HybridOffered: &hybridTrue,
				Details:       map[string]string{"store": "LocalMachine/My", "simulated_demo": "true"},
			},
		},
		{
			ID:            "demo-pc-ssh-key-unpaired",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\Users\demo\.ssh\id_ed25519`,
			Category:      "signing-key",
			Summary:       "[DEMO] Signing key id_ed25519 is paired with ML-DSA-65 (id_ed25519.mldsa65)",
			Class:         model.ClassHybrid,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:        "host-key",
				Algorithm:     "Ed25519+ML-DSA-65",
				KeyType:       "Ed25519",
				KeySize:       256,
				HybridOffered: &hybridTrue,
				Details:       map[string]string{"mldsa65_paired": "true", "simulated_demo": "true"},
			},
		},
		{
			ID:            "demo-pc-signing-key-paired",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\Users\demo\.ssh\release_sign.key`,
			Category:      "signing-key",
			Summary:       "[DEMO] Signing key release_sign.key is paired with ML-DSA-65 (release_sign.key.mldsa65)",
			Class:         model.ClassHybrid,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:        "host-key",
				Algorithm:     "Ed25519+ML-DSA-65",
				KeyType:       "Ed25519",
				KeySize:       256,
				HybridOffered: &hybridTrue,
				Details:       map[string]string{"mldsa65_paired": "true", "simulated_demo": "true"},
			},
		},
		{
			ID:            "demo-pc-wincert-root",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        "certstore://LocalMachine/Root/DigiCert Global Root G2",
			Category:      "certificate",
			Summary:       "[DEMO] Windows Cert Store [LocalMachine/Root] DigiCert Global Root G2 (RSA 2048-bit, sig=SHA256-RSA) — Waiting on Vendor",
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "windows-cert-store",
				Algorithm: "SHA256-RSA",
				KeyType:   "RSA",
				KeySize:   2048,
				Issuer:    "DigiCert Global Root G2",
				ExpiresAt: expLong,
				PublicCA:  true,
				Provider:  "public-ca-root-store",
				Details:   map[string]string{"store": "LocalMachine/Root", "simulated_demo": "true"},
			},
		},
		{
			ID:            "demo-pc-git-ca-bundle",
			ScopeID:       "demo-windows-pc",
			ScopeType:     model.ScopeTypeHost,
			Target:        `C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt`,
			Category:      "certificate",
			Summary:       "[DEMO] Git CA bundle root certificate (RSA 4096-bit, sig=SHA384-RSA) — Waiting on Vendor",
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "host-cert",
				Algorithm: "SHA384-RSA",
				KeyType:   "RSA",
				KeySize:   4096,
				Issuer:    "ISRG Root X1",
				ExpiresAt: expLong,
				PublicCA:  true,
				Provider:  "public-ca-root-store",
				Details:   map[string]string{"simulated_demo": "true"},
			},
		},
	}

	cc, ec := CountFindings(findings)
	lc := CountLatency(findings)
	comp := ScopeScanResult{
		ScopeID:        "demo-windows-pc",
		ScopeType:      model.ScopeTypeHost,
		Reachable:      true,
		Findings:       findings,
		Counts:         cc,
		ExposureCounts: ec,
		LatencyCounts:  lc,
	}
	return &EstateScanOutput{
		EstateName: "demo-windows-pc-fast-scan",
		ScannedAt:  now.Format(time.RFC3339),
		Components: []ScopeScanResult{comp},
		Coverage: model.CoverageStatement{
			Scanned:               []string{"host:demo-windows-pc (SIMULATED DEMO — POST-FIX RE-SCAN)"},
			DeclaredButNotReached: []string{},
			NeverDeclared:         []string{"simulated-demo-dataset", "full-disk-sweep-not-run"},
			ScanMode:              "targeted",
			TargetedPaths: []string{
				`host:demo-windows-pc:C:\ProgramData\ssh`,
				`host:demo-windows-pc:C:\nginx\conf`,
				`host:demo-windows-pc:C:\Program Files\Git\usr\ssl`,
				`host:demo-windows-pc:C:\Users\demo\.ssh`,
				`host:demo-windows-pc:C:\Users\demo\.g1-muster\local-ca`,
			},
			CertStoresScanned: []string{
				"host:demo-windows-pc:CurrentUser/My",
				"host:demo-windows-pc:LocalMachine/My",
				"host:demo-windows-pc:LocalMachine/Root",
				"host:demo-windows-pc:LocalMachine/CA",
			},
		},
		Counts:         cc,
		ExposureCounts: ec,
		LatencyCounts:  lc,
	}
}
