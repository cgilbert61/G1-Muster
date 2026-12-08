package kb

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

const DefaultStaleAge = 90 * 24 * time.Hour

// LoadedKB represents a cryptographically verified external remediation knowledge base.
type LoadedKB struct {
	Payload        model.KBPayload
	SHA256         string
	SignatureBasis string
	Stale          bool
	StaleWarning   string
}

// WriteSignedKB dual-signs payload with the publisher keyring and writes it to an external file.
func WriteSignedKB(path string, publisherKR *crypto.KeyRing, payload model.KBPayload) (string, error) {
	payload.SigningProfile = crypto.SigningProfileDual
	env, hash, err := publisherKR.SignStructDual(model.PayloadTypeKB, payload)
	if err != nil {
		return "", fmt.Errorf("sign knowledge base: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return hash, nil
}

// LoadVerifiedKB loads an external KB file from disk, verifies its dual Ed25519 + ML-DSA-65
// publisher signature (refusing unsigned, legacy, or tampered files), and checks staleness.
// Strictly offline: never fetches updates over the network.
func LoadVerifiedKB(kbPath string, publisherPub *crypto.KeyRing, now time.Time) (*LoadedKB, error) {
	if publisherPub == nil {
		return nil, fmt.Errorf("publisher public key bundle is required to verify knowledge base")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	data, err := os.ReadFile(kbPath)
	if err != nil {
		return nil, fmt.Errorf("read knowledge base %s: %w", kbPath, err)
	}
	var env crypto.DSSEEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("parse knowledge base DSSE envelope %s: %w", kbPath, err)
	}
	if env.PayloadType != model.PayloadTypeKB {
		return nil, fmt.Errorf("knowledge base payloadType mismatch: got %q want %q", env.PayloadType, model.PayloadTypeKB)
	}
	vres, err := publisherPub.VerifyDSSEWithPolicy(env, true)
	if err != nil {
		return nil, fmt.Errorf("knowledge base signature verification failed (%s): %w", vres.SignatureBasis, err)
	}
	raw, err := env.DecodePayload()
	if err != nil {
		return nil, err
	}
	var payload model.KBPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("decode knowledge base payload: %w", err)
	}
	for _, entry := range payload.Entries {
		if entry.AsOf == "" || entry.Source == "" {
			return nil, fmt.Errorf("knowledge base entry %q missing required as_of or source", entry.ID)
		}
	}

	loaded := &LoadedKB{
		Payload:        payload,
		SHA256:         vres.PayloadSHA256,
		SignatureBasis: vres.SignatureBasis,
	}
	if pubTime, parseErr := time.Parse(time.RFC3339, payload.PublishedAt); parseErr == nil {
		age := now.Sub(pubTime)
		if age > DefaultStaleAge {
			loaded.Stale = true
			loaded.StaleWarning = fmt.Sprintf("WARNING: remediation knowledge base %s is stale (%d days old, published %s); download an updated signed KB file manually (Muster never auto-fetches updates).",
				payload.KBVersion, int(age.Hours()/24), payload.PublishedAt)
		}
	}
	return loaded, nil
}

// SeedPayload constructs the initial v1 remediation knowledge base covering CNSA 2.0 timelines,
// NIST PQC standards status, OpenSSL/OpenSSH capability lines, and AWS documented post-quantum options.
func SeedPayload(publishedAt time.Time) model.KBPayload {
	if publishedAt.IsZero() {
		publishedAt = time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	}
	asOf := publishedAt.UTC().Format("2006-01-02")
	return model.KBPayload{
		SchemaVersion:  "1.0",
		SigningProfile: crypto.SigningProfileDual,
		KBVersion:      "2026.12.07-v2.0.1",
		Publisher:      "G1163RT Security Labs",
		PublishedAt:    publishedAt.UTC().Format(time.RFC3339),
		Entries: []model.KBEntry{
			{
				ID:       "cnsa2-timeline",
				Topic:    "cnsa2",
				Summary:  "NSA CNSA 2.0 transition milestones for software/firmware signing, TLS/SSH, and PKI",
				Guidance: "Prioritize hybrid key exchange (ML-KEM) for harvestable-now data in motion, dual-signed ML-DSA-65/87 for forge-later artifacts, and CNSA 2.0-aligned migration plans through 2030-2033.",
				AsOf:     asOf,
				Source:   "NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) FAQ & Timeline",
			},
			{
				ID:       "nist-pqc-standards",
				Topic:    "nist-pqc",
				Summary:  "NIST finalized FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA)",
				Guidance: "Use X25519MLKEM768 for hybrid key exchange and ML-DSA-65 (FIPS 204, empty context) for post-quantum signatures.",
				AsOf:     asOf,
				Source:   "NIST FIPS 203, FIPS 204, FIPS 205 (August 2024)",
			},
			{
				ID:            "openssl-35-hybrid-tls",
				Topic:         "openssl",
				MatchCategory: "tls-config",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassHybridTLS,
				Summary:       "OpenSSL 3.5+ natively provides X25519MLKEM768 hybrid key exchange for TLS 1.3",
				Guidance:      "Configure TLS 1.3 with X25519MLKEM768 in nginx, Apache, or HAProxy when OpenSSL 3.5+ capability is present.",
				AsOf:          asOf,
				Source:        "OpenSSL 3.5 Release Notes (FIPS 203/204/205 support)",
			},
			{
				ID:            "openssl-legacy-upgrade",
				Topic:         "openssl",
				MatchCategory: "tls-config-legacy",
				Verdict:       model.VerdictFixableByUpgrade,
				UpgradeTarget: "OpenSSL 3.5+ (with nginx/Apache/HAProxy linked against OpenSSL 3.5+)",
				Summary:       "OpenSSL versions prior to 3.5 lack built-in ML-KEM hybrid key exchange",
				Guidance:      "Upgrade host OpenSSL stack to OpenSSL 3.5+ to unlock X25519MLKEM768 hybrid key exchange.",
				AsOf:          asOf,
				Source:        "OpenSSL 3.5 Release Notes",
			},
			{
				ID:            "openssh-99-hybrid-kex",
				Topic:         "openssh",
				MatchCategory: "sshd-config",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassSSHHybridKEX,
				Summary:       "OpenSSH 9.9+ supports mlkem768x25519-sha256 hybrid key exchange (OpenSSH 9.0+ supports sntrup761x25519-sha512)",
				Guidance:      "Enable mlkem768x25519-sha256 in sshd_config and ssh_config. SSH host and user keys remain classical until OpenSSH ships post-quantum keys; hybrid KEX closes harvest-now-decrypt-later for SSH sessions today.",
				AsOf:          asOf,
				Source:        "OpenSSH 9.9 Release Notes",
			},
			{
				ID:            "openssh-legacy-upgrade",
				Topic:         "openssh",
				MatchCategory: "sshd-config-legacy",
				Verdict:       model.VerdictFixableByUpgrade,
				UpgradeTarget: "OpenSSH 9.9+ (mlkem768x25519-sha256)",
				Summary:       "Older OpenSSH lacks post-quantum hybrid KEX",
				Guidance:      "Upgrade OpenSSH to 9.9+ to enable mlkem768x25519-sha256 hybrid key exchange.",
				AsOf:          asOf,
				Source:        "OpenSSH 9.9 Release Notes",
			},
			{
				ID:            "aws-elbv2-hybrid-tls",
				Topic:         "aws",
				MatchCategory: "tls-termination",
				MatchProvider: "aws-elbv2",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassHybridTLS,
				Provider:      "AWS Elastic Load Balancing",
				Summary:       "AWS ALB/NLB exposes post-quantum hybrid TLS 1.3 security policies (X25519MLKEM768)",
				Guidance:      "Switch listener security policy to an AWS post-quantum hybrid TLS 1.3 policy (e.g., ELBSecurityPolicy-TLS13-1-2-PQ-2025-09).",
				AsOf:          asOf,
				Source:        "AWS Elastic Load Balancing TLS Security Policies Documentation",
			},
			{
				ID:            "aws-acm-public-ca-gap",
				Topic:         "public-ca",
				MatchCategory: "acm-cert",
				MatchProvider: "aws-acm-public-ca",
				Verdict:       model.VerdictProvidersMove,
				Provider:      "AWS Certificate Manager (Public CA)",
				Summary:       "Publicly trusted ACM certificates do not yet issue ML-DSA (FIPS 204) leaf chains",
				Guidance:      "Public certificate trust belongs to public CAs and browser/OS root programs; track in the vendor-gap ledger until AWS ACM Public CA ships post-quantum certificates.",
				AsOf:          asOf,
				Source:        "AWS Certificate Manager Supported Algorithms Documentation",
			},
			{
				ID:            "aws-kms-wrap-gap",
				Topic:         "aws",
				MatchCategory: "kms-key",
				MatchProvider: "aws-kms",
				Verdict:       model.VerdictProvidersMove,
				Provider:      "AWS KMS",
				Summary:       "AWS KMS supports ML-DSA signing keys but classical RSA key-wrapping keys have no direct ML-KEM wrap replacement",
				Guidance:      "Track RSA key-wrapping keys in the vendor-gap ledger while migrating signing workloads to AWS KMS ML-DSA keys where applicable.",
				AsOf:          asOf,
				Source:        "AWS KMS Cryptographic Details & ML-DSA Documentation",
			},
			{
				ID:            "internal-cert-local-ca",
				Topic:         "nist-pqc",
				MatchCategory: "certificate",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassLocalCA,
				Summary:       "Internal/private certificates can be re-issued from an operator-managed local ML-DSA CA",
				Guidance:      "Use the local-ca fix class to issue short-lived (default 90-day) internal certs under an operator-managed ML-DSA (or dual-rooted) CA.",
				AsOf:          asOf,
				Source:        "NIST FIPS 204 & G1 Muster Local CA Architecture",
			},
			{
				ID:            "signing-key-pairing",
				Topic:         "nist-pqc",
				MatchCategory: "signing-key",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassKeyPairing,
				Summary:       "Classical signing keys can be paired with ML-DSA-65 (FIPS 204) for dual-signed artifacts",
				Guidance:      "Use the key-pairing fix class to generate an ML-DSA-65 keypair beside the existing key and produce detached dual signatures.",
				AsOf:          asOf,
				Source:        "NIST FIPS 204 & G1 Family Dual-Signing Contract",
			},
			{
				ID:            "azure-appgw-hybrid-tls",
				Topic:         "azure",
				MatchCategory: "azure-appgw",
				MatchProvider: "azure-appgw",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassHybridTLS,
				Provider:      "Microsoft Azure Application Gateway",
				Summary:       "Azure Application Gateway supports TLS 1.3 security policies behind the ARM SSL policy API",
				Guidance:      "Update Application Gateway sslPolicy to a TLS 1.3 post-quantum hybrid policy where exposed in your Azure region.",
				AsOf:          asOf,
				Source:        "Microsoft Azure Application Gateway TLS Policy Documentation",
			},
			{
				ID:            "azure-keyvault-gap",
				Topic:         "azure",
				MatchCategory: "azure-keyvault",
				MatchProvider: "azure-keyvault",
				Verdict:       model.VerdictProvidersMove,
				Provider:      "Microsoft Azure Key Vault",
				Summary:       "Azure Key Vault HSM/standard keys use classical RSA/EC wrapping until native ML-KEM/ML-DSA key types are GA",
				Guidance:      "Track Azure Key Vault classical keys in the vendor-gap ledger and monitor Microsoft SymCrypt / Key Vault post-quantum roadmap.",
				AsOf:          asOf,
				Source:        "Microsoft Azure Key Vault Cryptographic Algorithms Documentation",
			},
			{
				ID:            "gcp-compute-ssl-hybrid",
				Topic:         "gcp",
				MatchCategory: "gcp-compute-ssl",
				MatchProvider: "gcp-compute-ssl",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassHybridTLS,
				Provider:      "Google Cloud Load Balancing",
				Summary:       "Google Cloud Load Balancing supports TLS 1.3 with X25519MLKEM768 hybrid key exchange under RESTRICTED SSL policies",
				Guidance:      "Update the Compute Engine SSL Policy to profile=RESTRICTED and minTlsVersion=TLS_1_3.",
				AsOf:          asOf,
				Source:        "Google Cloud Load Balancing SSL Policies Documentation",
			},
			{
				ID:            "gcp-kms-pqc",
				Topic:         "gcp",
				MatchCategory: "gcp-kms",
				MatchProvider: "gcp-kms",
				Verdict:       model.VerdictProvidersMove,
				Provider:      "Google Cloud KMS",
				Summary:       "Google Cloud KMS supports ML-DSA-65 (PQ_SIGN_ML_DSA_65) signing keys; classical RSA decryption/wrapping keys remain tracked until ML-KEM wrap is available",
				Guidance:      "Migrate signing workloads to PQ_SIGN_ML_DSA_65 in Cloud KMS; track classical RSA/CMEK wrapping keys in the vendor-gap ledger.",
				AsOf:          asOf,
				Source:        "Google Cloud KMS Post-Quantum Cryptography Documentation",
			},
			{
				ID:            "aws-cloudfront-hybrid-tls",
				Topic:         "aws",
				MatchCategory: "aws-cloudfront",
				MatchProvider: "aws-cloudfront",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassHybridTLS,
				Provider:      "AWS CloudFront",
				Summary:       "Amazon CloudFront supports hybrid post-quantum TLS 1.3 (X25519MLKEM768) for viewer and origin connections",
				Guidance:      "Enable TLSv1.3_2025 or later viewer security policy on CloudFront distributions to negotiate X25519MLKEM768 with modern browsers.",
				AsOf:          asOf,
				Source:        "AWS CloudFront Post-Quantum TLS Support Documentation",
			},
			{
				ID:            "aws-apigw-hybrid-tls",
				Topic:         "aws",
				MatchCategory: "aws-apigw",
				MatchProvider: "aws-apigw",
				Verdict:       model.VerdictFixableHere,
				FixClass:      model.FixClassHybridTLS,
				Provider:      "AWS API Gateway",
				Summary:       "Amazon API Gateway custom domains support TLS 1.3 hybrid post-quantum security policies",
				Guidance:      "Update API Gateway custom domain securityPolicy to a TLS 1.3 post-quantum hybrid policy where available in region.",
				AsOf:          asOf,
				Source:        "AWS API Gateway Security Policies Documentation",
			},
			{
				ID:       "nginx-apache-haproxy-pqc",
				Topic:    "web-servers",
				Summary:  "nginx, Apache httpd, and HAProxy enable X25519MLKEM768 when linked against OpenSSL 3.5+",
				Guidance: "nginx: set `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`; Apache httpd: set `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1`; HAProxy: set `ssl-default-bind-curves X25519MLKEM768:X25519:P-256`.",
				AsOf:     asOf,
				Source:   "OpenSSL 3.5+, nginx 1.27+, Apache httpd 2.4.62+, HAProxy 3.1+ Documentation",
			},
			{
				ID:            "public-ca-root-store-gap",
				Topic:         "public-ca",
				MatchCategory: "public-ca-root-store",
				MatchProvider: "public-ca-root-store",
				Verdict:       model.VerdictProvidersMove,
				Provider:      "Public CA / OS Root Trust Programs",
				Summary:       "OS and browser public root CA stores (Windows Root, macOS SystemRoots, Mozilla/Git CA bundles) do not yet ship ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) roots",
				Guidance:      "Public CA root replacement is governed by CA/Browser Forum and OS root programs; track in the vendor-gap ledger rather than modifying system root stores.",
				AsOf:          asOf,
				Source:        "CA/Browser Forum & NIST FIPS 204/205 Transition Guidance",
			},
			{
				ID:       "nist-fips-205-slh-dsa",
				Topic:    "nist-pqc",
				Summary:  "NIST FIPS 205 (SLH-DSA / SPHINCS+) provides stateless hash-based post-quantum signatures",
				Guidance: "Consider FIPS 205 (SLH-DSA) for ultra-long-lived root certificates and firmware trust anchors where conservative hash-based assumptions are prioritized over signature size.",
				AsOf:     asOf,
				Source:   "NIST FIPS 205 (Stateless Hash-Based Digital Signature Standard)",
			},
		},
	}
}
