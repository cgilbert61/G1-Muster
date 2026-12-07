package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	azurecloud "github.com/cgilbert61/G1-Muster/internal/cloud/azure"
	gcpcloud "github.com/cgilbert61/G1-Muster/internal/cloud/gcp"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fix"
	"github.com/cgilbert61/G1-Muster/internal/fixtures"
	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/kb"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/render"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func main() {
	ctx := context.Background()
	baseDir := filepath.Join("examples", "mock-demo")
	estateDir := filepath.Join(baseDir, "estate")
	outDir := filepath.Join(baseDir, "out")
	_ = os.RemoveAll(estateDir)
	_ = os.RemoveAll(outDir)
	must(os.MkdirAll(estateDir, 0o755))
	must(os.MkdirAll(filepath.Join(outDir, "components"), 0o755))
	must(os.MkdirAll(filepath.Join(outDir, "fixes"), 0o755))

	fmt.Println("==> 1. Provisioning 5 fictitious drives/data stores, live TLS/SSH endpoints, and AWS + Azure + GCP mock clouds")

	// Generate realistic certs & keys for the fictitious drives
	tlsCert, ecCertPEM := mustECDSACert("finops.demo.internal", 365*24*time.Hour)
	legacyRSAPEM := mustRSACertPEM("erp-legacy.demo.internal", 10*365*24*time.Hour)
	dbCertPEM := mustRSACertPEM("postgres-mtls.demo.internal", 365*24*time.Hour)
	redisCertPEM := mustRSACertPEM("redis-mtls.demo.internal", 365*24*time.Hour)

	// 1a. Drive C: FinOps App Server (OpenSSL 3.5+ / OpenSSH 9.9+)
	driveC := filepath.Join(estateDir, "drive-c-finops")
	mustWrite(filepath.Join(driveC, ".muster-cap", "openssl_kem.txt"), "X25519MLKEM768\nML-KEM-768\n")
	mustWrite(filepath.Join(driveC, ".muster-cap", "ssh_kex.txt"), "mlkem768x25519-sha256\nsntrup761x25519-sha512\ncurve25519-sha256\n")
	nginxC := filepath.Join(driveC, "etc", "nginx", "nginx.conf")
	mustWrite(nginxC, "server {\n    listen 443 ssl;\n    server_name finops.demo.internal;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ecdh_curve X25519:secp256r1;\n}\n")
	apacheC := filepath.Join(driveC, "etc", "apache2", "apache-tls.conf")
	mustWrite(apacheC, "<VirtualHost *:443>\n    ServerName billing.demo.internal\n    SSLProtocol TLSv1.2 TLSv1.3\n    SSLOpenSSLConfCmd Curves X25519:prime256v1\n</VirtualHost>\n")
	sshdC := filepath.Join(driveC, "etc", "ssh", "sshd_config")
	mustWrite(sshdC, "Port 22\nPermitRootLogin no\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n")
	mustWrite(filepath.Join(driveC, "etc", "ssl", "certs", "finops-internal.pem"), string(ecCertPEM))

	// 1b. Drive D: Legacy ERP Server (OpenSSL 3.0.13 -> fixable-by-upgrade + broken config for rollback demo)
	driveD := filepath.Join(estateDir, "drive-d-legacy-erp")
	mustWrite(filepath.Join(driveD, ".muster-cap", "openssl_kem.txt"), "# OpenSSL 3.0.13 classical-only\n")
	mustWrite(filepath.Join(driveD, ".muster-cap", "ssh_kex.txt"), "curve25519-sha256\n")
	mustWrite(filepath.Join(driveD, "etc", "haproxy", "haproxy.cfg"), "global\n    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384\n    ssl-default-bind-options ssl-min-ver TLSv1.2\n")
	brokenD := filepath.Join(driveD, "etc", "nginx", "broken-nginx.conf")
	mustWrite(brokenD, "server {\n    listen 443 ssl;\n    INVALID_DIRECTIVE_SYNTAX_ERROR\n")
	mustWrite(filepath.Join(driveD, "etc", "ssh", "sshd_config"), "Port 22\nKexAlgorithms curve25519-sha256\n")
	mustWrite(filepath.Join(driveD, "etc", "ssl", "certs", "erp-10yr-ca.pem"), string(legacyRSAPEM))

	// 1c. Drive E: Release Signing Vault (3 classical signing keys -> key-pairing with ML-DSA-65)
	driveE := filepath.Join(estateDir, "drive-e-signing-vault")
	fwKey := filepath.Join(driveE, "keys", "firmware-release.key")
	cosignKey := filepath.Join(driveE, "keys", "container-cosign.key")
	legalKey := filepath.Join(driveE, "keys", "legal-archive.key")
	mustWrite(fwKey, mustEd25519KeyPEM())
	mustWrite(cosignKey, mustEd25519KeyPEM())
	mustWrite(legalKey, mustEd25519KeyPEM())

	// 1d. Drive F: Internal Database mTLS Cluster (certs ready for local-ca ML-DSA issuance)
	driveF := filepath.Join(estateDir, "drive-f-db-cluster")
	mustWrite(filepath.Join(driveF, ".muster-cap", "openssl_kem.txt"), "X25519MLKEM768\n")
	mustWrite(filepath.Join(driveF, "etc", "ssl", "certs", "postgres-mtls.pem"), string(dbCertPEM))
	mustWrite(filepath.Join(driveF, "etc", "ssl", "certs", "redis-mtls.pem"), string(redisCertPEM))
	mustWrite(filepath.Join(driveF, "etc", "nginx", "nginx-db-proxy.conf"), "server {\n    listen 5432 ssl;\n    ssl_ecdh_curve X25519;\n}\n")

	// 2. Live ephemeral TLS & SSH endpoints
	epClassicalTLS := mustTLSListener(tlsCert, []tls.CurveID{tls.X25519, tls.CurveP256})
	defer epClassicalTLS.Close()
	epHybridTLS := mustTLSListener(tlsCert, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	defer epHybridTLS.Close()
	epClassicalSSH := mustSSHListener([]string{"curve25519-sha256", "diffie-hellman-group14-sha256"}, []string{"ssh-ed25519"})
	defer epClassicalSSH.Close()
	epHybridSSH := mustSSHListener([]string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"ssh-ed25519"})
	defer epHybridSSH.Close()
	epBlocked := mustBlockedListener()
	defer epBlocked.Close()
	unreachAddr := closedLoopbackAddr()

	// 3. Mock Multi-Cloud APIs: AWS + Azure + GCP
	awsMock := fixtures.NewMockAWSProvider(epClassicalTLS.Addr().String())
	azureSrv, azureAGW := startMockAzureServer()
	defer azureSrv.Close()
	gcpSrv, gcpSSLPol := startMockGCPServer()
	defer gcpSrv.Close()

	azureProv := azurecloud.NewProvider(azureSrv.Client())
	azureProv.AccessToken = "demo-azure-token"
	gcpProv := gcpcloud.NewProvider(gcpSrv.Client())
	gcpProv.AccessToken = "demo-gcp-token"

	providers := map[string]cloud.Provider{
		"aws":   awsMock,
		"azure": azureProv,
		"gcp":   gcpProv,
	}

	// 4. Full Declared Scope across 5 Drives + 3 Clouds + 5 Live Network Endpoints
	scope := model.ScopeDeclaration{
		EstateName: "acme-enterprise-multicloud-demo",
		DeclaredBy: "operator@acme-demo.local",
		DeclaredAt: time.Now().UTC().Format(time.RFC3339),
		Hosts: []model.HostScope{
			{ID: "drive-c-finops", LocalRoot: driveC},
			{ID: "drive-d-legacy-erp", LocalRoot: driveD},
			{ID: "drive-e-signing-vault", LocalRoot: driveE},
			{ID: "drive-f-db-cluster", LocalRoot: driveF},
			{ID: "drive-g-unreachable-dr", Address: unreachAddr, SSHUser: "muster"},
		},
		Networks: []model.NetworkScope{
			{
				ID:    "prod-edge-range",
				CIDRs: []string{"127.0.0.1/32"},
				Endpoints: []model.EndpointTarget{
					{ID: "edge-cloudfront-tls", Address: epClassicalTLS.Addr().String(), Protocol: "tls", SNI: "finops.demo.internal", LinkedTo: "arn:aws:cloudfront::111122223333:distribution/EDFDVBD6EXAMPLE"},
					{ID: "edge-modern-hybrid-tls", Address: epHybridTLS.Addr().String(), Protocol: "tls", SNI: "finops.demo.internal"},
					{ID: "bastion-legacy-ssh", Address: epClassicalSSH.Addr().String(), Protocol: "ssh"},
					{ID: "bastion-modern-ssh", Address: epHybridSSH.Addr().String(), Protocol: "ssh"},
					{ID: "dmz-firewalled-probe", Address: epBlocked.Addr().String(), Protocol: "tls", SNI: "dmz.demo.internal"},
				},
			},
		},
		Clouds: []model.CloudScope{
			{ID: "aws-prod-111122223333", Provider: "aws", AccountID: "111122223333", Regions: []string{"us-east-1"}},
			{ID: "azure-prod-sub-001", Provider: "azure", AccountID: "sub-demo-001", Regions: []string{"eastus"}, S3Buckets: []string{"stfinopsarchive"}, EndpointURL: azureSrv.URL},
			{ID: "gcp-prod-clinical", Provider: "gcp", AccountID: "gcp-demo-prod", Regions: []string{"us-central1"}, S3Buckets: []string{"gs://gcp-clinical-archive"}, EndpointURL: gcpSrv.URL},
		},
		Unscoped: []string{
			"corporate-laptops (Windows/macOS out of scope)",
			"third-party-payment-processors (not operator estate)",
		},
	}

	// 5. Dual Signing Keys & External Signed Knowledge Base
	kr, err := crypto.GenerateKeyRing()
	must(err)
	must(kr.SaveKeyFile(filepath.Join(outDir, "demo-keys.json")))
	must(kr.SavePublicBundle(filepath.Join(outDir, "demo-pub.json")))
	now := time.Now().UTC()
	kbPath := filepath.Join(outDir, "demo-kb.dsse.json")
	_, err = kb.WriteSignedKB(kbPath, kr, kb.SeedPayload(now))
	must(err)
	loadedKB, err := kb.LoadVerifiedKB(kbPath, kr, now)
	must(err)

	// 6. BEFORE SCAN -> Posture, Verify, CBOM, Investigate, Vendor-Gap Ledger, Paper Projection
	fmt.Println("==> 2. Running initial multi-cloud + multi-drive + live-network scan...")
	scanEng := scan.NewEngine(providers, nil)
	scanBefore, err := scanEng.Run(ctx, scope)
	must(err)
	builtBefore, err := posture.BuildEstatePosture(kr, scanBefore, model.DefaultPostureExpiry(), now)
	must(err)
	must(posture.SaveEnvelope(filepath.Join(outDir, "posture-before.dsse.json"), builtBefore.PostureEnvelope))
	for _, c := range builtBefore.Components {
		must(posture.SaveEnvelope(filepath.Join(outDir, "components", c.ScopeID+".component.dsse.json"), c.Envelope))
	}

	humanBefore := render.RenderHuman(builtBefore.PosturePayload, builtBefore.PostureSHA256)
	mustWrite(filepath.Join(outDir, "posture-before.txt"), humanBefore)
	fmt.Println(humanBefore)

	verifyBefore := render.RenderVerifyPlain(posture.VerifyPostureEnvelope(kr, builtBefore.PostureEnvelope, now))
	mustWrite(filepath.Join(outDir, "verify-before.txt"), verifyBefore)

	cbomBytes, err := render.RenderCBOM(builtBefore.PosturePayload, builtBefore.PostureSHA256)
	must(err)
	mustWrite(filepath.Join(outDir, "cbom.cyclonedx.json"), string(cbomBytes))

	invRep := investigate.Investigate(builtBefore.PosturePayload, builtBefore.PostureSHA256, loadedKB)
	invJSON, _ := json.MarshalIndent(invRep, "", "  ")
	mustWrite(filepath.Join(outDir, "investigation.json"), string(invJSON))

	_, ledgerText := investigate.RenderVendorGapLedger(invRep)
	mustWrite(filepath.Join(outDir, "vendor-gap-ledger.txt"), ledgerText)
	fmt.Println(ledgerText)

	projEnv, projPayload, projHash, err := fix.ProjectStance(kr, builtBefore.PosturePayload, builtBefore.PostureSHA256, invRep,
		[]model.FixClass{model.FixClassHybridTLS, model.FixClassSSHHybridKEX, model.FixClassKeyPairing, model.FixClassLocalCA}, now)
	must(err)
	must(posture.SaveEnvelope(filepath.Join(outDir, "projection.dsse.json"), projEnv))
	fmt.Printf("==> 3. Paper projection signed (sha256: %s, is_projection=%t, resolved=%d items)\n\n",
		projHash[:16], projPayload.IsProjection, len(projPayload.ResolvedFindingIDs))

	// 7. APPLY CONFIRMED FIXES ACROSS ALL 5 FIX CLASSES + ROLLBACK DEMONSTRATION
	fmt.Println("==> 4. Applying confirmed fixes across Hosts, AWS, Azure, and GCP (plus broken-config rollback test)...")
	fixEng := fix.NewEngine(kr, providers)

	applyAndSave := func(name string, req fix.Request) {
		res, err := fixEng.Apply(ctx, req)
		must(err)
		must(posture.SaveEnvelope(filepath.Join(outDir, "fixes", name+".dsse.json"), res.Envelope))
		fmt.Printf("  [fix:%s] scope=%s class=%s outcome=%s rolled_back=%t\n",
			name, res.Payload.ScopeID, res.Payload.FixClass, res.Payload.Outcome, res.Payload.Validation.RolledBack)
	}

	// Host hybrid-tls (drive-c-finops nginx)
	applyAndSave("01-host-hybrid-tls", fix.Request{
		PostureHash: builtBefore.PostureSHA256, ScopeID: "drive-c-finops", ScopeType: model.ScopeTypeHost,
		FixClass: model.FixClassHybridTLS, Target: nginxC,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"}, Now: now,
	})
	// Host broken-config rollback demo (drive-d-legacy-erp)
	applyAndSave("02-host-broken-rollback", fix.Request{
		PostureHash: builtBefore.PostureSHA256, ScopeID: "drive-d-legacy-erp", ScopeType: model.ScopeTypeHost,
		FixClass: model.FixClassHybridTLS, Target: brokenD,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"}, Now: now,
	})
	// Host key-pairing (drive-e-signing-vault)
	applyAndSave("03-host-key-pairing", fix.Request{
		PostureHash: builtBefore.PostureSHA256, ScopeID: "drive-e-signing-vault", ScopeType: model.ScopeTypeHost,
		FixClass: model.FixClassKeyPairing, Target: fwKey,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"}, Now: now,
	})
	// Local ML-DSA dual-rooted CA (drive-f-db-cluster)
	applyAndSave("04-host-local-ca", fix.Request{
		PostureHash: builtBefore.PostureSHA256, ScopeID: "drive-f-db-cluster", ScopeType: model.ScopeTypeHost,
		FixClass: model.FixClassLocalCA, Target: filepath.Join(outDir, "local-ca"),
		CAPassphrase: "demo-operator-passphrase", CADualRoot: true, CertValidityDay: 90,
		Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"}, Now: now,
	})
	// AWS ALB hybrid TLS
	applyAndSave("05-aws-alb-hybrid-tls", fix.Request{
		PostureHash: builtBefore.PostureSHA256, ScopeID: "aws-prod-111122223333", ScopeType: model.ScopeTypeCloud,
		FixClass: model.FixClassHybridTLS, Target: "arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/prod-alb/abc/def",
		CloudScope: &scope.Clouds[0], Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"}, Now: now,
	})
	// Azure Application Gateway hybrid TLS
	applyAndSave("06-azure-agw-hybrid-tls", fix.Request{
		PostureHash: builtBefore.PostureSHA256, ScopeID: "azure-prod-sub-001", ScopeType: model.ScopeTypeCloud,
		FixClass: model.FixClassHybridTLS, Target: azureAGW,
		CloudScope: &scope.Clouds[1], Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"}, Now: now,
	})
	// GCP Compute SSL Policy hybrid TLS
	applyAndSave("07-gcp-sslpol-hybrid-tls", fix.Request{
		PostureHash: builtBefore.PostureSHA256, ScopeID: "gcp-prod-clinical", ScopeType: model.ScopeTypeCloud,
		FixClass: model.FixClassHybridTLS, Target: gcpSSLPol,
		CloudScope: &scope.Clouds[2], Confirmation: model.ConfirmationRecord{Confirmed: true, Channel: "cli"}, Now: now,
	})

	// 8. POST-FIX RE-SCAN & DRIFT DELTA
	fmt.Println("\n==> 5. Re-scanning full estate and generating Drift Delta...")
	scanAfter, err := scanEng.Run(ctx, scope)
	must(err)
	builtAfter, err := posture.BuildEstatePosture(kr, scanAfter, model.DefaultPostureExpiry(), now.Add(2*time.Minute))
	must(err)
	must(posture.SaveEnvelope(filepath.Join(outDir, "posture-after.dsse.json"), builtAfter.PostureEnvelope))
	mustWrite(filepath.Join(outDir, "posture-after.txt"), render.RenderHuman(builtAfter.PosturePayload, builtAfter.PostureSHA256))

	_, deltaText := render.RenderDelta(builtBefore.PosturePayload, builtBefore.PostureSHA256, builtAfter.PosturePayload, builtAfter.PostureSHA256)
	mustWrite(filepath.Join(outDir, "delta.txt"), deltaText)
	fmt.Println(deltaText)
}

func startMockAzureServer() (*httptest.Server, string) {
	var mu sync.Mutex
	curPolicy := "AppGwSslPolicy20220101"
	curMinTLS := "TLSv1_2"
	agwID := "/subscriptions/sub-demo-001/resourceGroups/rg-prod/providers/Microsoft.Network/applicationGateways/agw-edge-prod"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "Microsoft.KeyVault/vaults"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"id": "/subscriptions/sub-demo-001/vaults/kv-enterprise-prod", "name": "kv-enterprise-prod", "location": "eastus", "properties": map[string]any{"sku": map[string]string{"name": "premium"}}},
				},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "applicationGateways"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"id": agwID, "name": "agw-edge-prod", "location": "eastus", "properties": map[string]any{"sslPolicy": map[string]string{"policyName": curPolicy, "minProtocolVersion": curMinTLS}}},
				},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "storageAccounts"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"id": "/subscriptions/sub-demo-001/storageAccounts/stfinopsarchive", "name": "stfinopsarchive", "location": "eastus", "properties": map[string]any{"minimumTlsVersion": "TLS1_2", "encryption": map[string]string{"keySource": "Microsoft.KeyVault"}}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == agwID:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": agwID, "properties": map[string]any{"sslPolicy": map[string]string{"policyName": curPolicy, "minProtocolVersion": curMinTLS}},
			})
		case r.Method == http.MethodPatch && r.URL.Path == agwID:
			var body struct {
				Properties struct {
					SSLPolicy struct {
						PolicyName         string `json:"policyName"`
						MinProtocolVersion string `json:"minProtocolVersion"`
					} `json:"sslPolicy"`
				} `json:"properties"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			curPolicy = body.Properties.SSLPolicy.PolicyName
			curMinTLS = body.Properties.SSLPolicy.MinProtocolVersion
			_, _ = w.Write([]byte(`{"status":"updated"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, agwID
}

func startMockGCPServer() (*httptest.Server, string) {
	var mu sync.Mutex
	curProfile := "MODERN"
	curMinTLS := "TLS_1_2"
	polPath := "projects/gcp-demo-prod/global/sslPolicies/edge-tls-policy"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/projects/gcp-demo-prod/locations/us-central1/keyRings":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keyRings": []map[string]string{{"name": "projects/gcp-demo-prod/locations/us-central1/keyRings/clinical-ring"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/projects/gcp-demo-prod/locations/us-central1/keyRings/clinical-ring/cryptoKeys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cryptoKeys": []map[string]any{
					{"name": "projects/gcp-demo-prod/locations/us-central1/keyRings/clinical-ring/cryptoKeys/db-wrap-rsa", "purpose": "ASYMMETRIC_DECRYPT", "versionTemplate": map[string]string{"algorithm": "RSA_DECRYPT_OAEP_2048_SHA256"}},
					{"name": "projects/gcp-demo-prod/locations/us-central1/keyRings/clinical-ring/cryptoKeys/attestation-mldsa65", "purpose": "ASYMMETRIC_SIGN", "versionTemplate": map[string]string{"algorithm": "PQ_SIGN_ML_DSA_65"}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/projects/gcp-demo-prod/global/sslPolicies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]string{
					{"selfLink": polPath, "name": "edge-tls-policy", "profile": curProfile, "minTlsVersion": curMinTLS},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/storage/v1/b/gcp-clinical-archive":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "gcp-clinical-archive", "location": "US", "encryption": map[string]string{"defaultKmsKeyName": "projects/gcp-demo-prod/locations/us-central1/keyRings/clinical-ring/cryptoKeys/db-wrap-rsa"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/"+polPath:
			_ = json.NewEncoder(w).Encode(map[string]string{"profile": curProfile, "minTlsVersion": curMinTLS})
		case r.Method == http.MethodPatch && r.URL.Path == "/compute/v1/"+polPath:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			curProfile = body["profile"]
			curMinTLS = body["minTlsVersion"]
			_, _ = w.Write([]byte(`{"status":"DONE"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, polPath
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func mustWrite(path, content string) {
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	must(os.WriteFile(path, []byte(content), 0o644))
}

func mustEd25519KeyPEM() string {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	must(err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func mustECDSACert(cn string, lifetime time.Duration) (tls.Certificate, []byte) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Acme Demo Internal CA"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	must(err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	must(err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	must(err)
	return pair, certPEM
}

func mustRSACertPEM(cn string, lifetime time.Duration) []byte {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2002),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Acme Legacy Internal CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	must(err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func mustTLSListener(cert tls.Certificate, curves []tls.CurveID) net.Listener {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	must(err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln
}

func mustSSHListener(kexAlgs, hostKeyAlgs []string) net.Listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	writeList := func(dst []byte, s string) []byte {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		dst = append(dst, l[:]...)
		return append(dst, []byte(s)...)
	}
	payload := append([]byte{20}, make([]byte, 16)...)
	payload = writeList(payload, strings.Join(kexAlgs, ","))
	payload = writeList(payload, strings.Join(hostKeyAlgs, ","))
	for i := 0; i < 8; i++ {
		payload = writeList(payload, "none")
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	padLen := 8 - ((len(payload) + 5) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	pkt := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(pkt[:4], pktLen)
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.9_demo\r\n"))
				_, _ = conn.Write(pkt)
				buf := make([]byte, 128)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()
	return ln
}

func mustBlockedListener() net.Listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}
	}()
	return ln
}

func closedLoopbackAddr() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}
