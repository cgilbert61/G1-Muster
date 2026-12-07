package fixtures

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// Estate encapsulates the complete Step 0 deterministic test estate fixture:
// - Two Linux host roots (host-modern with OpenSSL 3.5+, host-legacy with OpenSSL 3.0 + broken config)
// - One AWS test account configuration set (MockAWSProvider)
// - One declared network range with planted TLS/SSH/unreachable/blocked endpoints
type Estate struct {
	RootDir           string
	ModernHostRoot    string
	LegacyHostRoot    string
	BrokenConfigPath  string
	ModernNginxPath   string
	ModernSSHDPath    string
	ModernSigningKey  string
	AWS               *MockAWSProvider
	Scope             model.ScopeDeclaration

	ClassicalTLSAddr  string
	HybridTLSAddr     string
	ClassicalSSHAddr  string
	BlockedProbeAddr  string
	UnreachableAddr   string

	closers []func()
}

// StartEstate boots all ephemeral loopback listeners and writes the fixture Linux host roots.
func StartEstate(baseDir string) (*Estate, error) {
	if baseDir == "" {
		var err error
		baseDir, err = os.MkdirTemp("", "muster-fixture-estate-*")
		if err != nil {
			return nil, err
		}
	}
	e := &Estate{
		RootDir:        baseDir,
		ModernHostRoot: filepath.Join(baseDir, "host-modern"),
		LegacyHostRoot: filepath.Join(baseDir, "host-legacy"),
	}

	tlsCert, certPEM, err := generateSelfSignedECDSACert("fixture.estate.local", 365*24*time.Hour)
	if err != nil {
		e.Close()
		return nil, err
	}

	// 1. Live classical-only TLS 1.3 endpoint (harvestable-now KEX gap + linked to CloudFront for disagreement)
	classicalTLS, err := startTLSServer(tlsCert, []tls.CurveID{tls.X25519, tls.CurveP256})
	if err != nil {
		e.Close()
		return nil, err
	}
	e.ClassicalTLSAddr = classicalTLS.Addr().String()
	e.closers = append(e.closers, func() { _ = classicalTLS.Close() })

	// 2. Live hybrid TLS 1.3 endpoint (X25519MLKEM768)
	hybridTLS, err := startTLSServer(tlsCert, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	if err != nil {
		e.Close()
		return nil, err
	}
	e.HybridTLSAddr = hybridTLS.Addr().String()
	e.closers = append(e.closers, func() { _ = hybridTLS.Close() })

	// 3. Live SSH endpoint advertising classical KEX only
	sshLn, err := startMockSSHServer([]string{"curve25519-sha256", "diffie-hellman-group14-sha256"}, []string{"ssh-ed25519"})
	if err != nil {
		e.Close()
		return nil, err
	}
	e.ClassicalSSHAddr = sshLn.Addr().String()
	e.closers = append(e.closers, func() { _ = sshLn.Close() })

	// 4. Blocked probe endpoint (accepts TCP and immediately closes/resets -> must class unknown)
	blockedLn, err := startBlockedEndpoint()
	if err != nil {
		e.Close()
		return nil, err
	}
	e.BlockedProbeAddr = blockedLn.Addr().String()
	e.closers = append(e.closers, func() { _ = blockedLn.Close() })

	// 5. Unreachable address (allocate an ephemeral port then close it immediately)
	unreachLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.Close()
		return nil, err
	}
	e.UnreachableAddr = unreachLn.Addr().String()
	_ = unreachLn.Close()

	// 6. Populate Linux host-modern (OpenSSL 3.5+, OpenSSH 9.9+, valid nginx/sshd configs, long-lived signing key)
	if err := e.populateModernHost(certPEM); err != nil {
		e.Close()
		return nil, err
	}

	// 7. Populate Linux host-legacy (OpenSSL 3.0.13, older OpenSSH, deliberately broken config)
	if err := e.populateLegacyHost(certPEM); err != nil {
		e.Close()
		return nil, err
	}

	// 8. AWS test account fixture (CloudFront linked to ClassicalTLSAddr -> configured-vs-observed disagreement)
	e.AWS = NewMockAWSProvider(e.ClassicalTLSAddr)

	// 9. Build the declared estate scope
	e.Scope = model.ScopeDeclaration{
		EstateName: "g1-muster-fixture-estate",
		DeclaredBy: "operator@fixture.local",
		DeclaredAt: time.Now().UTC().Format(time.RFC3339),
		Hosts: []model.HostScope{
			{
				ID:        "host-modern",
				LocalRoot: e.ModernHostRoot,
				ConfigPaths: []string{
					e.ModernNginxPath,
					e.ModernSSHDPath,
				},
				CertPaths:   []string{filepath.Join(e.ModernHostRoot, "etc", "ssl", "certs", "internal.pem")},
				SigningKeys: []string{e.ModernSigningKey},
			},
			{
				ID:        "host-legacy",
				LocalRoot: e.LegacyHostRoot,
				ConfigPaths: []string{
					filepath.Join(e.LegacyHostRoot, "etc", "nginx", "nginx.conf"),
					e.BrokenConfigPath,
					filepath.Join(e.LegacyHostRoot, "etc", "ssh", "sshd_config"),
				},
				CertPaths: []string{filepath.Join(e.LegacyHostRoot, "etc", "ssl", "certs", "legacy.pem")},
			},
			{
				ID:      "host-unreachable",
				Address: e.UnreachableAddr,
				SSHUser: "muster",
			},
		},
		Networks: []model.NetworkScope{
			{
				ID:    "net-fixture-range",
				CIDRs: []string{"127.0.0.1/32"},
				Endpoints: []model.EndpointTarget{
					{
						ID:       "ep-tls-classical",
						Address:  e.ClassicalTLSAddr,
						Protocol: "tls",
						SNI:      "fixture.estate.local",
						LinkedTo: "arn:aws:cloudfront::111122223333:distribution/EDFDVBD6EXAMPLE",
					},
					{
						ID:       "ep-tls-hybrid",
						Address:  e.HybridTLSAddr,
						Protocol: "tls",
						SNI:      "fixture.estate.local",
					},
					{
						ID:       "ep-ssh-classical",
						Address:  e.ClassicalSSHAddr,
						Protocol: "ssh",
					},
					{
						ID:       "ep-blocked-probe",
						Address:  e.BlockedProbeAddr,
						Protocol: "tls",
						SNI:      "blocked.estate.local",
					},
				},
			},
		},
		Clouds: []model.CloudScope{
			{
				ID:        "aws-fixture-acct",
				Provider:  "aws",
				AccountID: "111122223333",
				Regions:   []string{"us-east-1"},
			},
		},
		Unscoped: []string{
			"corporate-workstations (out of scope: Windows/macOS)",
			"third-party-saas-tenants (not operator estate)",
		},
	}

	return e, nil
}

// Close shuts down all ephemeral fixture listeners.
func (e *Estate) Close() {
	for _, fn := range e.closers {
		fn()
	}
	e.closers = nil
}

func (e *Estate) populateModernHost(certPEM []byte) error {
	dirs := []string{
		filepath.Join(e.ModernHostRoot, "etc", "nginx"),
		filepath.Join(e.ModernHostRoot, "etc", "ssh"),
		filepath.Join(e.ModernHostRoot, "etc", "ssl", "certs"),
		filepath.Join(e.ModernHostRoot, "etc", "muster", "keys"),
		filepath.Join(e.ModernHostRoot, ".muster-cap"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	// Stack capability marker (simulating probed `openssl list -kem-algorithms` and `ssh -Q kex`)
	if err := os.WriteFile(filepath.Join(e.ModernHostRoot, ".muster-cap", "openssl_kem.txt"), []byte("X25519MLKEM768\nML-KEM-768\nML-KEM-1024\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(e.ModernHostRoot, ".muster-cap", "ssh_kex.txt"), []byte("mlkem768x25519-sha256\nsntrup761x25519-sha512\ncurve25519-sha256\n"), 0o644); err != nil {
		return err
	}

	e.ModernNginxPath = filepath.Join(e.ModernHostRoot, "etc", "nginx", "nginx.conf")
	nginxCfg := `server {
    listen 443 ssl;
    server_name modern.estate.local;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:secp256r1;
}
`
	if err := os.WriteFile(e.ModernNginxPath, []byte(nginxCfg), 0o644); err != nil {
		return err
	}

	e.ModernSSHDPath = filepath.Join(e.ModernHostRoot, "etc", "ssh", "sshd_config")
	sshdCfg := `Port 22
PermitRootLogin no
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
HostKey /etc/ssh/ssh_host_ed25519_key
`
	if err := os.WriteFile(e.ModernSSHDPath, []byte(sshdCfg), 0o644); err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(e.ModernHostRoot, "etc", "ssl", "certs", "internal.pem"), certPEM, 0o644); err != nil {
		return err
	}

	// Long-lived classical signing key (forge-later fixture)
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	e.ModernSigningKey = filepath.Join(e.ModernHostRoot, "etc", "muster", "keys", "release-signing.key")
	return os.WriteFile(e.ModernSigningKey, keyPEM, 0o600)
}

func (e *Estate) populateLegacyHost(certPEM []byte) error {
	dirs := []string{
		filepath.Join(e.LegacyHostRoot, "etc", "nginx"),
		filepath.Join(e.LegacyHostRoot, "etc", "ssh"),
		filepath.Join(e.LegacyHostRoot, "etc", "ssl", "certs"),
		filepath.Join(e.LegacyHostRoot, ".muster-cap"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	// OpenSSL 3.0.13 capability probe: no ML-KEM algorithms available
	if err := os.WriteFile(filepath.Join(e.LegacyHostRoot, ".muster-cap", "openssl_kem.txt"), []byte("# no hybrid ML-KEM providers in OpenSSL 3.0.13\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(e.LegacyHostRoot, ".muster-cap", "ssh_kex.txt"), []byte("curve25519-sha256\ndiffie-hellman-group14-sha256\n"), 0o644); err != nil {
		return err
	}

	legacyNginx := `server {
    listen 443 ssl;
    server_name legacy.estate.local;
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve secp256r1;
}
`
	if err := os.WriteFile(filepath.Join(e.LegacyHostRoot, "etc", "nginx", "nginx.conf"), []byte(legacyNginx), 0o644); err != nil {
		return err
	}

	// Deliberately broken config fixture (unclosed brace + invalid directive -> fails validator)
	e.BrokenConfigPath = filepath.Join(e.LegacyHostRoot, "etc", "nginx", "broken.conf")
	brokenNginx := `server {
    listen 443 ssl;
    server_name broken.estate.local;
    INVALID_DIRECTIVE_SYNTAX_ERROR
    ssl_protocols TLSv1.2;
`
	if err := os.WriteFile(e.BrokenConfigPath, []byte(brokenNginx), 0o644); err != nil {
		return err
	}

	legacySSHD := `Port 22
KexAlgorithms curve25519-sha256
`
	if err := os.WriteFile(filepath.Join(e.LegacyHostRoot, "etc", "ssh", "sshd_config"), []byte(legacySSHD), 0o644); err != nil {
		return err
	}

	// Long-lived RSA-2048 cert (10-year lifetime -> forge-later)
	rsaPEM, err := generateSelfSignedRSACertPEM("legacy.estate.local", 10*365*24*time.Hour)
	if err != nil {
		return err
	}
	_ = certPEM
	return os.WriteFile(filepath.Join(e.LegacyHostRoot, "etc", "ssl", "certs", "legacy.pem"), rsaPEM, 0o644)
}

func generateSelfSignedECDSACert(cn string, lifetime time.Duration) (tls.Certificate, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Fixture Internal CA"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return pair, certPEM, nil
}

func generateSelfSignedRSACertPEM(cn string, lifetime time.Duration) ([]byte, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2002),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Fixture Legacy Internal CA"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func startTLSServer(cert tls.Certificate, curves []tls.CurveID) (net.Listener, error) {
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	return ln, nil
}

// startMockSSHServer answers SSH clients with a valid SSH-2.0 banner and SSH_MSG_KEXINIT packet.
func startMockSSHServer(kexAlgs, hostKeyAlgs []string) (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	kexPacket := buildSSHKexInitPacket(kexAlgs, hostKeyAlgs)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.9_fixture\r\n"))
				_, _ = c.Write(kexPacket)
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
			}(conn)
		}
	}()
	return ln, nil
}

func buildSSHKexInitPacket(kexAlgs, hostKeyAlgs []string) []byte {
	join := func(list []string) string {
		out := ""
		for i, s := range list {
			if i > 0 {
				out += ","
			}
			out += s
		}
		return out
	}
	writeNameList := func(dst []byte, s string) []byte {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		dst = append(dst, l[:]...)
		return append(dst, []byte(s)...)
	}

	payload := make([]byte, 0, 256)
	payload = append(payload, 20) // SSH_MSG_KEXINIT
	payload = append(payload, make([]byte, 16)...) // cookie
	payload = writeNameList(payload, join(kexAlgs))
	payload = writeNameList(payload, join(hostKeyAlgs))
	// Remaining 8 name-lists (ciphers, macs, compression, languages)
	for i := 0; i < 8; i++ {
		payload = writeNameList(payload, "none")
	}
	payload = append(payload, 0)           // first_kex_packet_follows = false
	payload = append(payload, 0, 0, 0, 0)  // reserved

	// Binary packet framing: uint32 packet_length | byte padding_length | payload | padding
	padLen := 8 - ((len(payload) + 5) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	pkt := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(pkt[:4], pktLen)
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)
	return pkt
}

func startBlockedEndpoint() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Simulate firewall / middlebox resetting or dropping TLS handshake immediately
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = conn.Close()
		}
	}()
	return ln, nil
}

// String returns a concise summary of the fixture estate endpoints.
func (e *Estate) String() string {
	return fmt.Sprintf("Estate{modern=%s, legacy=%s, tlsClassical=%s, tlsHybrid=%s, ssh=%s, blocked=%s, unreachable=%s}",
		e.ModernHostRoot, e.LegacyHostRoot, e.ClassicalTLSAddr, e.HybridTLSAddr, e.ClassicalSSHAddr, e.BlockedProbeAddr, e.UnreachableAddr)
}
