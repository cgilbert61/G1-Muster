package scan

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// ProbeResult captures the outcome of probing one declared TLS or SSH endpoint.
type ProbeResult struct {
	Target     model.EndpointTarget
	Reachable  bool
	Blocked    bool
	Err        string
	Findings   []model.Finding
	HybridLive bool
}

// ProbeEndpoint probes a declared TLS or SSH endpoint using dialFn (or default net.Dialer).
func ProbeEndpoint(ctx context.Context, scopeID string, ep model.EndpointTarget, dialFn DialFunc) ProbeResult {
	return ProbeEndpointWithLatency(ctx, scopeID, ep, dialFn, LatencyOptions{})
}

// ProbeEndpointWithLatency probes a declared TLS or SSH endpoint and attaches a deterministic
// measured PQC handshake latency estimate using the observed certificate chain and TCP RTT.
func ProbeEndpointWithLatency(ctx context.Context, scopeID string, ep model.EndpointTarget, dialFn DialFunc, latOpts LatencyOptions) ProbeResult {
	if dialFn == nil {
		d := &net.Dialer{Timeout: 4 * time.Second}
		dialFn = d.DialContext
	}
	switch ep.Protocol {
	case "tls":
		return probeTLS(ctx, scopeID, ep, dialFn, latOpts)
	case "ssh":
		return probeSSH(ctx, scopeID, ep, dialFn)
	default:
		return ProbeResult{Target: ep, Err: fmt.Sprintf("unsupported protocol %q", ep.Protocol)}
	}
}

func probeTLS(ctx context.Context, scopeID string, ep model.EndpointTarget, dialFn DialFunc, latOpts LatencyOptions) ProbeResult {
	res := ProbeResult{Target: ep}
	dialStart := time.Now()
	rawConn, err := dialFn(ctx, "tcp", ep.Address)
	dialRTTMs := float64(time.Since(dialStart).Microseconds()) / 1000.0
	if err != nil {
		res.Reachable = false
		res.Err = err.Error()
		return res
	}
	res.Reachable = true

	serverName := ep.SNI
	if serverName == "" {
		host, _, splitErr := net.SplitHostPort(ep.Address)
		if splitErr == nil {
			serverName = host
		}
	}

	tlsCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // Probing cryptographic parameters of declared estate endpoints
		MinVersion:         tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}

	_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))
	tlsConn := tls.Client(rawConn, tlsCfg)
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		// TCP connected but handshake failed/reset -> blocked probe, MUST class unknown (never guessed)
		res.Blocked = true
		res.Err = err.Error()
		res.Findings = append(res.Findings, model.Finding{
			ID:            fmt.Sprintf("probe-%s-blocked", ep.ID),
			ScopeID:       scopeID,
			ScopeType:     model.ScopeTypeNetwork,
			Target:        ep.Address,
			Category:      "tls-endpoint",
			Summary:       fmt.Sprintf("TLS probe to %s was blocked or reset (%v); classified unknown", ep.Address, err),
			Class:         model.ClassUnknown,
			ExposureClass: model.ExposureHarvestableNow,
			Evidence: model.Evidence{
				Source:   "tls-probe",
				Observed: "handshake-blocked: " + err.Error(),
			},
		})
		return res
	}

	st := tlsConn.ConnectionState()
	kexName := curveIDName(st.CurveID)
	hybridNeg := st.CurveID == tls.X25519MLKEM768
	hybridOffered := hybridNeg
	res.HybridLive = hybridNeg

	kexClass := model.ClassClassicalOnly
	if hybridNeg {
		kexClass = model.ClassHybrid
	}

	var latEst *model.HandshakeLatencyEstimate
	if len(st.PeerCertificates) > 0 {
		latEst = EstimateHandshakeLatency(LatencyInput{
			Basis:         "measured",
			Certs:         CertSpecsFromX509(st.PeerCertificates),
			MeasuredRTTMs: &dialRTTMs,
			Options:       latOpts,
		})
	}

	kexFinding := model.Finding{
		ID:               fmt.Sprintf("probe-%s-kex", ep.ID),
		ScopeID:          scopeID,
		ScopeType:        model.ScopeTypeNetwork,
		Target:           ep.Address,
		Category:         "tls-endpoint",
		Summary:          fmt.Sprintf("TLS %s endpoint negotiated %s (hybrid=%t)", tlsVersionName(st.Version), kexName, hybridNeg),
		Class:            kexClass,
		ExposureClass:    model.ExposureHarvestableNow,
		HandshakeLatency: latEst,
		Evidence: model.Evidence{
			Source:           "tls-probe",
			Observed:         fmt.Sprintf("%s / %s", tlsVersionName(st.Version), kexName),
			KEXGroup:         kexName,
			HybridOffered:    &hybridOffered,
			HybridNegotiated: &hybridNeg,
			MinTLSVersion:    tlsVersionName(st.Version),
			Details: map[string]string{
				"cipher_suite": tls.CipherSuiteName(st.CipherSuite),
				"linked_to":    ep.LinkedTo,
			},
		},
	}
	res.Findings = append(res.Findings, kexFinding)

	// Inspect leaf certificate chain algorithm and expiry
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		keyType, keySize := pubKeyInfo(leaf.PublicKey)
		res.Findings = append(res.Findings, model.Finding{
			ID:            fmt.Sprintf("probe-%s-cert", ep.ID),
			ScopeID:       scopeID,
			ScopeType:     model.ScopeTypeNetwork,
			Target:        ep.Address,
			Category:      "certificate",
			Summary:       fmt.Sprintf("TLS leaf certificate %s (%s %d-bit, sig=%s)", leaf.Subject.CommonName, keyType, keySize, leaf.SignatureAlgorithm),
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureForgeLater,
			Evidence: model.Evidence{
				Source:    "tls-probe",
				Algorithm: leaf.SignatureAlgorithm.String(),
				KeyType:   keyType,
				KeySize:   keySize,
				Issuer:    leaf.Issuer.CommonName,
				ExpiresAt: leaf.NotAfter.UTC().Format(time.RFC3339),
			},
		})
	}

	return res
}

func probeSSH(ctx context.Context, scopeID string, ep model.EndpointTarget, dialFn DialFunc) ProbeResult {
	res := ProbeResult{Target: ep}
	conn, err := dialFn(ctx, "tcp", ep.Address)
	if err != nil {
		res.Reachable = false
		res.Err = err.Error()
		return res
	}
	defer conn.Close()
	res.Reachable = true
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	_, _ = conn.Write([]byte("SSH-2.0-G1MusterProbe\r\n"))

	r := bufio.NewReader(conn)
	banner, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(banner, "SSH-") {
		res.Blocked = true
		res.Err = fmt.Sprintf("invalid SSH banner: %v", err)
		res.Findings = append(res.Findings, model.Finding{
			ID:            fmt.Sprintf("probe-%s-blocked", ep.ID),
			ScopeID:       scopeID,
			ScopeType:     model.ScopeTypeNetwork,
			Target:        ep.Address,
			Category:      "ssh-endpoint",
			Summary:       fmt.Sprintf("SSH probe to %s failed banner read; classified unknown", ep.Address),
			Class:         model.ClassUnknown,
			ExposureClass: model.ExposureHarvestableNow,
			Evidence:      model.Evidence{Source: "ssh-probe", Observed: "blocked: " + res.Err},
		})
		return res
	}

	kexAlgs, hostKeyAlgs, err := readSSHKexInit(r)
	if err != nil {
		res.Blocked = true
		res.Err = err.Error()
		res.Findings = append(res.Findings, model.Finding{
			ID:            fmt.Sprintf("probe-%s-blocked", ep.ID),
			ScopeID:       scopeID,
			ScopeType:     model.ScopeTypeNetwork,
			Target:        ep.Address,
			Category:      "ssh-endpoint",
			Summary:       fmt.Sprintf("SSH KEXINIT probe to %s failed (%v); classified unknown", ep.Address, err),
			Class:         model.ClassUnknown,
			ExposureClass: model.ExposureHarvestableNow,
			Evidence:      model.Evidence{Source: "ssh-probe", Observed: "kexinit-blocked: " + err.Error()},
		})
		return res
	}

	hybridKEX := hasHybridSSHKEX(kexAlgs)
	res.HybridLive = hybridKEX
	kexClass := model.ClassClassicalOnly
	if hybridKEX {
		kexClass = model.ClassHybrid
	}

	res.Findings = append(res.Findings, model.Finding{
		ID:            fmt.Sprintf("probe-%s-kex", ep.ID),
		ScopeID:       scopeID,
		ScopeType:     model.ScopeTypeNetwork,
		Target:        ep.Address,
		Category:      "ssh-endpoint",
		Summary:       fmt.Sprintf("SSH endpoint KEX algorithms: %s (hybrid=%t)", strings.Join(kexAlgs, ","), hybridKEX),
		Class:         kexClass,
		ExposureClass: model.ExposureHarvestableNow,
		Evidence: model.Evidence{
			Source:        "ssh-probe",
			Observed:      strings.Join(kexAlgs, ","),
			KEXGroup:      strings.Join(kexAlgs, ","),
			HybridOffered: &hybridKEX,
			Details: map[string]string{
				"host_key_algorithms": strings.Join(hostKeyAlgs, ","),
				"banner":              strings.TrimSpace(banner),
			},
		},
	})
	return res
}

func readSSHKexInit(r io.Reader) ([]string, []string, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, nil, err
	}
	pktLen := binary.BigEndian.Uint32(header[:4])
	padLen := header[4]
	if pktLen < 20 || pktLen > 65536 {
		return nil, nil, fmt.Errorf("unexpected SSH packet length %d", pktLen)
	}
	bodyLen := int(pktLen) - 1
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, nil, err
	}
	payloadEnd := bodyLen - int(padLen)
	if payloadEnd < 17 || body[0] != 20 {
		return nil, nil, errors.New("packet is not SSH_MSG_KEXINIT")
	}
	payload := body[17:payloadEnd] // skip msg type (1) + cookie (16)
	readList := func(b []byte) ([]string, []byte, error) {
		if len(b) < 4 {
			return nil, nil, io.ErrUnexpectedEOF
		}
		l := int(binary.BigEndian.Uint32(b[:4]))
		if len(b) < 4+l {
			return nil, nil, io.ErrUnexpectedEOF
		}
		s := string(b[4 : 4+l])
		var out []string
		if s != "" {
			out = strings.Split(s, ",")
		}
		return out, b[4+l:], nil
	}
	kexAlgs, rest, err := readList(payload)
	if err != nil {
		return nil, nil, err
	}
	hostKeyAlgs, _, err := readList(rest)
	if err != nil {
		return nil, nil, err
	}
	return kexAlgs, hostKeyAlgs, nil
}

func hasHybridSSHKEX(algs []string) bool {
	for _, a := range algs {
		lower := strings.ToLower(strings.TrimSpace(a))
		if strings.Contains(lower, "mlkem768x25519") || strings.Contains(lower, "sntrup761x25519") {
			return true
		}
	}
	return false
}

func curveIDName(c tls.CurveID) string {
	switch c {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return fmt.Sprintf("0x%04x", uint16(c))
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func pubKeyInfo(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return "UNKNOWN", 0
	}
}

func parseCertFile(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	if c, err := x509.ParseCertificate(raw); err == nil {
		return []*x509.Certificate{c}, nil
	}
	rest := raw
	for len(rest) > 0 {
		idx := strings.Index(string(rest), "-----BEGIN CERTIFICATE-----")
		if idx < 0 {
			break
		}
		rest = rest[idx:]
		endIdx := strings.Index(string(rest), "-----END CERTIFICATE-----")
		if endIdx < 0 {
			break
		}
		block := rest[:endIdx+len("-----END CERTIFICATE-----")]
		rest = rest[endIdx+len("-----END CERTIFICATE-----"):]
		c, err := parseSinglePEMCert(block)
		if err == nil {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("no valid X.509 certificate found")
	}
	return certs, nil
}
