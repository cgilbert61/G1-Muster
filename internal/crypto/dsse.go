package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Family DSSE Dual-Signing Contract constants (December 7, 2026 build).
const (
	AlgEd25519 = "Ed25519"
	AlgMLDSA65 = "ML-DSA-65"

	SigningProfileDual = "dual:ed25519+ml-dsa-65"

	SignatureBasisDualVerified       = "dual-verified"
	SignatureBasisSingleVerified     = "single-verified"
	SignatureBasisDualRequired       = "dual-required"
	SignatureBasisDualMissingMLDSA   = "dual-missing-mldsa"
	SignatureBasisDualMissingEd25519 = "dual-missing-ed25519"
	SignatureBasisDualInvalidMLDSA   = "dual-invalid-mldsa"
	SignatureBasisDualInvalidEd25519 = "dual-invalid-ed25519"
	SignatureBasisSingleInvalid      = "single-invalid"
	SignatureBasisUnsupportedProfile = "unsupported-signing-profile"
)

// DSSESignature is one signature entry in a DSSE v1.0 envelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Alg   string `json:"alg,omitempty"` // "Ed25519" or "ML-DSA-65"
	Sig   string `json:"sig"`           // standard base64
}

// DSSEEnvelope is a DSSE v1.0 envelope compatible with the G1 family dual-signing contract.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // standard base64(JCS(payload))
	Signatures  []DSSESignature `json:"signatures"`
}

// VerifyResult captures verified key IDs, signing_profile, and the explicit signature_basis.
type VerifyResult struct {
	KeyID          string `json:"key_id,omitempty"`
	MLDSAKeyID     string `json:"mldsa_key_id,omitempty"`
	SigningProfile string `json:"signing_profile,omitempty"`
	SignatureBasis string `json:"signature_basis"`
	PayloadSHA256  string `json:"payload_sha256,omitempty"`
}

// Ed25519KeyPair holds an Ed25519 signing keypair.
type Ed25519KeyPair struct {
	KeyID      string
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
}

// MLDSAKeyPair holds a final FIPS 204 ML-DSA-65 signing keypair.
type MLDSAKeyPair struct {
	KeyID      string
	PrivateKey *mldsa65.PrivateKey
	PublicKey  *mldsa65.PublicKey
	PublicRaw  []byte
}

// PublicKeyBundle is the serializable public-key set used to verify Muster records offline.
type PublicKeyBundle struct {
	Ed25519Keys map[string]string `json:"ed25519_keys"` // keyid -> base64(32B pub)
	MLDSA65Keys map[string]string `json:"mldsa65_keys"` // keyid -> base64(1952B pub)
}

// KeyFile is the on-disk JSON format for an operator's dual signing keypair.
type KeyFile struct {
	Ed25519KeyID   string `json:"ed25519_key_id"`
	Ed25519PrivB64 string `json:"ed25519_priv_b64"`
	Ed25519PubB64  string `json:"ed25519_pub_b64"`
	MLDSA65KeyID   string `json:"mldsa65_key_id"`
	MLDSA65PrivB64 string `json:"mldsa65_priv_b64"`
	MLDSA65PubB64  string `json:"mldsa65_pub_b64"`
}

// KeyRing manages active and trusted Ed25519 + ML-DSA-65 keys for signing and verification.
type KeyRing struct {
	mu      sync.RWMutex
	activeE *Ed25519KeyPair
	activeP *MLDSAKeyPair
	edPubs  map[string]ed25519.PublicKey
	pqPubs  map[string]*mldsa65.PublicKey
}

// Ed25519KeyThumbprint returns a deterministic thumbprint for an Ed25519 public key.
func Ed25519KeyThumbprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

// MLDSAKeyThumbprint returns a deterministic thumbprint for an ML-DSA-65 public key.
func MLDSAKeyThumbprint(pubRaw []byte) string {
	sum := sha256.Sum256(pubRaw)
	return "mldsa65:" + hex.EncodeToString(sum[:8])
}

// GenerateKeyRing creates a fresh Ed25519 + ML-DSA-65 (FIPS 204) dual signing keyring.
func GenerateKeyRing() (*KeyRing, error) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	edKP := &Ed25519KeyPair{
		KeyID:      Ed25519KeyThumbprint(edPub),
		PrivateKey: edPriv,
		PublicKey:  edPub,
	}
	pqPub, pqPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ml-dsa-65 key: %w", err)
	}
	pqRaw, err := pqPub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ml-dsa-65 pubkey: %w", err)
	}
	pqKP := &MLDSAKeyPair{
		KeyID:      MLDSAKeyThumbprint(pqRaw),
		PrivateKey: pqPriv,
		PublicKey:  pqPub,
		PublicRaw:  pqRaw,
	}
	return &KeyRing{
		activeE: edKP,
		activeP: pqKP,
		edPubs:  map[string]ed25519.PublicKey{edKP.KeyID: edPub},
		pqPubs:  map[string]*mldsa65.PublicKey{pqKP.KeyID: pqPub},
	}, nil
}

// NewVerifierKeyRing constructs a verify-only KeyRing from a PublicKeyBundle.
func NewVerifierKeyRing(bundle PublicKeyBundle) (*KeyRing, error) {
	kr := &KeyRing{
		edPubs: make(map[string]ed25519.PublicKey),
		pqPubs: make(map[string]*mldsa65.PublicKey),
	}
	for kid, b64 := range bundle.Ed25519Keys {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid ed25519 public key %q", kid)
		}
		kr.edPubs[kid] = ed25519.PublicKey(raw)
	}
	for kid, b64 := range bundle.MLDSA65Keys {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) != mldsa65.PublicKeySize {
			return nil, fmt.Errorf("invalid ml-dsa-65 public key %q", kid)
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(raw); err != nil {
			return nil, fmt.Errorf("unmarshal ml-dsa-65 public key %q: %w", kid, err)
		}
		kr.pqPubs[kid] = &pk
	}
	return kr, nil
}

// SaveKeyFile persists the active dual keypair to disk with 0600 permissions atomically.
func (kr *KeyRing) SaveKeyFile(path string) error {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if kr.activeE == nil || kr.activeP == nil {
		return errors.New("keyring has no active dual signing keys")
	}
	pqPrivRaw, err := kr.activeP.PrivateKey.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal ml-dsa-65 private key: %w", err)
	}
	kf := KeyFile{
		Ed25519KeyID:   kr.activeE.KeyID,
		Ed25519PrivB64: base64.StdEncoding.EncodeToString(kr.activeE.PrivateKey),
		Ed25519PubB64:  base64.StdEncoding.EncodeToString(kr.activeE.PublicKey),
		MLDSA65KeyID:   kr.activeP.KeyID,
		MLDSA65PrivB64: base64.StdEncoding.EncodeToString(pqPrivRaw),
		MLDSA65PubB64:  base64.StdEncoding.EncodeToString(kr.activeP.PublicRaw),
	}
	data, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadKeyFile loads an operator's dual signing keypair from disk.
func LoadKeyFile(path string) (*KeyRing, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf KeyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("parse key file %s: %w", path, err)
	}
	edPrivRaw, err := base64.StdEncoding.DecodeString(kf.Ed25519PrivB64)
	if err != nil || len(edPrivRaw) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key in key file")
	}
	edPriv := ed25519.PrivateKey(edPrivRaw)
	edPub := edPriv.Public().(ed25519.PublicKey)
	edKID := kf.Ed25519KeyID
	if edKID == "" {
		edKID = Ed25519KeyThumbprint(edPub)
	}

	pqPrivRaw, err := base64.StdEncoding.DecodeString(kf.MLDSA65PrivB64)
	if err != nil {
		return nil, errors.New("invalid ml-dsa-65 private key in key file")
	}
	var pqPriv mldsa65.PrivateKey
	if err := pqPriv.UnmarshalBinary(pqPrivRaw); err != nil {
		return nil, fmt.Errorf("unmarshal ml-dsa-65 private key: %w", err)
	}
	pqPub := pqPriv.Public().(*mldsa65.PublicKey)
	pqPubRaw, err := pqPub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	pqKID := kf.MLDSA65KeyID
	if pqKID == "" {
		pqKID = MLDSAKeyThumbprint(pqPubRaw)
	}

	return &KeyRing{
		activeE: &Ed25519KeyPair{KeyID: edKID, PrivateKey: edPriv, PublicKey: edPub},
		activeP: &MLDSAKeyPair{KeyID: pqKID, PrivateKey: &pqPriv, PublicKey: pqPub, PublicRaw: pqPubRaw},
		edPubs:  map[string]ed25519.PublicKey{edKID: edPub},
		pqPubs:  map[string]*mldsa65.PublicKey{pqKID: pqPub},
	}, nil
}

// LoadOrCreateKeyFile loads an existing key file or creates a fresh dual keypair at path.
func LoadOrCreateKeyFile(path string) (*KeyRing, error) {
	if _, err := os.Stat(path); err == nil {
		return LoadKeyFile(path)
	}
	kr, err := GenerateKeyRing()
	if err != nil {
		return nil, err
	}
	if err := kr.SaveKeyFile(path); err != nil {
		return nil, err
	}
	return kr, nil
}

// PublicBundle exports the public keys in the keyring for offline verification.
func (kr *KeyRing) PublicBundle() PublicKeyBundle {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	b := PublicKeyBundle{
		Ed25519Keys: make(map[string]string, len(kr.edPubs)),
		MLDSA65Keys: make(map[string]string, len(kr.pqPubs)),
	}
	for kid, pub := range kr.edPubs {
		b.Ed25519Keys[kid] = base64.StdEncoding.EncodeToString(pub)
	}
	for kid, pub := range kr.pqPubs {
		raw, err := pub.MarshalBinary()
		if err == nil {
			b.MLDSA65Keys[kid] = base64.StdEncoding.EncodeToString(raw)
		}
	}
	return b
}

// SavePublicBundle writes the public keys to path as JSON.
func (kr *KeyRing) SavePublicBundle(path string) error {
	data, err := json.MarshalIndent(kr.PublicBundle(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// LoadPublicBundle reads a PublicKeyBundle JSON file and returns a verify-only KeyRing.
func LoadPublicBundle(path string) (*KeyRing, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b PublicKeyBundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parse public bundle %s: %w", path, err)
	}
	return NewVerifierKeyRing(b)
}

// DSSEPAE computes DSSE v1.0 Pre-Authentication Encoding bytes.
func DSSEPAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, []byte(prefix)...)
	out = append(out, payload...)
	return out
}

// SignStructDual canonicalizes payloadObj with RFC 8785 JCS and signs it with both Ed25519 and ML-DSA-65 (FIPS 204, ctx = nil).
func (kr *KeyRing) SignStructDual(payloadType string, payloadObj any) (DSSEEnvelope, string, error) {
	canon, err := CanonicalizeStruct(payloadObj)
	if err != nil {
		return DSSEEnvelope{}, "", err
	}
	env, err := kr.SignDSSEDual(payloadType, canon)
	if err != nil {
		return DSSEEnvelope{}, "", err
	}
	return env, SHA256Hex(canon), nil
}

// SignDSSEDual signs canonical payloadBytes with both active Ed25519 and ML-DSA-65 keys.
func (kr *KeyRing) SignDSSEDual(payloadType string, payloadBytes []byte) (DSSEEnvelope, error) {
	kr.mu.RLock()
	ed := kr.activeE
	pq := kr.activeP
	kr.mu.RUnlock()

	if ed == nil || pq == nil {
		return DSSEEnvelope{}, errors.New("dual signing requires active Ed25519 and ML-DSA-65 keypairs")
	}
	pae := DSSEPAE(payloadType, payloadBytes)
	edSig := ed25519.Sign(ed.PrivateKey, pae)
	pqSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(pq.PrivateKey, pae, nil, true, pqSig); err != nil {
		return DSSEEnvelope{}, fmt.Errorf("ml-dsa-65 sign: %w", err)
	}
	return DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: ed.KeyID,
				Alg:   AlgEd25519,
				Sig:   base64.StdEncoding.EncodeToString(edSig),
			},
			{
				KeyID: pq.KeyID,
				Alg:   AlgMLDSA65,
				Sig:   base64.StdEncoding.EncodeToString(pqSig),
			},
		},
	}, nil
}

// SignDSSELegacy signs payloadBytes with Ed25519 only (used for legacy interoperability tests).
func (kr *KeyRing) SignDSSELegacy(payloadType string, payloadBytes []byte) (DSSEEnvelope, error) {
	kr.mu.RLock()
	ed := kr.activeE
	kr.mu.RUnlock()
	if ed == nil {
		return DSSEEnvelope{}, errors.New("no active Ed25519 key")
	}
	pae := DSSEPAE(payloadType, payloadBytes)
	edSig := ed25519.Sign(ed.PrivateKey, pae)
	return DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: ed.KeyID,
				Alg:   AlgEd25519,
				Sig:   base64.StdEncoding.EncodeToString(edSig),
			},
		},
	}, nil
}

// DecodePayload decodes the envelope payload bytes.
func (e DSSEEnvelope) DecodePayload() ([]byte, error) {
	return decodeBase64Any(e.Payload)
}

// PayloadSHA256 returns the SHA-256 hex digest of the decoded payload bytes.
func (e DSSEEnvelope) PayloadSHA256() (string, error) {
	raw, err := e.DecodePayload()
	if err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

func decodeBase64Any(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func extractSigningProfile(payloadBytes []byte) string {
	var m map[string]any
	if err := json.Unmarshal(payloadBytes, &m); err != nil {
		return ""
	}
	if p, ok := m["signing_profile"].(string); ok {
		return strings.TrimSpace(p)
	}
	return ""
}

func verifyEd25519(pub ed25519.PublicKey, msg []byte, sigB64 string) bool {
	sig, err := decodeBase64Any(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

func verifyMLDSA65(pub *mldsa65.PublicKey, msg []byte, sigB64 string) bool {
	if pub == nil {
		return false
	}
	sig, err := decodeBase64Any(sigB64)
	if err != nil || len(sig) != mldsa65.SignatureSize {
		return false
	}
	return mldsa65.Verify(pub, msg, nil, sig)
}

// VerifyDSSEWithPolicy verifies a DSSE envelope under the family dual-signing contract.
func (kr *KeyRing) VerifyDSSEWithPolicy(env DSSEEnvelope, requireDual bool) (VerifyResult, error) {
	if len(env.Signatures) == 0 {
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("DSSE envelope has no signatures")
	}
	payloadBytes, err := env.DecodePayload()
	if err != nil {
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, fmt.Errorf("invalid base64 payload: %w", err)
	}
	canon, err := CanonicalizeJSON(payloadBytes)
	if err != nil {
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, fmt.Errorf("invalid json payload: %w", err)
	}
	if string(canon) != string(payloadBytes) {
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("payload is not RFC 8785 JCS canonical")
	}

	payloadHash := SHA256Hex(payloadBytes)
	profile := extractSigningProfile(payloadBytes)
	pae := DSSEPAE(env.PayloadType, payloadBytes)

	kr.mu.RLock()
	defer kr.mu.RUnlock()

	resolveAlg := func(s DSSESignature) string {
		if s.Alg != "" {
			return s.Alg
		}
		if _, ok := kr.pqPubs[s.KeyID]; ok {
			return AlgMLDSA65
		}
		return AlgEd25519
	}

	switch profile {
	case "":
		for _, s := range env.Signatures {
			if resolveAlg(s) != AlgEd25519 {
				continue
			}
			if pub, ok := kr.edPubs[s.KeyID]; ok && verifyEd25519(pub, pae, s.Sig) {
				if requireDual {
					return VerifyResult{
						KeyID:          s.KeyID,
						SignatureBasis: SignatureBasisDualRequired,
						PayloadSHA256:  payloadHash,
					}, errors.New("require_dual policy enabled: legacy single-signed record rejected")
				}
				return VerifyResult{
					KeyID:          s.KeyID,
					SignatureBasis: SignatureBasisSingleVerified,
					PayloadSHA256:  payloadHash,
				}, nil
			}
		}
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("no valid Ed25519 signature found")

	case SigningProfileDual:
		var edSigs, pqSigs []DSSESignature
		for _, s := range env.Signatures {
			switch resolveAlg(s) {
			case AlgEd25519:
				edSigs = append(edSigs, s)
			case AlgMLDSA65:
				pqSigs = append(pqSigs, s)
			}
		}
		if len(edSigs) == 0 {
			return VerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualMissingEd25519}, errors.New("missing Ed25519 signature for dual profile")
		}
		if len(pqSigs) == 0 {
			return VerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualMissingMLDSA}, errors.New("missing ML-DSA-65 signature for dual profile")
		}
		var edKID string
		for _, s := range edSigs {
			if pub, ok := kr.edPubs[s.KeyID]; ok && verifyEd25519(pub, pae, s.Sig) {
				edKID = s.KeyID
				break
			}
		}
		if edKID == "" {
			return VerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualInvalidEd25519}, errors.New("Ed25519 signature verification failed")
		}
		var pqKID string
		for _, s := range pqSigs {
			if pub, ok := kr.pqPubs[s.KeyID]; ok && verifyMLDSA65(pub, pae, s.Sig) {
				pqKID = s.KeyID
				break
			}
		}
		if pqKID == "" {
			return VerifyResult{KeyID: edKID, SigningProfile: profile, SignatureBasis: SignatureBasisDualInvalidMLDSA}, errors.New("ML-DSA-65 signature verification failed")
		}
		return VerifyResult{
			KeyID:          edKID,
			MLDSAKeyID:     pqKID,
			SigningProfile: profile,
			SignatureBasis: SignatureBasisDualVerified,
			PayloadSHA256:  payloadHash,
		}, nil

	default:
		return VerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisUnsupportedProfile}, fmt.Errorf("unsupported signing_profile %q", profile)
	}
}
