package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

// Provider implements cloud.Provider for Google Cloud Platform (GCP) using official
// Cloud KMS, Compute Engine SSL Policy, and Cloud Storage REST APIs under the operator's
// own OAuth2 bearer token (read-only by default; write only in fix mode).
type Provider struct {
	HTTPClient  *http.Client
	AccessToken string
}

// NewProvider constructs a GCP cloud provider reading GCP_ACCESS_TOKEN or GOOGLE_OAUTH_ACCESS_TOKEN.
func NewProvider(client *http.Client) *Provider {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	tok := os.Getenv("GCP_ACCESS_TOKEN")
	if tok == "" {
		tok = os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN")
	}
	return &Provider{
		HTTPClient:  client,
		AccessToken: tok,
	}
}

func (p *Provider) Name() string { return "gcp" }

// RequiredWritePermissions declares the exact GCP IAM permissions needed before fix mode runs.
func (p *Provider) RequiredWritePermissions(fixClass model.FixClass) []string {
	switch fixClass {
	case model.FixClassHybridTLS:
		return []string{
			"compute.sslPolicies.get",
			"compute.sslPolicies.update",
		}
	case model.FixClassAWSKeyCert:
		return []string{
			"cloudkms.cryptoKeys.create",
			"cloudkms.cryptoKeys.get",
			"storage.buckets.update",
		}
	default:
		return nil
	}
}

// Inventory performs read-only cryptographic discovery across Cloud KMS keys,
// Compute Engine SSL Policies (TLS termination), and declared GCS buckets.
func (p *Provider) Inventory(ctx context.Context, scope model.CloudScope) (*cloud.InventoryResult, error) {
	if p.AccessToken == "" && scope.EndpointURL == "" {
		return nil, errors.New("GCP credentials not configured (set GCP_ACCESS_TOKEN or GOOGLE_OAUTH_ACCESS_TOKEN)")
	}
	regions := scope.Regions
	if len(regions) == 0 {
		regions = []string{"us-central1"}
	}

	kmsBase := strings.TrimRight(scope.EndpointURL, "/")
	computeBase := kmsBase
	storageBase := kmsBase
	if kmsBase == "" {
		kmsBase = "https://cloudkms.googleapis.com"
		computeBase = "https://compute.googleapis.com"
		storageBase = "https://storage.googleapis.com"
	}

	res := &cloud.InventoryResult{
		AccountID:           scope.AccountID,
		Provider:            "gcp",
		RegionsScanned:      regions,
		ConfiguredEndpoints: make(map[string]cloud.ConfiguredEndpoint),
	}

	// 1. Cloud KMS KeyRings & CryptoKeys per declared region
	for _, region := range regions {
		krURL := fmt.Sprintf("%s/v1/projects/%s/locations/%s/keyRings", kmsBase, scope.AccountID, region)
		body, err := p.doRequest(ctx, http.MethodGet, krURL, nil)
		if err != nil {
			continue
		}
		var krResp struct {
			KeyRings []struct {
				Name string `json:"name"`
			} `json:"keyRings"`
		}
		if json.Unmarshal(body, &krResp) != nil {
			continue
		}
		for _, kr := range krResp.KeyRings {
			ckURL := fmt.Sprintf("%s/v1/%s/cryptoKeys", kmsBase, kr.Name)
			ckBody, ckErr := p.doRequest(ctx, http.MethodGet, ckURL, nil)
			if ckErr != nil {
				continue
			}
			var ckResp struct {
				CryptoKeys []struct {
					Name            string `json:"name"`
					Purpose         string `json:"purpose"`
					VersionTemplate struct {
						Algorithm string `json:"algorithm"`
					} `json:"versionTemplate"`
				} `json:"cryptoKeys"`
			}
			if json.Unmarshal(ckBody, &ckResp) != nil {
				continue
			}
			for _, ck := range ckResp.CryptoKeys {
				alg := ck.VersionTemplate.Algorithm
				isPQC := strings.Contains(strings.ToUpper(alg), "ML_DSA") || strings.Contains(strings.ToUpper(alg), "PQ_SIGN") || strings.Contains(strings.ToUpper(alg), "SLH_DSA")
				class := model.ClassClassicalOnly
				exp := model.ExposureBreaksAtQ
				if strings.Contains(strings.ToUpper(ck.Purpose), "SIGN") {
					exp = model.ExposureForgeLater
				}
				if isPQC {
					class = model.ClassPQC
					exp = ""
				}
				res.Findings = append(res.Findings, model.Finding{
					ID:            "gcp-kms-" + shortHash(ck.Name),
					ScopeID:       scope.ID,
					ScopeType:     model.ScopeTypeCloud,
					Target:        ck.Name,
					Category:      "kms-key",
					Summary:       fmt.Sprintf("GCP Cloud KMS key %s (purpose=%s, alg=%s)", ck.Name, ck.Purpose, alg),
					Class:         class,
					ExposureClass: exp,
					Evidence: model.Evidence{
						Source:    "gcp-kms",
						Algorithm: alg,
						Provider:  "gcp-kms",
						Details: map[string]string{
							"purpose": ck.Purpose,
							"region":  region,
						},
					},
				})
			}
		}
	}

	// 2. Compute Engine Global SSL Policies (TLS termination)
	sslURL := fmt.Sprintf("%s/compute/v1/projects/%s/global/sslPolicies", computeBase, scope.AccountID)
	if body, err := p.doRequest(ctx, http.MethodGet, sslURL, nil); err == nil {
		var sslResp struct {
			Items []struct {
				SelfLink      string `json:"selfLink"`
				Name          string `json:"name"`
				Profile       string `json:"profile"`
				MinTLSVersion string `json:"minTlsVersion"`
			} `json:"items"`
		}
		if json.Unmarshal(body, &sslResp) == nil {
			for _, pol := range sslResp.Items {
				target := pol.SelfLink
				if target == "" {
					target = fmt.Sprintf("projects/%s/global/sslPolicies/%s", scope.AccountID, pol.Name)
				}
				hybrid := strings.Contains(strings.ToUpper(pol.Profile), "PQ") || strings.EqualFold(pol.MinTLSVersion, "TLS_1_3") && strings.Contains(strings.ToUpper(pol.Profile), "RESTRICTED")
				class := model.ClassClassicalOnly
				if hybrid {
					class = model.ClassHybrid
				}
				res.Findings = append(res.Findings, model.Finding{
					ID:            "gcp-sslpol-" + shortHash(target),
					ScopeID:       scope.ID,
					ScopeType:     model.ScopeTypeCloud,
					Target:        target,
					Category:      "tls-termination",
					Summary:       fmt.Sprintf("GCP SSL Policy %s (profile=%s, minTLS=%s, hybrid=%t)", pol.Name, pol.Profile, pol.MinTLSVersion, hybrid),
					Class:         class,
					ExposureClass: model.ExposureHarvestableNow,
					Evidence: model.Evidence{
						Source:        "gcp-compute-ssl",
						Configured:    pol.Profile,
						MinTLSVersion: pol.MinTLSVersion,
						HybridOffered: &hybrid,
						Provider:      "gcp-compute-ssl",
					},
				})
				res.ConfiguredEndpoints[target] = cloud.ConfiguredEndpoint{
					ResourceID:       target,
					TLSPolicy:        pol.Profile,
					MinTLSVersion:    pol.MinTLSVersion,
					HybridConfigured: hybrid,
				}
			}
		}
	}

	// 3. Declared Google Cloud Storage (GCS) Buckets (encryption at rest)
	for _, bucket := range scope.S3Buckets {
		bucket = strings.TrimSpace(strings.TrimPrefix(bucket, "gs://"))
		if idx := strings.Index(bucket, "/"); idx > 0 {
			bucket = bucket[:idx]
		}
		if bucket == "" {
			continue
		}
		bURL := fmt.Sprintf("%s/storage/v1/b/%s", storageBase, bucket)
		body, err := p.doRequest(ctx, http.MethodGet, bURL, nil)
		if err != nil {
			res.Findings = append(res.Findings, model.Finding{
				ID:            "gcp-gcs-" + shortHash(bucket),
				ScopeID:       scope.ID,
				ScopeType:     model.ScopeTypeCloud,
				Target:        "gs://" + bucket,
				Category:      "kms-key",
				Summary:       fmt.Sprintf("GCS bucket gs://%s metadata check inconclusive (%v); classified unknown", bucket, err),
				Class:         model.ClassUnknown,
				ExposureClass: model.ExposureBreaksAtQ,
				Evidence: model.Evidence{
					Source:   "gcp-gcs",
					Observed: err.Error(),
					Provider: "gcp-gcs",
				},
			})
			continue
		}
		var bResp struct {
			Name       string `json:"name"`
			Location   string `json:"location"`
			Encryption struct {
				DefaultKMSKeyName string `json:"defaultKmsKeyName"`
			} `json:"encryption"`
		}
		_ = json.Unmarshal(body, &bResp)
		encMode := "Google-managed encryption (AES-256)"
		if bResp.Encryption.DefaultKMSKeyName != "" {
			encMode = "CMEK: " + bResp.Encryption.DefaultKMSKeyName
		}
		res.Findings = append(res.Findings, model.Finding{
			ID:            "gcp-gcs-" + shortHash(bucket),
			ScopeID:       scope.ID,
			ScopeType:     model.ScopeTypeCloud,
			Target:        "gs://" + bucket,
			Category:      "kms-key",
			Summary:       fmt.Sprintf("GCS bucket gs://%s encryption at rest uses %s", bucket, encMode),
			Class:         model.ClassClassicalOnly,
			ExposureClass: model.ExposureBreaksAtQ,
			Evidence: model.Evidence{
				Source:     "gcp-gcs",
				Configured: encMode,
				Provider:   "gcp-kms",
			},
		})
	}

	return res, nil
}

func (p *Provider) Propose(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest) (*cloud.ChangePlan, error) {
	snap, err := p.Snapshot(ctx, scope, req)
	if err != nil {
		return nil, err
	}
	targetProfile := req.Parameters["profile"]
	if targetProfile == "" {
		targetProfile = "RESTRICTED"
	}
	targetTLS := req.Parameters["min_tls_version"]
	if targetTLS == "" {
		targetTLS = "TLS_1_3"
	}
	curProfile, _ := snap["profile"].(string)
	curTLS, _ := snap["minTlsVersion"].(string)
	return &cloud.ChangePlan{
		ResourceID:          req.ResourceID,
		Action:              "Compute:PatchSslPolicy",
		Description:         fmt.Sprintf("Update GCP SSL Policy %s from (%s, %s) to (%s, %s)", req.ResourceID, curProfile, curTLS, targetProfile, targetTLS),
		CurrentState:        snap,
		ProposedState:       map[string]any{"profile": targetProfile, "minTlsVersion": targetTLS},
		RequiredPermissions: p.RequiredWritePermissions(req.FixClass),
		AlreadyInPlace:      curProfile == targetProfile && curTLS == targetTLS,
	}, nil
}

func (p *Provider) Snapshot(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest) (map[string]any, error) {
	url := p.sslPolicyURL(scope.EndpointURL, req.ResourceID)
	body, err := p.doRequest(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, err
	}
	return map[string]any{
		"resource_id":   req.ResourceID,
		"profile":       obj["profile"],
		"minTlsVersion": obj["minTlsVersion"],
		"fingerprint":   obj["fingerprint"],
	}, nil
}

func (p *Provider) Apply(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest) error {
	targetProfile := req.Parameters["profile"]
	if targetProfile == "" {
		targetProfile = "RESTRICTED"
	}
	targetTLS := req.Parameters["min_tls_version"]
	if targetTLS == "" {
		targetTLS = "TLS_1_3"
	}
	payload := map[string]any{
		"profile":       targetProfile,
		"minTlsVersion": targetTLS,
	}
	raw, _ := json.Marshal(payload)
	url := p.sslPolicyURL(scope.EndpointURL, req.ResourceID)
	_, err := p.doRequest(ctx, http.MethodPatch, url, raw)
	return err
}

func (p *Provider) Validate(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest) (bool, string, error) {
	snap, err := p.Snapshot(ctx, scope, req)
	if err != nil {
		return false, err.Error(), err
	}
	targetProfile := req.Parameters["profile"]
	if targetProfile == "" {
		targetProfile = "RESTRICTED"
	}
	targetTLS := req.Parameters["min_tls_version"]
	if targetTLS == "" {
		targetTLS = "TLS_1_3"
	}
	gotProf, _ := snap["profile"].(string)
	gotTLS, _ := snap["minTlsVersion"].(string)
	if gotProf == targetProfile && gotTLS == targetTLS {
		return true, fmt.Sprintf("GCP re-read confirmed profile=%s minTlsVersion=%s", gotProf, gotTLS), nil
	}
	return false, fmt.Sprintf("GCP re-read mismatch: got (%s, %s) want (%s, %s)", gotProf, gotTLS, targetProfile, targetTLS), nil
}

func (p *Provider) Rollback(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest, snapshot map[string]any) error {
	payload := map[string]any{
		"profile":       snapshot["profile"],
		"minTlsVersion": snapshot["minTlsVersion"],
	}
	raw, _ := json.Marshal(payload)
	url := p.sslPolicyURL(scope.EndpointURL, req.ResourceID)
	_, err := p.doRequest(ctx, http.MethodPatch, url, raw)
	return err
}

func (p *Provider) sslPolicyURL(customEndpoint, resourceID string) string {
	if strings.HasPrefix(resourceID, "http://") || strings.HasPrefix(resourceID, "https://") {
		return resourceID
	}
	base := strings.TrimRight(customEndpoint, "/")
	if base == "" {
		base = "https://compute.googleapis.com"
	}
	return fmt.Sprintf("%s/compute/v1/%s", base, strings.TrimLeft(resourceID, "/"))
}

func (p *Provider) doRequest(ctx context.Context, method, rawURL string, body []byte) ([]byte, error) {
	safeURL, err := cloud.ValidateProviderURL("gcp", rawURL)
	if err != nil {
		return nil, err
	}
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, safeURL, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if p.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.AccessToken)
	}
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("gcp %s %s returned HTTP %d: %s", method, safeURL, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:10]
}
