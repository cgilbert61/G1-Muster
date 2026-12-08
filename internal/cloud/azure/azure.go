package azure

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

// Provider implements cloud.Provider for Microsoft Azure using ARM REST APIs
// under the operator's own OAuth2 bearer token (read-only by default; write only in fix mode).
type Provider struct {
	HTTPClient  *http.Client
	AccessToken string
}

// NewProvider constructs an Azure cloud provider reading AZURE_ACCESS_TOKEN from env by default.
func NewProvider(client *http.Client) *Provider {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &Provider{
		HTTPClient:  client,
		AccessToken: os.Getenv("AZURE_ACCESS_TOKEN"),
	}
}

func (p *Provider) Name() string { return "azure" }

// RequiredWritePermissions declares the exact Azure RBAC actions required before fix mode runs.
func (p *Provider) RequiredWritePermissions(fixClass model.FixClass) []string {
	switch fixClass {
	case model.FixClassHybridTLS:
		return []string{
			"Microsoft.Network/applicationGateways/read",
			"Microsoft.Network/applicationGateways/write",
			"Microsoft.Cdn/profiles/endpoints/write",
		}
	case model.FixClassAWSKeyCert:
		return []string{
			"Microsoft.KeyVault/vaults/keys/read",
			"Microsoft.KeyVault/vaults/keys/write",
			"Microsoft.Storage/storageAccounts/write",
		}
	default:
		return nil
	}
}

// Inventory performs read-only cryptographic discovery across Azure Key Vaults,
// Application Gateways (TLS termination), and Storage Accounts in the declared subscription.
func (p *Provider) Inventory(ctx context.Context, scope model.CloudScope) (*cloud.InventoryResult, error) {
	if p.AccessToken == "" && scope.EndpointURL == "" {
		return nil, errors.New("Azure credentials not configured (set AZURE_ACCESS_TOKEN or provide a read-only bearer token)")
	}
	baseURL := strings.TrimRight(scope.EndpointURL, "/")
	if baseURL == "" {
		baseURL = "https://management.azure.com"
	}
	regions := scope.Regions
	if len(regions) == 0 {
		regions = []string{"eastus"}
	}

	res := &cloud.InventoryResult{
		AccountID:           scope.AccountID,
		Provider:            "azure",
		RegionsScanned:      regions,
		ConfiguredEndpoints: make(map[string]cloud.ConfiguredEndpoint),
	}

	// 1. Azure Key Vaults (KMS/HSM key management)
	kvURL := fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01", baseURL, scope.AccountID)
	if body, err := p.doRequest(ctx, http.MethodGet, kvURL, nil); err == nil {
		var kvResp struct {
			Value []struct {
				ID         string `json:"id"`
				Name       string `json:"name"`
				Location   string `json:"location"`
				Properties struct {
					SKU struct {
						Name string `json:"name"`
					} `json:"sku"`
					EnableSoftDelete bool `json:"enableSoftDelete"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(body, &kvResp) == nil {
			for _, v := range kvResp.Value {
				res.Findings = append(res.Findings, model.Finding{
					ID:            "azure-kv-" + shortHash(v.ID),
					ScopeID:       scope.ID,
					ScopeType:     model.ScopeTypeCloud,
					Target:        v.ID,
					Category:      "kms-key",
					Summary:       fmt.Sprintf("Azure Key Vault %s (%s, sku=%s) uses classical RSA/EC key protection", v.Name, v.Location, v.Properties.SKU.Name),
					Class:         model.ClassClassicalOnly,
					ExposureClass: model.ExposureBreaksAtQ,
					Evidence: model.Evidence{
						Source:   "azure-keyvault",
						Provider: "azure-keyvault",
						Details: map[string]string{
							"location": v.Location,
							"sku":      v.Properties.SKU.Name,
						},
					},
				})
			}
		}
	}

	// 2. Azure Application Gateways (TLS termination policies)
	agwURL := fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Network/applicationGateways?api-version=2023-09-01", baseURL, scope.AccountID)
	if body, err := p.doRequest(ctx, http.MethodGet, agwURL, nil); err == nil {
		var agwResp struct {
			Value []struct {
				ID         string `json:"id"`
				Name       string `json:"name"`
				Location   string `json:"location"`
				Properties struct {
					SSLPolicy struct {
						PolicyName         string `json:"policyName"`
						MinProtocolVersion string `json:"minProtocolVersion"`
					} `json:"sslPolicy"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(body, &agwResp) == nil {
			for _, gw := range agwResp.Value {
				pol := gw.Properties.SSLPolicy.PolicyName
				if pol == "" {
					pol = "AppGwSslPolicy20220101"
				}
				minTLS := gw.Properties.SSLPolicy.MinProtocolVersion
				if minTLS == "" {
					minTLS = "TLSv1_2"
				}
				hybrid := strings.Contains(strings.ToUpper(pol), "PQ") || strings.Contains(strings.ToUpper(pol), "MLKEM")
				class := model.ClassClassicalOnly
				if hybrid {
					class = model.ClassHybrid
				}
				res.Findings = append(res.Findings, model.Finding{
					ID:            "azure-agw-" + shortHash(gw.ID),
					ScopeID:       scope.ID,
					ScopeType:     model.ScopeTypeCloud,
					Target:        gw.ID,
					Category:      "tls-termination",
					Summary:       fmt.Sprintf("Azure Application Gateway %s TLS policy %s (min=%s, hybrid=%t)", gw.Name, pol, minTLS, hybrid),
					Class:         class,
					ExposureClass: model.ExposureHarvestableNow,
					Evidence: model.Evidence{
						Source:        "azure-appgw",
						Configured:    pol,
						MinTLSVersion: minTLS,
						HybridOffered: &hybrid,
						Provider:      "azure-appgw",
					},
				})
				res.ConfiguredEndpoints[gw.ID] = cloud.ConfiguredEndpoint{
					ResourceID:       gw.ID,
					TLSPolicy:        pol,
					MinTLSVersion:    minTLS,
					HybridConfigured: hybrid,
				}
			}
		}
	}

	// 3. Azure Storage Accounts (declared buckets / containers encryption at rest & TLS version)
	stURL := fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01", baseURL, scope.AccountID)
	if body, err := p.doRequest(ctx, http.MethodGet, stURL, nil); err == nil {
		var stResp struct {
			Value []struct {
				ID         string `json:"id"`
				Name       string `json:"name"`
				Location   string `json:"location"`
				Properties struct {
					MinimumTLSVersion string `json:"minimumTlsVersion"`
					Encryption        struct {
						KeySource string `json:"keySource"`
					} `json:"encryption"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(body, &stResp) == nil {
			filterSet := make(map[string]bool)
			for _, b := range scope.S3Buckets {
				name := strings.TrimSpace(b)
				if idx := strings.Index(name, "/"); idx > 0 {
					name = name[:idx]
				}
				if name != "" {
					filterSet[strings.ToLower(name)] = true
				}
			}
			for _, acct := range stResp.Value {
				if len(filterSet) > 0 && !filterSet[strings.ToLower(acct.Name)] {
					continue
				}
				ks := acct.Properties.Encryption.KeySource
				if ks == "" {
					ks = "Microsoft.Storage"
				}
				res.Findings = append(res.Findings, model.Finding{
					ID:            "azure-storage-" + shortHash(acct.ID),
					ScopeID:       scope.ID,
					ScopeType:     model.ScopeTypeCloud,
					Target:        acct.ID,
					Category:      "kms-key",
					Summary:       fmt.Sprintf("Azure Storage Account %s encryption=%s minTLS=%s", acct.Name, ks, acct.Properties.MinimumTLSVersion),
					Class:         model.ClassClassicalOnly,
					ExposureClass: model.ExposureBreaksAtQ,
					Evidence: model.Evidence{
						Source:        "azure-storage",
						Configured:    ks,
						MinTLSVersion: acct.Properties.MinimumTLSVersion,
						Provider:      "azure-storage",
					},
				})
			}
		}
	}

	return res, nil
}

func (p *Provider) Propose(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest) (*cloud.ChangePlan, error) {
	snap, err := p.Snapshot(ctx, scope, req)
	if err != nil {
		return nil, err
	}
	targetPol := req.Parameters["tls_policy"]
	if targetPol == "" {
		targetPol = "AppGwSslPolicy20250101PQ"
	}
	curPol, _ := snap["policyName"].(string)
	return &cloud.ChangePlan{
		ResourceID:          req.ResourceID,
		Action:              "ARM:PatchSSLPolicy",
		Description:         fmt.Sprintf("Update Azure resource %s SSL policy from %s to %s", req.ResourceID, curPol, targetPol),
		CurrentState:        snap,
		ProposedState:       map[string]any{"policyName": targetPol, "minProtocolVersion": "TLSv1_3"},
		RequiredPermissions: p.RequiredWritePermissions(req.FixClass),
		AlreadyInPlace:      curPol == targetPol,
	}, nil
}

func (p *Provider) Snapshot(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest) (map[string]any, error) {
	url := p.resourceURL(scope.EndpointURL, req.ResourceID, "2023-09-01")
	body, err := p.doRequest(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, err
	}
	snap := map[string]any{"resource_id": req.ResourceID}
	if props, ok := obj["properties"].(map[string]any); ok {
		if sp, ok := props["sslPolicy"].(map[string]any); ok {
			snap["policyName"] = sp["policyName"]
			snap["minProtocolVersion"] = sp["minProtocolVersion"]
		}
	}
	return snap, nil
}

func (p *Provider) Apply(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest) error {
	targetPol := req.Parameters["tls_policy"]
	if targetPol == "" {
		targetPol = "AppGwSslPolicy20250101PQ"
	}
	payload := map[string]any{
		"properties": map[string]any{
			"sslPolicy": map[string]any{
				"policyName":         targetPol,
				"minProtocolVersion": "TLSv1_3",
			},
		},
	}
	raw, _ := json.Marshal(payload)
	url := p.resourceURL(scope.EndpointURL, req.ResourceID, "2023-09-01")
	_, err := p.doRequest(ctx, http.MethodPatch, url, raw)
	return err
}

func (p *Provider) Validate(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest) (bool, string, error) {
	snap, err := p.Snapshot(ctx, scope, req)
	if err != nil {
		return false, err.Error(), err
	}
	targetPol := req.Parameters["tls_policy"]
	if targetPol == "" {
		targetPol = "AppGwSslPolicy20250101PQ"
	}
	got, _ := snap["policyName"].(string)
	if got == targetPol {
		return true, fmt.Sprintf("ARM re-read confirmed policyName=%s", got), nil
	}
	return false, fmt.Sprintf("ARM re-read mismatch: got policyName=%q want %q", got, targetPol), nil
}

func (p *Provider) Rollback(ctx context.Context, scope model.CloudScope, req cloud.ChangeRequest, snapshot map[string]any) error {
	payload := map[string]any{
		"properties": map[string]any{
			"sslPolicy": map[string]any{
				"policyName":         snapshot["policyName"],
				"minProtocolVersion": snapshot["minProtocolVersion"],
			},
		},
	}
	raw, _ := json.Marshal(payload)
	url := p.resourceURL(scope.EndpointURL, req.ResourceID, "2023-09-01")
	_, err := p.doRequest(ctx, http.MethodPatch, url, raw)
	return err
}

func (p *Provider) resourceURL(customEndpoint, resourceID, apiVersion string) string {
	base := strings.TrimRight(customEndpoint, "/")
	if base == "" {
		base = "https://management.azure.com"
	}
	return fmt.Sprintf("%s/%s?api-version=%s", base, strings.TrimLeft(resourceID, "/"), apiVersion)
}

func (p *Provider) doRequest(ctx context.Context, method, rawURL string, body []byte) ([]byte, error) {
	safeURL, err := cloud.ValidateProviderURL("azure", rawURL)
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
		return nil, fmt.Errorf("azure ARM %s %s returned HTTP %d: %s", method, safeURL, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:10]
}
