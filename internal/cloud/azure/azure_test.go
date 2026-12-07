package azure_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/cloud/azure"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestAzureProviderInventoryAndSafeMutationLifecycle(t *testing.T) {
	var mu sync.Mutex
	curPolicy := "AppGwSslPolicy20220101"
	curMinTLS := "TLSv1_2"

	agwID := "/subscriptions/sub-123/resourceGroups/rg-prod/providers/Microsoft.Network/applicationGateways/agw-edge"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-azure-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "Microsoft.KeyVault/vaults"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"id": "/subscriptions/sub-123/vaults/kv-prod", "name": "kv-prod", "location": "eastus", "properties": map[string]any{"sku": map[string]string{"name": "premium"}}},
				},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "applicationGateways"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"id": agwID, "name": "agw-edge", "location": "eastus", "properties": map[string]any{"sslPolicy": map[string]string{"policyName": curPolicy, "minProtocolVersion": curMinTLS}}},
				},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "storageAccounts"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{
					{"id": "/subscriptions/sub-123/storageAccounts/starchive", "name": "starchive", "location": "eastus", "properties": map[string]any{"minimumTlsVersion": "TLS1_2", "encryption": map[string]string{"keySource": "Microsoft.KeyVault"}}},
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
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"updated"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prov := azure.NewProvider(srv.Client())
	prov.AccessToken = "test-azure-token"
	scope := model.CloudScope{
		ID:          "azure-prod",
		Provider:    "azure",
		AccountID:   "sub-123",
		Regions:     []string{"eastus"},
		S3Buckets:   []string{"starchive"},
		EndpointURL: srv.URL,
	}

	inv, err := prov.Inventory(context.Background(), scope)
	if err != nil {
		t.Fatalf("Azure Inventory: %v", err)
	}
	if len(inv.Findings) != 3 {
		t.Fatalf("expected 3 Azure findings (KeyVault, AppGW, Storage), got %d", len(inv.Findings))
	}

	req := cloud.ChangeRequest{AccountID: "sub-123", ResourceID: agwID, FixClass: model.FixClassHybridTLS}
	snap, err := prov.Snapshot(context.Background(), scope, req)
	if err != nil || snap["policyName"] != "AppGwSslPolicy20220101" {
		t.Fatalf("Azure Snapshot failed: snap=%+v err=%v", snap, err)
	}
	if err := prov.Apply(context.Background(), scope, req); err != nil {
		t.Fatalf("Azure Apply: %v", err)
	}
	if ok, msg, err := prov.Validate(context.Background(), scope, req); err != nil || !ok {
		t.Fatalf("Azure Validate failed: ok=%t msg=%s err=%v", ok, msg, err)
	}
	if err := prov.Rollback(context.Background(), scope, req, snap); err != nil {
		t.Fatalf("Azure Rollback: %v", err)
	}
	if curPolicy != "AppGwSslPolicy20220101" {
		t.Fatalf("Azure Rollback did not restore policy, got %q", curPolicy)
	}
}
