package gcp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/cloud/gcp"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestGCPProviderInventoryAndSafeMutationLifecycle(t *testing.T) {
	var mu sync.Mutex
	curProfile := "MODERN"
	curMinTLS := "TLS_1_2"

	polPath := "projects/proj-123/global/sslPolicies/edge-tls-policy"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-gcp-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/projects/proj-123/locations/us-central1/keyRings":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keyRings": []map[string]string{{"name": "projects/proj-123/locations/us-central1/keyRings/ring-1"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/projects/proj-123/locations/us-central1/keyRings/ring-1/cryptoKeys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cryptoKeys": []map[string]any{
					{"name": "projects/proj-123/locations/us-central1/keyRings/ring-1/cryptoKeys/wrap-rsa", "purpose": "ASYMMETRIC_DECRYPT", "versionTemplate": map[string]string{"algorithm": "RSA_DECRYPT_OAEP_2048_SHA256"}},
					{"name": "projects/proj-123/locations/us-central1/keyRings/ring-1/cryptoKeys/sign-pqc", "purpose": "ASYMMETRIC_SIGN", "versionTemplate": map[string]string{"algorithm": "PQ_SIGN_ML_DSA_65"}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/projects/proj-123/global/sslPolicies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]string{
					{"selfLink": polPath, "name": "edge-tls-policy", "profile": curProfile, "minTlsVersion": curMinTLS},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/storage/v1/b/prod-archive-gcs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "prod-archive-gcs", "location": "US", "encryption": map[string]string{"defaultKmsKeyName": "projects/proj-123/locations/us-central1/keyRings/ring-1/cryptoKeys/wrap-rsa"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/"+polPath:
			_ = json.NewEncoder(w).Encode(map[string]string{"profile": curProfile, "minTlsVersion": curMinTLS, "fingerprint": "fp1"})
		case r.Method == http.MethodPatch && r.URL.Path == "/compute/v1/"+polPath:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			curProfile = body["profile"]
			curMinTLS = body["minTlsVersion"]
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"DONE"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prov := gcp.NewProvider(srv.Client())
	prov.AccessToken = "test-gcp-token"
	scope := model.CloudScope{
		ID:          "gcp-prod",
		Provider:    "gcp",
		AccountID:   "proj-123",
		Regions:     []string{"us-central1"},
		S3Buckets:   []string{"gs://prod-archive-gcs"},
		EndpointURL: srv.URL,
	}

	inv, err := prov.Inventory(context.Background(), scope)
	if err != nil {
		t.Fatalf("GCP Inventory: %v", err)
	}
	if len(inv.Findings) != 4 {
		t.Fatalf("expected 4 GCP findings (2 KMS keys, 1 SSL policy, 1 GCS bucket), got %d", len(inv.Findings))
	}
	// Verify ML-DSA-65 KMS key classified as pqc
	var sawPQC bool
	for _, f := range inv.Findings {
		if f.Class == model.ClassPQC {
			sawPQC = true
		}
	}
	if !sawPQC {
		t.Fatal("expected GCP Cloud KMS PQ_SIGN_ML_DSA_65 key to classify as pqc")
	}

	req := cloud.ChangeRequest{AccountID: "proj-123", ResourceID: polPath, FixClass: model.FixClassHybridTLS}
	snap, err := prov.Snapshot(context.Background(), scope, req)
	if err != nil || snap["profile"] != "MODERN" {
		t.Fatalf("GCP Snapshot failed: snap=%+v err=%v", snap, err)
	}
	if err := prov.Apply(context.Background(), scope, req); err != nil {
		t.Fatalf("GCP Apply: %v", err)
	}
	if ok, msg, err := prov.Validate(context.Background(), scope, req); err != nil || !ok {
		t.Fatalf("GCP Validate failed: ok=%t msg=%s err=%v", ok, msg, err)
	}
	if err := prov.Rollback(context.Background(), scope, req, snap); err != nil {
		t.Fatalf("GCP Rollback: %v", err)
	}
	if curProfile != "MODERN" || curMinTLS != "TLS_1_2" {
		t.Fatalf("GCP Rollback did not restore SSL policy, got (%s, %s)", curProfile, curMinTLS)
	}
}
