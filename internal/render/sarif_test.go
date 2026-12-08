package render_test

import (
	"encoding/json"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/render"
)

func TestRenderSARIFSchemaAndSeverityMapping(t *testing.T) {
	payload := model.PosturePayload{
		EstateName:     "sarif-test-estate",
		RecordID:       "posture-test-1",
		SigningProfile: "dual:ed25519+ml-dsa-65",
		Findings: []model.Finding{
			{
				ID:            "f-harvest",
				ScopeID:       "host-1",
				ScopeType:     model.ScopeTypeHost,
				Target:        "/etc/nginx/nginx.conf",
				Category:      "tls-config",
				Summary:       "Classical TLS config",
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureHarvestableNow,
			},
			{
				ID:            "f-forge",
				ScopeID:       "host-1",
				ScopeType:     model.ScopeTypeHost,
				Target:        "/etc/ssl/cert.pem",
				Category:      "certificate",
				Summary:       "Classical RSA cert",
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureForgeLater,
			},
			{
				ID:            "f-breaks",
				ScopeID:       "cloud-1",
				ScopeType:     model.ScopeTypeCloud,
				Target:        "arn:aws:kms:us-east-1:123:key/abc",
				Category:      "kms-key",
				Summary:       "Classical KMS key",
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureBreaksAtQ,
			},
			{
				ID:            "f-pqc",
				ScopeID:       "cloud-1",
				ScopeType:     model.ScopeTypeCloud,
				Target:        "gcp-kms-mldsa",
				Category:      "kms-key",
				Summary:       "ML-DSA-65 key",
				Class:         model.ClassPQC,
			},
		},
	}

	raw, err := render.RenderSARIF(payload, "deadbeef1234")
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}

	var parsed struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if parsed.Version != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %q", parsed.Version)
	}
	if len(parsed.Runs) != 1 {
		t.Fatalf("expected 1 SARIF run, got %d", len(parsed.Runs))
	}
	run := parsed.Runs[0]
	if run.Properties["posture_sha256"] != "deadbeef1234" {
		t.Fatalf("expected posture_sha256 in run properties, got %v", run.Properties["posture_sha256"])
	}
	if len(run.Results) != 3 {
		t.Fatalf("expected 3 non-PQC SARIF results, got %d", len(run.Results))
	}

	gotLevels := map[string]string{}
	for _, r := range run.Results {
		gotLevels[r.RuleID] = r.Level
	}
	if gotLevels["G1-MUSTER/tls-config"] != "error" {
		t.Fatalf("expected harvestable-now -> error, got %q", gotLevels["G1-MUSTER/tls-config"])
	}
	if gotLevels["G1-MUSTER/certificate"] != "warning" {
		t.Fatalf("expected forge-later -> warning, got %q", gotLevels["G1-MUSTER/certificate"])
	}
	if gotLevels["G1-MUSTER/kms-key"] != "note" {
		t.Fatalf("expected breaks-at-q -> note, got %q", gotLevels["G1-MUSTER/kms-key"])
	}
}
