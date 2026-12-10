package render

import (
	"encoding/json"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestRenderOSCAL(t *testing.T) {
	p := model.PosturePayload{
		RecordID:       "posture-test-oscal",
		EstateName:     "fed-estate",
		SigningProfile: "dual:ed25519+ml-dsa-65",
		IssuedAt:       "2026-12-10T12:00:00Z",
		Counts:         model.ClassCounts{PQC: 1, Hybrid: 0, ClassicalOnly: 3, Unknown: 0},
		ExposureCounts: model.ExposureCounts{HarvestableNow: 1, ForgeLater: 1, BreaksAtQ: 1},
		Findings: []model.Finding{
			{
				ID:            "f-tls",
				ScopeID:       "web-01",
				ScopeType:     model.ScopeTypeHost,
				Target:        "/etc/nginx/nginx.conf",
				Category:      "tls-config",
				Summary:       "Classical TLS 1.3 without X25519MLKEM768",
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureHarvestableNow,
				Evidence:      model.Evidence{Source: "host-config"},
			},
			{
				ID:            "f-key",
				ScopeID:       "web-01",
				ScopeType:     model.ScopeTypeHost,
				Target:        "/etc/keys/release.key",
				Category:      "signing-key",
				Summary:       "Unpaired Ed25519 signing key",
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureForgeLater,
				Evidence:      model.Evidence{Source: "host-key"},
			},
			{
				ID:            "f-cert",
				ScopeID:       "web-01",
				ScopeType:     model.ScopeTypeHost,
				Target:        "/etc/ssl/server.crt",
				Category:      "certificate",
				Summary:       "RSA-2048 certificate",
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureBreaksAtQ,
				Evidence:      model.Evidence{Source: "host-cert"},
			},
			{
				ID:            "f-pqc",
				ScopeID:       "web-01",
				ScopeType:     model.ScopeTypeHost,
				Target:        "/etc/ssl/root-mldsa65.pem",
				Category:      "certificate",
				Summary:       "ML-DSA-65 root",
				Class:         model.ClassPQC,
				ExposureClass: "",
				Evidence:      model.Evidence{Source: "host-cert"},
			},
		},
	}

	raw, err := RenderOSCAL(p, "deadbeef1234")
	if err != nil {
		t.Fatalf("RenderOSCAL failed: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid OSCAL JSON: %v", err)
	}

	ar, ok := doc["assessment-results"].(map[string]any)
	if !ok {
		t.Fatalf("missing assessment-results root")
	}
	meta := ar["metadata"].(map[string]any)
	if meta["oscal-version"] != "1.1.2" {
		t.Fatalf("expected oscal-version 1.1.2, got %v", meta["oscal-version"])
	}

	results := ar["results"].([]any)
	res0 := results[0].(map[string]any)
	findings := res0["findings"].([]any)
	if len(findings) != 3 {
		t.Fatalf("expected 3 non-PQC findings (omitting pure PQC), got %d", len(findings))
	}

	// Verify control mappings: SC-8, SC-12, SC-13
	controls := map[string]bool{}
	for _, f := range findings {
		fm := f.(map[string]any)
		for _, pr := range fm["props"].([]any) {
			pm := pr.(map[string]any)
			if pm["name"] == "control-id" {
				controls[pm["value"].(string)] = true
			}
		}
	}
	for _, want := range []string{"sc-8", "sc-12", "sc-13"} {
		if !controls[want] {
			t.Fatalf("expected control %s in OSCAL findings, got %v", want, controls)
		}
	}

	poam := doc["plan-of-action-and-milestones"].(map[string]any)
	items := poam["poam-items"].([]any)
	if len(items) != 3 {
		t.Fatalf("expected 3 POA&M items, got %d", len(items))
	}
}
