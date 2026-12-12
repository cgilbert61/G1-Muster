package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func TestCBOMAndSARIF_IncludeLatencyPropertiesAndPreserveSchema(t *testing.T) {
	demoOut := scan.SimulatePCFastScan()
	p := model.PosturePayload{
		SchemaVersion:  "1.0",
		SigningProfile: "dual:ed25519+ml-dsa-65",
		RecordID:       "posture-latency-test",
		EstateName:     demoOut.EstateName,
		IssuedAt:       demoOut.ScannedAt,
		ExpiresAt:      demoOut.ScannedAt,
		Coverage:       demoOut.Coverage,
		Findings:       demoOut.Components[0].Findings,
		Counts:         demoOut.Counts,
		ExposureCounts: demoOut.ExposureCounts,
		LatencyCounts:  demoOut.LatencyCounts,
	}

	// 1. Human report contains Handshake Latency Estimate section & classes
	human := RenderHuman(p, "abc123")
	if !strings.Contains(human, "Handshake Latency Estimate") ||
		!strings.Contains(human, "LATENCY-PLUS-ONE-RTT") ||
		!strings.Contains(human, "LATENCY-CHAIN-OVERSIZE") {
		t.Fatalf("human report missing Handshake Latency Estimate details:\n%s", human)
	}

	// 2. Printable HTML report contains Handshake Latency Estimate section
	html := RenderPrintableHTML(p, "abc123", nil)
	if !strings.Contains(html, "Handshake Latency Estimate") ||
		!strings.Contains(html, "LATENCY-CHAIN-OVERSIZE") {
		t.Fatalf("HTML report missing Handshake Latency Estimate section")
	}

	// 3. CBOM 1.6 includes additive latency properties while preserving CycloneDX 1.6 schema
	cbomRaw, err := RenderCBOM(p, "abc123")
	if err != nil {
		t.Fatalf("RenderCBOM failed: %v", err)
	}
	var cbom CBOMDocument
	if err := json.Unmarshal(cbomRaw, &cbom); err != nil {
		t.Fatalf("unmarshal CBOM: %v", err)
	}
	if cbom.BOMFormat != "CycloneDX" || cbom.SpecVersion != "1.6" {
		t.Fatalf("CBOM header altered: %s %s", cbom.BOMFormat, cbom.SpecVersion)
	}
	foundOversizeProp := false
	for _, comp := range cbom.Components {
		for _, pr := range comp.Properties {
			if pr.Name == "g1:latency_classes" && strings.Contains(pr.Value, "LATENCY-CHAIN-OVERSIZE") {
				foundOversizeProp = true
			}
		}
	}
	if !foundOversizeProp {
		t.Fatalf("expected g1:latency_classes with LATENCY-CHAIN-OVERSIZE in CBOM components")
	}

	// 4. SARIF 2.1.0 includes additive latency properties while preserving SARIF 2.1.0 schema
	sarifRaw, err := RenderSARIF(p, "abc123")
	if err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifRaw, &sarif); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("SARIF version altered: %v", sarif["version"])
	}
	runs := sarif["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	foundSarifLatency := false
	for _, r := range results {
		props := r.(map[string]any)["properties"].(map[string]any)
		if _, ok := props["latency_classes"]; ok {
			foundSarifLatency = true
		}
	}
	if !foundSarifLatency {
		t.Fatalf("expected latency_classes property in SARIF 2.1.0 results")
	}
}
