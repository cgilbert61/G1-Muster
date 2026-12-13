package render

import (
	"strings"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

func TestRenderPrintableHTML_SyntheticEstateLabel_DisplayLayerOnly(t *testing.T) {
	p := model.PosturePayload{
		SchemaVersion:  "1.0",
		SigningProfile: "dual:ed25519+ml-dsa-65",
		RecordID:       "posture-synth-1",
		EstateName:     "fin-small-01",
		IssuedAt:       "2026-12-13T12:00:00Z",
		ExpiresAt:      "2027-01-12T12:00:00Z",
	}

	// Normal report: no synthetic banner
	normalHTML := RenderPrintableHTML(p, "hash123", nil)
	if strings.Contains(normalHTML, "Synthetic Estate:") {
		t.Fatalf("normal HTML report must not contain Synthetic Estate banner")
	}

	// Synthetic estate report: display-layer banner present, signed PosturePayload untouched
	synthHTML := RenderPrintableHTMLWithOptions(p, "hash123", nil, PrintableHTMLOptions{
		SyntheticEstateID: "fin-small-01",
	})
	if !strings.Contains(synthHTML, "<strong>Synthetic Estate:</strong> <code>fin-small-01</code>") {
		t.Fatalf("expected Synthetic Estate banner in HTML report")
	}
}
