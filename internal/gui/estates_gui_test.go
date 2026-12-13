package gui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fix"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func TestGUI_EstatesEndpoint_ScanAndPrintableHTMLSyntheticLabel(t *testing.T) {
	estateDir := t.TempDir()
	scopePath := filepath.Join(estateDir, "scope.json")
	scopeBytes, _ := json.MarshalIndent(map[string]any{
		"estate_name": "synth-gui-01",
		"hosts": []map[string]any{{
			"id":         "web-01",
			"local_root": estateDir,
			"scan_mode":  "targeted",
		}},
	}, "", "  ")
	if err := os.WriteFile(scopePath, scopeBytes, 0o600); err != nil {
		t.Fatalf("write scope: %v", err)
	}

	kr, err := crypto.GenerateKeyRing()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	h, err := NewHandler(Config{
		ListenAddr: "127.0.0.1:0",
		KeyRing:    kr,
		ScanEngine: scan.NewEngine(nil, nil),
		FixEngine:  fix.NewEngine(kr, nil),
		Estates: []scan.EstateDescriptor{{
			EstateID:  "synth-gui-01",
			Size:      "small",
			Industry:  "fintech",
			SeedLabel: "seed-9",
			Epoch:     "2026",
			EstateDir: estateDir,
			ScopePath: scopePath,
			AtProfile: []string{"live"},
			UpAt:      time.Now().UTC().Format(time.RFC3339),
		}},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// 1. GET /api/estates returns metadata + estate_id only (no raw paths)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/estates", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/estates status %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "scope_path") || strings.Contains(rec.Body.String(), "estate_dir") {
		t.Fatalf("GET /api/estates must not expose raw filesystem paths: %s", rec.Body.String())
	}

	// 2. POST /api/scan with estate_id scans server-resolved scope.json and returns synthetic_estate_id
	scanRec := httptest.NewRecorder()
	h.ServeHTTP(scanRec, httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewBufferString(`{"estate_id":"synth-gui-01"}`)))
	if scanRec.Code != http.StatusOK {
		t.Fatalf("POST /api/scan status %d: %s", scanRec.Code, scanRec.Body.String())
	}
	var scanResp struct {
		SyntheticEstateID string              `json:"synthetic_estate_id"`
		Envelope          crypto.DSSEEnvelope `json:"envelope"`
	}
	if err := json.Unmarshal(scanRec.Body.Bytes(), &scanResp); err != nil {
		t.Fatalf("unmarshal scan response: %v", err)
	}
	if scanResp.SyntheticEstateID != "synth-gui-01" {
		t.Fatalf("expected synthetic_estate_id=synth-gui-01, got %q", scanResp.SyntheticEstateID)
	}

	// 3. POST /api/report/html with synthetic_estate_id embeds the display-layer label
	htmlReqBody, _ := json.Marshal(map[string]any{
		"envelope":            scanResp.Envelope,
		"synthetic_estate_id": scanResp.SyntheticEstateID,
	})
	htmlRec := httptest.NewRecorder()
	h.ServeHTTP(htmlRec, httptest.NewRequest(http.MethodPost, "/api/report/html", bytes.NewReader(htmlReqBody)))
	if htmlRec.Code != http.StatusOK {
		t.Fatalf("POST /api/report/html status %d: %s", htmlRec.Code, htmlRec.Body.String())
	}
	if !strings.Contains(htmlRec.Body.String(), "Synthetic Estate:") || !strings.Contains(htmlRec.Body.String(), "synth-gui-01") {
		t.Fatalf("expected Synthetic Estate label in HTML report response")
	}
}
