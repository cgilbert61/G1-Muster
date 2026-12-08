package muster_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/gui"
	"github.com/cgilbert61/G1-Muster/pkg/muster"
)

func TestLocalSDKSimulatePCFastScanVerifyAndCBOM(t *testing.T) {
	sdk, err := muster.NewLocalSDK(nil)
	if err != nil {
		t.Fatalf("NewLocalSDK: %v", err)
	}

	res, err := sdk.SimulatePCFastScan()
	if err != nil {
		t.Fatalf("SimulatePCFastScan: %v", err)
	}
	if res.PostureSHA256 == "" {
		t.Fatal("expected non-empty posture SHA-256")
	}
	if res.Report.Counts.ClassicalOnly == 0 {
		t.Fatal("expected classical-only findings in simulated PC fast scan")
	}
	if res.Report.Coverage.ScanMode != "targeted" {
		t.Fatalf("expected scan_mode=targeted, got %q", res.Report.Coverage.ScanMode)
	}

	ver := sdk.Verify(res.Envelope)
	if !ver.Genuine {
		t.Fatalf("expected simulated posture to verify as genuine: %+v", ver)
	}

	cbom, err := sdk.ExportCBOM(res.Envelope)
	if err != nil {
		t.Fatalf("ExportCBOM: %v", err)
	}
	if !strings.Contains(string(cbom), `"CycloneDX"`) {
		t.Fatalf("expected CycloneDX JSON, got: %s", string(cbom))
	}

	sarif, err := sdk.ExportSARIF(res.Envelope)
	if err != nil {
		t.Fatalf("ExportSARIF: %v", err)
	}
	if !strings.Contains(string(sarif), `"2.1.0"`) || !strings.Contains(string(sarif), `"G1-MUSTER/`) {
		t.Fatalf("expected SARIF 2.1.0 JSON, got: %s", string(sarif))
	}
}

func TestHTTPClientAgainstGUIServer(t *testing.T) {
	sdk, err := muster.NewLocalSDK(nil)
	if err != nil {
		t.Fatalf("NewLocalSDK: %v", err)
	}
	handler, err := gui.NewHandler(gui.Config{
		ListenAddr: "127.0.0.1:8080",
		AuthToken:  "test-token",
		KeyRing:    sdk.KeyRing,
		ScanEngine: sdk.ScanEngine,
		FixEngine:  sdk.FixEngine,
	})
	if err != nil {
		t.Fatalf("gui.NewHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	client := muster.NewHTTPClient(srv.URL, "test-token")
	health, err := client.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if health["status"] != "ok" {
		t.Fatalf("unexpected health response: %+v", health)
	}

	demo, err := client.SimulatePCFastScan(context.Background())
	if err != nil {
		t.Fatalf("SimulatePCFastScan HTTP: %v", err)
	}
	if len(demo.Report.ExposureQueue) == 0 {
		t.Fatal("expected exposure queue items from HTTP demo endpoint")
	}
}
