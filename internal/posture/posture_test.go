package posture_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fixtures"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/render"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func TestStep2PostureRenderCBOMDeltaAndVerify(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatalf("StartEstate: %v", err)
	}
	defer est.Close()

	kr, err := crypto.GenerateKeyRing()
	if err != nil {
		t.Fatalf("GenerateKeyRing: %v", err)
	}

	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	scanOut, err := eng.Run(context.Background(), est.Scope)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	built, err := posture.BuildEstatePosture(kr, scanOut, 30*24*time.Hour, now)
	if err != nil {
		t.Fatalf("BuildEstatePosture: %v", err)
	}

	if len(built.Components) != 5 {
		t.Fatalf("expected 5 component records (3 hosts + 1 aws + 1 network), got %d", len(built.Components))
	}
	if len(built.PosturePayload.Components) != len(built.Components) {
		t.Fatal("posture rollup component count mismatch")
	}

	// Verify current posture -> genuine + current
	vrep := posture.VerifyPostureEnvelope(kr, built.PostureEnvelope, now.Add(24*time.Hour))
	if !vrep.Genuine || !vrep.Current || vrep.Expired || vrep.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("unexpected verify report: %+v", vrep)
	}
	plainVerify := render.RenderVerifyPlain(vrep)
	if !strings.Contains(plainVerify, "GENUINE") || !strings.Contains(plainVerify, "host:host-unreachable") {
		t.Fatalf("plain verify output missing expected fields:\n%s", plainVerify)
	}

	// Verify after 31 days -> genuine + expired
	vexp := posture.VerifyPostureEnvelope(kr, built.PostureEnvelope, now.Add(31*24*time.Hour))
	if !vexp.Genuine || vexp.Current || !vexp.Expired {
		t.Fatalf("expected expired posture at +31d: %+v", vexp)
	}

	// Human + JSON + CBOM renderings
	human := render.RenderHuman(built.PosturePayload, built.PostureSHA256)
	if strings.Contains(strings.ToLower(human), "score") || strings.Contains(human, "%") {
		t.Fatalf("human output must never contain readiness scores or percentages:\n%s", human)
	}
	jsonBytes, err := render.RenderJSON(built.PosturePayload, built.PostureSHA256)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var doc render.ReportDocument
	if err := json.Unmarshal(jsonBytes, &doc); err != nil {
		t.Fatalf("unmarshal JSON report: %v", err)
	}
	if doc.PostureSHA256 != built.PostureSHA256 {
		t.Fatalf("JSON posture hash mismatch")
	}

	cbomBytes, err := render.RenderCBOM(built.PosturePayload, built.PostureSHA256)
	if err != nil {
		t.Fatalf("RenderCBOM: %v", err)
	}
	if !strings.Contains(string(cbomBytes), `"bomFormat": "CycloneDX"`) || !strings.Contains(string(cbomBytes), `"specVersion": "1.6"`) {
		t.Fatalf("invalid CBOM header:\n%s", string(cbomBytes))
	}

	// Drift delta after mutating ALB listener to hybrid
	_ = est.AWS.Apply(context.Background(), est.Scope.Clouds[0], cloud.ChangeRequest{
		ResourceID: "arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/prod-alb/abc/def",
	})
	scanOut2, err := eng.Run(context.Background(), est.Scope)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	built2, err := posture.BuildEstatePosture(kr, scanOut2, 30*24*time.Hour, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("BuildEstatePosture 2: %v", err)
	}
	deltaRep, deltaText := render.RenderDelta(built.PosturePayload, built.PostureSHA256, built2.PosturePayload, built2.PostureSHA256)
	if len(deltaRep.Changed) == 0 {
		t.Fatal("expected ALB listener class change in delta report")
	}
	if !strings.Contains(deltaText, built.PostureSHA256) || !strings.Contains(deltaText, built2.PostureSHA256) {
		t.Fatalf("delta report must name both posture records by hash:\n%s", deltaText)
	}
}
