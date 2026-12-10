package posture_test

import (
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/render"
)

func TestEvaluateGatePassBreachAndRegression(t *testing.T) {
	base := model.PosturePayload{
		EstateName:     "ci-estate",
		RecordID:       "p-1",
		Counts:         model.ClassCounts{PQC: 1, Hybrid: 2, ClassicalOnly: 3},
		ExposureCounts: model.ExposureCounts{HarvestableNow: 1, ForgeLater: 4},
	}

	// 1. Pass within thresholds
	res := posture.EvaluateGate(base, posture.GateOptions{MaxHarvestable: 2, MaxClassical: 5})
	if !res.Passed {
		t.Fatalf("expected gate PASS, got breaches: %v", res.Breaches)
	}

	// 2. Threshold breach
	res = posture.EvaluateGate(base, posture.GateOptions{MaxHarvestable: 0, MaxClassical: 2})
	if res.Passed || len(res.Breaches) != 2 {
		t.Fatalf("expected 2 threshold breaches, got passed=%t breaches=%v", res.Passed, res.Breaches)
	}

	// 3. Regression detection vs baseline
	regressed := base
	regressed.RecordID = "p-2"
	regressed.Counts.ClassicalOnly = 4
	regressed.ExposureCounts.HarvestableNow = 2
	res = posture.EvaluateGate(regressed, posture.GateOptions{
		MaxHarvestable:   -1,
		MaxClassical:     -1,
		FailOnRegression: true,
		Baseline:         &base,
	})
	if res.Passed || len(res.Breaches) != 2 {
		t.Fatalf("expected 2 regression breaches, got passed=%t breaches=%v", res.Passed, res.Breaches)
	}
}

func TestEncryptDecryptAtRestAndRedactPosture(t *testing.T) {
	enc, err := crypto.EncryptAtRest([]byte(`{"secret":"posture"}`), "strong-passphrase")
	if err != nil {
		t.Fatalf("EncryptAtRest: %v", err)
	}
	dec, err := crypto.DecryptAtRest(enc, "strong-passphrase")
	if err != nil || string(dec) != `{"secret":"posture"}` {
		t.Fatalf("DecryptAtRest failed: err=%v dec=%q", err, string(dec))
	}
	if _, err := crypto.DecryptAtRest(enc, "wrong-passphrase"); err == nil {
		t.Fatal("expected wrong passphrase to fail decryption")
	}

	orig := model.PosturePayload{
		EstateName: "secret-corp-prod",
		Counts:     model.ClassCounts{ClassicalOnly: 2},
		Findings: []model.Finding{
			{
				ScopeID:  "db-prod-01",
				Target:   `C:\secret\internal.pem`,
				Category: "certificate",
				Class:    model.ClassClassicalOnly,
				Evidence: model.Evidence{Algorithm: "SHA256-RSA", Issuer: "Secret Internal CA"},
			},
			{
				ScopeID:  "db-prod-01",
				Target:   `C:\Program Files\Git\usr\ssl\cert.pem`,
				Category: "certificate",
				Class:    model.ClassClassicalOnly,
				Evidence: model.Evidence{Algorithm: "SHA256-RSA", PublicCA: true, Provider: "public-ca-root-store", Issuer: "DigiCert Global Root G2"},
			},
		},
	}
	red := render.RedactPosture(orig)
	if red.EstateName == orig.EstateName || red.Counts.ClassicalOnly != 2 {
		t.Fatalf("unexpected redaction result: estate=%q counts=%+v", red.EstateName, red.Counts)
	}
	if red.Findings[0].Target == orig.Findings[0].Target || red.Findings[0].Evidence.Issuer == "Secret Internal CA" {
		t.Fatalf("internal finding not redacted: %+v", red.Findings[0])
	}
	if red.Findings[1].Evidence.Provider != "public-ca-root-store" || red.Findings[1].Evidence.Issuer != "DigiCert Global Root G2" {
		t.Fatalf("public CA provider/issuer should be preserved: %+v", red.Findings[1].Evidence)
	}
}
