package scan_test

import (
	"context"
	"slices"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/fixtures"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

func TestStep1FixtureEstateScanReconcileAndClassify(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatalf("StartEstate: %v", err)
	}
	defer est.Close()

	eng := scan.NewEngine(map[string]cloud.Provider{"aws": est.AWS}, nil)
	out, err := eng.Run(context.Background(), est.Scope)
	if err != nil {
		t.Fatalf("scan.Engine.Run: %v", err)
	}

	// 1. Coverage: unreachable host MUST be in declared_but_not_reached
	if !slices.Contains(out.Coverage.DeclaredButNotReached, "host:host-unreachable") {
		t.Fatalf("expected host:host-unreachable in declared_but_not_reached, got %v", out.Coverage.DeclaredButNotReached)
	}
	if !slices.Contains(out.Coverage.Scanned, "host:host-modern") || !slices.Contains(out.Coverage.Scanned, "cloud:aws-fixture-acct") {
		t.Fatalf("expected host-modern and aws-fixture-acct in scanned, got %v", out.Coverage.Scanned)
	}

	// 2. Planted configured-vs-observed disagreement MUST be reported
	if len(out.Disagreements) == 0 {
		t.Fatal("expected configured-vs-observed disagreement on CloudFront -> classical TLS endpoint")
	}

	// 3. Verify blocked probe classed unknown, hybrid TLS classed hybrid, and all three exposure classes present
	var sawBlockedUnknown, sawHybridTLS, sawHarvestable, sawForgeLater, sawBreaksAtQ bool
	for _, comp := range out.Components {
		for _, f := range comp.Findings {
			if f.ID == "probe-ep-blocked-probe-blocked" && f.Class == model.ClassUnknown {
				sawBlockedUnknown = true
			}
			if f.ID == "probe-ep-tls-hybrid-kex" && f.Class == model.ClassHybrid {
				sawHybridTLS = true
			}
			if f.Class != model.ClassPQC {
				switch f.ExposureClass {
				case model.ExposureHarvestableNow:
					sawHarvestable = true
				case model.ExposureForgeLater:
					sawForgeLater = true
				case model.ExposureBreaksAtQ:
					sawBreaksAtQ = true
				default:
					t.Errorf("non-pqc finding %s missing valid exposure_class: %q", f.ID, f.ExposureClass)
				}
			}
		}
	}
	if !sawBlockedUnknown {
		t.Fatal("blocked probe was not classified as unknown")
	}
	if !sawHybridTLS {
		t.Fatal("live hybrid TLS endpoint was not classified as hybrid")
	}
	if !sawHarvestable || !sawForgeLater || !sawBreaksAtQ {
		t.Fatalf("missing exposure classes: harvestable=%t forge=%t breaks=%t", sawHarvestable, sawForgeLater, sawBreaksAtQ)
	}
}

func TestValidateScopeRejectsEmptyAndWildcards(t *testing.T) {
	if err := scan.ValidateScope(model.ScopeDeclaration{EstateName: "test"}); err == nil {
		t.Fatal("expected empty scope to be rejected")
	}
	if err := scan.ValidateScope(model.ScopeDeclaration{
		EstateName: "test",
		Hosts:      []model.HostScope{{ID: "h1", Address: "*.corp.local:22"}},
	}); err == nil {
		t.Fatal("expected wildcard host to be rejected")
	}
}
