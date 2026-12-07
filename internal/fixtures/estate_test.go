package fixtures_test

import (
	"context"
	"os"
	"testing"

	"github.com/cgilbert61/G1-Muster/internal/fixtures"
)

func TestFixtureEstateBootsCleanly(t *testing.T) {
	est, err := fixtures.StartEstate(t.TempDir())
	if err != nil {
		t.Fatalf("StartEstate: %v", err)
	}
	defer est.Close()

	if _, err := os.Stat(est.ModernNginxPath); err != nil {
		t.Fatalf("modern nginx missing: %v", err)
	}
	if _, err := os.Stat(est.BrokenConfigPath); err != nil {
		t.Fatalf("broken config missing: %v", err)
	}
	inv, err := est.AWS.Inventory(context.Background(), est.Scope.Clouds[0])
	if err != nil {
		t.Fatalf("mock AWS inventory: %v", err)
	}
	if len(inv.Findings) != 4 {
		t.Fatalf("expected 4 mock AWS findings, got %d", len(inv.Findings))
	}
}
