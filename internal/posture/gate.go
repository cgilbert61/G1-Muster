package posture

import (
	"fmt"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// GateOptions defines CI/CD policy thresholds and optional baseline regression checks.
// Uses exact item counts only — never readiness scores, grades, or percentages.
type GateOptions struct {
	MaxHarvestable   int  // < 0 disables check
	MaxClassical     int  // < 0 disables check
	FailOnRegression bool // fail if classical-only or harvestable-now increased vs Baseline
	Baseline         *model.PosturePayload
}

// GateResult summarizes a deterministic CI/CD policy gate evaluation.
type GateResult struct {
	Passed   bool     `json:"passed"`
	Breaches []string `json:"breaches,omitempty"`
	Summary  string   `json:"summary"`
}

// EvaluateGate evaluates a posture record against exact count thresholds and optional baseline regression.
func EvaluateGate(p model.PosturePayload, opts GateOptions) GateResult {
	var breaches []string

	if opts.MaxHarvestable >= 0 && p.ExposureCounts.HarvestableNow > opts.MaxHarvestable {
		breaches = append(breaches, fmt.Sprintf("harvestable-now count %d exceeds policy max %d", p.ExposureCounts.HarvestableNow, opts.MaxHarvestable))
	}
	if opts.MaxClassical >= 0 && p.Counts.ClassicalOnly > opts.MaxClassical {
		breaches = append(breaches, fmt.Sprintf("classical-only count %d exceeds policy max %d", p.Counts.ClassicalOnly, opts.MaxClassical))
	}
	if opts.FailOnRegression && opts.Baseline != nil {
		if p.Counts.ClassicalOnly > opts.Baseline.Counts.ClassicalOnly {
			breaches = append(breaches, fmt.Sprintf("regression: classical-only increased from %d to %d (+%d)",
				opts.Baseline.Counts.ClassicalOnly, p.Counts.ClassicalOnly, p.Counts.ClassicalOnly-opts.Baseline.Counts.ClassicalOnly))
		}
		if p.ExposureCounts.HarvestableNow > opts.Baseline.ExposureCounts.HarvestableNow {
			breaches = append(breaches, fmt.Sprintf("regression: harvestable-now increased from %d to %d (+%d)",
				opts.Baseline.ExposureCounts.HarvestableNow, p.ExposureCounts.HarvestableNow, p.ExposureCounts.HarvestableNow-opts.Baseline.ExposureCounts.HarvestableNow))
		}
	}

	var b strings.Builder
	if len(breaches) == 0 {
		fmt.Fprintf(&b, "G1 Muster Policy Gate: PASS\n")
	} else {
		fmt.Fprintf(&b, "G1 Muster Policy Gate: FAIL (%d breach(es))\n", len(breaches))
	}
	fmt.Fprintf(&b, "  Estate: %s | Record: %s\n", p.EstateName, p.RecordID)
	fmt.Fprintf(&b, "  Counts: pqc=%d hybrid=%d classical-only=%d unknown=%d\n",
		p.Counts.PQC, p.Counts.Hybrid, p.Counts.ClassicalOnly, p.Counts.Unknown)
	fmt.Fprintf(&b, "  Exposure: harvestable-now=%d forge-later=%d breaks-at-q=%d\n",
		p.ExposureCounts.HarvestableNow, p.ExposureCounts.ForgeLater, p.ExposureCounts.BreaksAtQ)
	for _, br := range breaches {
		fmt.Fprintf(&b, "  [BREACH] %s\n", br)
	}

	return GateResult{
		Passed:   len(breaches) == 0,
		Breaches: breaches,
		Summary:  b.String(),
	}
}
