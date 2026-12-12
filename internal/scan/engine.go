package scan

import (
	"context"
	"fmt"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

// EstateScanOutput is the structured, reconciled output of Movement 1 across all declared scopes.
type EstateScanOutput struct {
	EstateName     string
	ScannedAt      string
	Components     []ScopeScanResult
	Disagreements  []model.DisagreementFinding
	Coverage       model.CoverageStatement
	Counts         model.ClassCounts
	ExposureCounts model.ExposureCounts
	LatencyCounts  model.LatencyCounts
}

// ScopeScanResult holds the raw findings and reachability for one declared scope (host, network, or cloud).
type ScopeScanResult struct {
	ScopeID        string
	ScopeType      model.ScopeType
	Reachable      bool
	UnreachableMsg string
	Findings       []model.Finding
	Disagreements  []model.DisagreementFinding
	Counts         model.ClassCounts
	ExposureCounts model.ExposureCounts
	LatencyCounts  model.LatencyCounts
}

// Engine executes declared-only estate scans and reconciles as-configured vs as-observed pictures.
type Engine struct {
	CloudProviders map[string]cloud.Provider
	DialFunc       DialFunc
}

// NewEngine creates a Scan Engine with optional cloud providers and custom dialer.
func NewEngine(providers map[string]cloud.Provider, dialFn DialFunc) *Engine {
	if providers == nil {
		providers = make(map[string]cloud.Provider)
	}
	return &Engine{
		CloudProviders: providers,
		DialFunc:       dialFn,
	}
}

// Run executes Movement 1 over the validated ScopeDeclaration.
func (e *Engine) Run(ctx context.Context, scope model.ScopeDeclaration) (*EstateScanOutput, error) {
	if err := ValidateScope(scope); err != nil {
		return nil, err
	}

	out := &EstateScanOutput{
		EstateName: scope.EstateName,
		ScannedAt:  time.Now().UTC().Format(time.RFC3339),
		Coverage: model.CoverageStatement{
			Scanned:               []string{},
			DeclaredButNotReached: []string{},
			NeverDeclared:         append([]string(nil), scope.Unscoped...),
		},
	}

	configuredByResource := make(map[string]cloud.ConfiguredEndpoint)
	observedByLinked := make(map[string]ProbeResult)
	latOpts := LatencyOptions{
		ParameterSet: scope.MLDSAParameterSet,
		ICWBytes:     scope.ICWBytes,
	}

	// 1. Scan declared Linux hosts
	for _, h := range scope.Hosts {
		hr := ScanHost(ctx, h, e.DialFunc)
		attachDeclaredLatencyEstimates(hr.Findings, latOpts)
		comp := ScopeScanResult{
			ScopeID:        h.ID,
			ScopeType:      model.ScopeTypeHost,
			Reachable:      hr.Reachable,
			UnreachableMsg: hr.UnreachableErr,
			Findings:       hr.Findings,
		}
		comp.Counts, comp.ExposureCounts = CountFindings(comp.Findings)
		comp.LatencyCounts = CountLatency(comp.Findings)
		out.Components = append(out.Components, comp)
		if hr.Reachable {
			out.Coverage.Scanned = append(out.Coverage.Scanned, "host:"+h.ID)
			if hr.ScanMode != "" {
				out.Coverage.ScanMode = hr.ScanMode
			}
			for _, tp := range hr.TargetedPaths {
				out.Coverage.TargetedPaths = append(out.Coverage.TargetedPaths, fmt.Sprintf("host:%s:%s", h.ID, tp))
			}
			for _, cs := range hr.CertStoresScanned {
				out.Coverage.CertStoresScanned = append(out.Coverage.CertStoresScanned, fmt.Sprintf("host:%s:%s", h.ID, cs))
			}
			for _, sd := range h.SkipDirs {
				out.Coverage.SkippedDirs = append(out.Coverage.SkippedDirs, fmt.Sprintf("host:%s:%s", h.ID, sd))
			}
		} else {
			out.Coverage.DeclaredButNotReached = append(out.Coverage.DeclaredButNotReached, "host:"+h.ID)
		}
	}

	// 2. Scan declared AWS cloud accounts (read-only)
	for _, c := range scope.Clouds {
		prov, ok := e.CloudProviders[c.Provider]
		if !ok {
			comp := ScopeScanResult{
				ScopeID:        c.ID,
				ScopeType:      model.ScopeTypeCloud,
				Reachable:      false,
				UnreachableMsg: fmt.Sprintf("no cloud provider configured for %q", c.Provider),
			}
			out.Components = append(out.Components, comp)
			out.Coverage.DeclaredButNotReached = append(out.Coverage.DeclaredButNotReached, "cloud:"+c.ID)
			continue
		}
		inv, err := prov.Inventory(ctx, c)
		if err != nil {
			comp := ScopeScanResult{
				ScopeID:        c.ID,
				ScopeType:      model.ScopeTypeCloud,
				Reachable:      false,
				UnreachableMsg: err.Error(),
			}
			out.Components = append(out.Components, comp)
			out.Coverage.DeclaredButNotReached = append(out.Coverage.DeclaredButNotReached, "cloud:"+c.ID)
			continue
		}
		for k, v := range inv.ConfiguredEndpoints {
			configuredByResource[k] = v
		}
		out.Coverage.RegionsScanned = append(out.Coverage.RegionsScanned, inv.RegionsScanned...)
		attachDeclaredLatencyEstimates(inv.Findings, latOpts)
		comp := ScopeScanResult{
			ScopeID:   c.ID,
			ScopeType: model.ScopeTypeCloud,
			Reachable: true,
			Findings:  inv.Findings,
		}
		comp.Counts, comp.ExposureCounts = CountFindings(comp.Findings)
		comp.LatencyCounts = CountLatency(comp.Findings)
		out.Components = append(out.Components, comp)
		out.Coverage.Scanned = append(out.Coverage.Scanned, "cloud:"+c.ID)
	}

	// 3. Probe declared network ranges / endpoints
	for _, n := range scope.Networks {
		comp := ScopeScanResult{
			ScopeID:   n.ID,
			ScopeType: model.ScopeTypeNetwork,
			Reachable: false,
		}
		anyReached := false
		for _, ep := range n.Endpoints {
			pr := ProbeEndpointWithLatency(ctx, n.ID, ep, e.DialFunc, latOpts)
			if pr.Reachable {
				anyReached = true
				comp.Findings = append(comp.Findings, pr.Findings...)
				if ep.LinkedTo != "" {
					observedByLinked[ep.LinkedTo] = pr
				}
			} else {
				out.Coverage.DeclaredButNotReached = append(out.Coverage.DeclaredButNotReached, fmt.Sprintf("endpoint:%s(%s)", ep.ID, ep.Address))
			}
		}
		comp.Reachable = anyReached
		comp.Counts, comp.ExposureCounts = CountFindings(comp.Findings)
		comp.LatencyCounts = CountLatency(comp.Findings)
		out.Components = append(out.Components, comp)
		if anyReached {
			out.Coverage.Scanned = append(out.Coverage.Scanned, "network:"+n.ID)
		} else {
			out.Coverage.DeclaredButNotReached = append(out.Coverage.DeclaredButNotReached, "network:"+n.ID)
		}
	}

	// 3b. Scan explicitly declared local Docker containers (read-only docker cp of Linux crypto paths)
	for _, ctr := range scope.Containers {
		comp := ScanDockerContainer(ctx, ctr)
		attachDeclaredLatencyEstimates(comp.Findings, latOpts)
		comp.LatencyCounts = CountLatency(comp.Findings)
		out.Components = append(out.Components, comp)
		if comp.Reachable {
			out.Coverage.Scanned = append(out.Coverage.Scanned, "container:"+ctr.Name)
		} else {
			out.Coverage.DeclaredButNotReached = append(out.Coverage.DeclaredButNotReached, "container:"+ctr.Name)
		}
	}

	// 4. Reconcile two pictures: as-configured vs as-observed
	for resID, cfg := range configuredByResource {
		obs, ok := observedByLinked[resID]
		if !ok || !obs.Reachable || obs.Blocked {
			continue
		}
		if cfg.HybridConfigured != obs.HybridLive {
			d := model.DisagreementFinding{
				ID:         fmt.Sprintf("disagreement-%s", sanitizeID(obs.Target.ID)),
				ScopeID:    obs.Target.ID,
				Target:     resID,
				Configured: fmt.Sprintf("policy=%s hybrid_configured=%t", cfg.TLSPolicy, cfg.HybridConfigured),
				Observed:   fmt.Sprintf("endpoint=%s hybrid_negotiated=%t", obs.Target.Address, obs.HybridLive),
				Summary:    fmt.Sprintf("Configured-vs-observed disagreement on %s: API reports hybrid=%t (%s) but live probe to %s negotiated hybrid=%t", resID, cfg.HybridConfigured, cfg.TLSPolicy, obs.Target.Address, obs.HybridLive),
			}
			out.Disagreements = append(out.Disagreements, d)
		}
	}

	// Aggregate exact counts across all components (counts only, never a score)
	var allFindings []model.Finding
	for _, c := range out.Components {
		allFindings = append(allFindings, c.Findings...)
	}
	out.Counts, out.ExposureCounts = CountFindings(allFindings)
	out.LatencyCounts = CountLatency(allFindings)
	return out, nil
}

// attachDeclaredLatencyEstimates attaches a deterministic declared-basis PQC handshake
// latency estimate to every inventoried TLS config or TLS termination finding that does
// not already have a measured estimate.
func attachDeclaredLatencyEstimates(findings []model.Finding, opts LatencyOptions) {
	for i := range findings {
		if findings[i].HandshakeLatency != nil {
			continue
		}
		switch findings[i].Category {
		case "tls-config", "tls-termination", "data-plane-tls":
			findings[i].HandshakeLatency = EstimateHandshakeLatency(LatencyInput{
				Basis:   "declared",
				Certs:   DefaultDeclaredECDSAChain(3),
				Options: opts,
			})
		}
	}
}

// CountFindings tallies exact item counts per cryptographic class and exposure class.
func CountFindings(findings []model.Finding) (model.ClassCounts, model.ExposureCounts) {
	var cc model.ClassCounts
	var ec model.ExposureCounts
	for _, f := range findings {
		switch f.Class {
		case model.ClassPQC:
			cc.PQC++
		case model.ClassHybrid:
			cc.Hybrid++
		case model.ClassClassicalOnly:
			cc.ClassicalOnly++
		default:
			cc.Unknown++
		}
		if f.Class != model.ClassPQC {
			switch f.ExposureClass {
			case model.ExposureHarvestableNow:
				ec.HarvestableNow++
			case model.ExposureForgeLater:
				ec.ForgeLater++
			case model.ExposureBreaksAtQ:
				ec.BreaksAtQ++
			}
		}
	}
	return cc, ec
}
