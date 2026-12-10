package investigate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/kb"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

// InvestigationReport holds the KB-backed remediation verdict for every non-pqc finding.
type InvestigationReport struct {
	PostureSHA256 string                    `json:"posture_sha256"`
	KBVersion     string                    `json:"kb_version"`
	KBSHA256      string                    `json:"kb_sha256"`
	StaleWarning  string                    `json:"stale_warning,omitempty"`
	Items         []model.InvestigationItem `json:"items"`
}

// VendorGapGroup aggregates all providers-move findings for a single vendor/provider.
type VendorGapGroup struct {
	Provider string                    `json:"provider"`
	Items    []model.InvestigationItem `json:"items"`
}

// VendorGapLedger is the dated, evidence-backed document an operator hands a vendor.
type VendorGapLedger struct {
	PostureSHA256 string           `json:"posture_sha256"`
	KBVersion     string           `json:"kb_version"`
	Groups        []VendorGapGroup `json:"provider_groups"`
}

// Investigate evaluates every non-pqc finding in p against the verified external knowledge base.
func Investigate(p model.PosturePayload, postureHash string, loadedKB *kb.LoadedKB) *InvestigationReport {
	rep := &InvestigationReport{
		PostureSHA256: postureHash,
		KBVersion:     loadedKB.Payload.KBVersion,
		KBSHA256:      loadedKB.SHA256,
		StaleWarning:  loadedKB.StaleWarning,
	}

	byCategory := make(map[string]model.KBEntry)
	for _, e := range loadedKB.Payload.Entries {
		if e.MatchCategory != "" {
			byCategory[e.MatchCategory] = e
		}
	}

	for _, f := range p.Findings {
		if f.Class == model.ClassPQC || f.Class == model.ClassHybrid {
			continue
		}
		item := classifyGap(f, byCategory)
		rep.Items = append(rep.Items, item)
	}
	return rep
}

func classifyGap(f model.Finding, byCategory map[string]model.KBEntry) model.InvestigationItem {
	base := model.InvestigationItem{
		FindingID:     f.ID,
		ScopeID:       f.ScopeID,
		Target:        f.Target,
		Class:         f.Class,
		ExposureClass: f.ExposureClass,
	}

	// Blocked / unknown probes have no actionable path until reachability is restored
	if f.Class == model.ClassUnknown {
		base.Verdict = model.VerdictNoKnownPath
		base.Guidance = "Probe was blocked or inconclusive; inspect network ACLs/firewalls and re-scan before selecting a remediation."
		return base
	}

	switch f.Category {
	case "tls-config":
		if f.Evidence.Details["openssl_mlkem_capable"] == "true" {
			return applyKBEntry(base, byCategory["tls-config"])
		}
		return applyKBEntry(base, byCategory["tls-config-legacy"])

	case "sshd-config":
		if f.Evidence.Details["openssh_hybrid_capable"] == "true" {
			return applyKBEntry(base, byCategory["sshd-config"])
		}
		return applyKBEntry(base, byCategory["sshd-config-legacy"])

	case "acm-cert":
		return applyKBEntry(base, byCategory["acm-cert"])

	case "kms-key":
		if e, ok := byCategory[f.Evidence.Provider]; ok {
			return applyKBEntry(base, e)
		}
		return applyKBEntry(base, byCategory["kms-key"])

	case "tls-termination":
		if e, ok := byCategory[f.Evidence.Provider]; ok {
			return applyKBEntry(base, e)
		}
		return applyKBEntry(base, byCategory["tls-termination"])

	case "certificate":
		if f.Evidence.PublicCA {
			if e, ok := byCategory["public-ca-root-store"]; ok && f.Evidence.Provider == "public-ca-root-store" {
				return applyKBEntry(base, e)
			}
			return applyKBEntry(base, byCategory["acm-cert"])
		}
		return applyKBEntry(base, byCategory["certificate"])

	case "signing-key":
		return applyKBEntry(base, byCategory["signing-key"])

	case "tls-endpoint":
		return applyKBEntry(base, byCategory["tls-config"])

	case "ssh-endpoint":
		return applyKBEntry(base, byCategory["sshd-config"])

	default:
		base.Verdict = model.VerdictNoKnownPath
		base.Guidance = "No remediation path is recorded for this category in the current knowledge base."
		return base
	}
}

func applyKBEntry(item model.InvestigationItem, entry model.KBEntry) model.InvestigationItem {
	if entry.ID == "" {
		item.Verdict = model.VerdictNoKnownPath
		item.Guidance = "No matching entry in knowledge base."
		return item
	}
	item.Verdict = entry.Verdict
	item.FixClass = entry.FixClass
	item.UpgradeTarget = entry.UpgradeTarget
	item.Provider = entry.Provider
	item.Guidance = fmt.Sprintf("%s (as of %s; source: %s)", entry.Guidance, entry.AsOf, entry.Source)
	item.KBEntryID = entry.ID
	item.AsOf = entry.AsOf
	item.Source = entry.Source
	return item
}

// RenderVendorGapLedger aggregates every providers-move item into a dated, evidence-backed ledger.
func RenderVendorGapLedger(rep *InvestigationReport) (*VendorGapLedger, string) {
	grouped := make(map[string][]model.InvestigationItem)
	for _, it := range rep.Items {
		if it.Verdict != model.VerdictProvidersMove {
			continue
		}
		prov := it.Provider
		if prov == "" {
			prov = "Unspecified Provider"
		}
		grouped[prov] = append(grouped[prov], it)
	}

	providers := make([]string, 0, len(grouped))
	for k := range grouped {
		providers = append(providers, k)
	}
	sort.Strings(providers)

	ledger := &VendorGapLedger{
		PostureSHA256: rep.PostureSHA256,
		KBVersion:     rep.KBVersion,
	}
	var b strings.Builder
	fmt.Fprintf(&b, "G1 Muster — Vendor-Gap Ledger (providers-move items)\n")
	fmt.Fprintf(&b, "Posture SHA-256: %s | KB Version: %s\n", rep.PostureSHA256, rep.KBVersion)
	if rep.StaleWarning != "" {
		fmt.Fprintf(&b, "%s\n", rep.StaleWarning)
	}
	fmt.Fprintln(&b)

	for _, prov := range providers {
		items := grouped[prov]
		ledger.Groups = append(ledger.Groups, VendorGapGroup{Provider: prov, Items: items})
		fmt.Fprintf(&b, "Provider: %s (%d items)\n", prov, len(items))
		for _, it := range items {
			fmt.Fprintf(&b, "  - [%s] %s (%s)\n    verdict: providers-move | as-of: %s | source: %s\n    note:    %s\n",
				it.ExposureClass, it.Target, it.FindingID, it.AsOf, it.Source, it.Guidance)
		}
		fmt.Fprintln(&b)
	}
	return ledger, b.String()
}
