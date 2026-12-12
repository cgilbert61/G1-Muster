package render

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
)

// ReportDocument is the canonical structure rendered identically to Human and JSON formats.
// Contains exact class counts and the exposure queue only — never a readiness score, grade, or percentage.
type ReportDocument struct {
	RecordID       string                      `json:"record_id"`
	PostureSHA256  string                      `json:"posture_sha256"`
	EstateName     string                      `json:"estate_name"`
	IssuedAt       string                      `json:"issued_at"`
	ExpiresAt      string                      `json:"expires_at"`
	SigningProfile string                      `json:"signing_profile"`
	Counts           model.ClassCounts           `json:"class_counts"`
	ExposureCounts   model.ExposureCounts        `json:"exposure_counts"`
	LatencyCounts    model.LatencyCounts         `json:"latency_counts"`
	ExposureQueue    []model.Finding             `json:"exposure_queue"`
	LatencyImpacted  []model.Finding             `json:"latency_impacted,omitempty"`
	Disagreements    []model.DisagreementFinding `json:"disagreements,omitempty"`
	Coverage         model.CoverageStatement     `json:"coverage_statement"`
	Components       []model.ComponentRef        `json:"components"`
}

// BuildReportDocument builds the ordered exposure queue (harvestable-now -> forge-later -> breaks-at-q)
// and deterministic handshake latency summary (exact counts by class + impacted endpoints).
func BuildReportDocument(p model.PosturePayload, postureHash string) ReportDocument {
	var harvestable, forge, breaks []model.Finding
	var latencyImpacted []model.Finding
	var latCounts model.LatencyCounts
	for _, f := range p.Findings {
		if f.HandshakeLatency != nil {
			switch f.HandshakeLatency.RTTClass {
			case model.LatencyPlusOneRTT:
				latCounts.PlusOneRTT++
			case model.LatencyNone:
				latCounts.None++
			}
			if f.HandshakeLatency.ChainOversize {
				latCounts.ChainOversize++
			}
			if f.HandshakeLatency.RTTClass == model.LatencyPlusOneRTT || f.HandshakeLatency.ChainOversize {
				latencyImpacted = append(latencyImpacted, f)
			}
		}
		if f.Class == model.ClassPQC {
			continue
		}
		switch f.ExposureClass {
		case model.ExposureHarvestableNow:
			harvestable = append(harvestable, f)
		case model.ExposureForgeLater:
			forge = append(forge, f)
		case model.ExposureBreaksAtQ:
			breaks = append(breaks, f)
		}
	}
	if latCounts == (model.LatencyCounts{}) {
		latCounts = p.LatencyCounts
	}
	queue := make([]model.Finding, 0)
	queue = append(queue, harvestable...)
	queue = append(queue, forge...)
	queue = append(queue, breaks...)

	return ReportDocument{
		RecordID:        p.RecordID,
		PostureSHA256:   postureHash,
		EstateName:      p.EstateName,
		IssuedAt:        p.IssuedAt,
		ExpiresAt:       p.ExpiresAt,
		SigningProfile:  p.SigningProfile,
		Counts:          p.Counts,
		ExposureCounts:  p.ExposureCounts,
		LatencyCounts:   latCounts,
		ExposureQueue:   queue,
		LatencyImpacted: latencyImpacted,
		Disagreements:   p.Disagreements,
		Coverage:        p.Coverage,
		Components:      p.Components,
	}
}

// RenderHuman formats the posture record for operators. Counts per class and exposure queue only.
func RenderHuman(p model.PosturePayload, postureHash string) string {
	doc := BuildReportDocument(p, postureHash)
	var b strings.Builder

	fmt.Fprintf(&b, "G1 Muster — Estate Post-Quantum Posture Report\n")
	fmt.Fprintf(&b, "Estate:          %s\n", doc.EstateName)
	fmt.Fprintf(&b, "Record ID:       %s\n", doc.RecordID)
	fmt.Fprintf(&b, "Posture SHA-256: %s\n", doc.PostureSHA256)
	fmt.Fprintf(&b, "Issued / Expiry: %s -> %s\n", doc.IssuedAt, doc.ExpiresAt)
	fmt.Fprintf(&b, "Signing Profile: %s (dual-signed: Ed25519 + ML-DSA)\n\n", doc.SigningProfile)

	fmt.Fprintf(&b, "Class Counts:\n")
	fmt.Fprintf(&b, "  pqc:            %d\n", doc.Counts.PQC)
	fmt.Fprintf(&b, "  hybrid:         %d\n", doc.Counts.Hybrid)
	fmt.Fprintf(&b, "  classical-only: %d\n", doc.Counts.ClassicalOnly)
	fmt.Fprintf(&b, "  unknown:        %d\n\n", doc.Counts.Unknown)

	fmt.Fprintf(&b, "Exposure Queue (harvestable-now -> forge-later -> breaks-at-q):\n")
	fmt.Fprintf(&b, "  harvestable-now: %d | forge-later: %d | breaks-at-q: %d\n",
		doc.ExposureCounts.HarvestableNow, doc.ExposureCounts.ForgeLater, doc.ExposureCounts.BreaksAtQ)
	for _, f := range doc.ExposureQueue {
		fmt.Fprintf(&b, "  [%s] [%s] (%s) %s — %s\n", f.ExposureClass, f.Class, f.ScopeID, f.Target, f.Summary)
	}
	fmt.Fprintln(&b)

	fmt.Fprintf(&b, "Handshake Latency Estimate (ML-DSA Chain + X25519MLKEM768, Counts Only):\n")
	fmt.Fprintf(&b, "  LATENCY-NONE: %d | LATENCY-PLUS-ONE-RTT: %d | LATENCY-CHAIN-OVERSIZE: %d\n",
		doc.LatencyCounts.None, doc.LatencyCounts.PlusOneRTT, doc.LatencyCounts.ChainOversize)
	for _, f := range doc.LatencyImpacted {
		le := f.HandshakeLatency
		clsStr := joinLatencyClasses(le.Classes)
		rttNote := ""
		if le.MeasuredRTTMs != nil && le.EstimatedAddedMs != nil {
			rttNote = fmt.Sprintf(" | measured_rtt=%.2fms -> +%.2fms", *le.MeasuredRTTMs, *le.EstimatedAddedMs)
		}
		fmt.Fprintf(&b, "  [%s] %s (%s, %s): chain %d B -> %d B (flight %d B vs ICW %d B, +%d RTT, client_kex_delta=+%d B%s)\n",
			clsStr, f.Target, le.Basis, le.ParameterSet, le.CurrentChainBytes, le.ProjectedChainBytes,
			le.ProjectedServerFlightBytes, le.ICWBytes, le.AddedRTTs, le.ClientKeyShareDeltaBytes, rttNote)
	}
	fmt.Fprintln(&b)

	if len(doc.Disagreements) > 0 {
		fmt.Fprintf(&b, "Configured-vs-Observed Disagreements (%d):\n", len(doc.Disagreements))
		for _, d := range doc.Disagreements {
			fmt.Fprintf(&b, "  - %s\n    configured: %s\n    observed:   %s\n", d.Summary, d.Configured, d.Observed)
		}
		fmt.Fprintln(&b)
	}

	fmt.Fprintf(&b, "Signed Coverage Statement:\n")
	fmt.Fprintf(&b, "  Scanned (%d):                  %s\n", len(doc.Coverage.Scanned), joinOrNone(doc.Coverage.Scanned))
	fmt.Fprintf(&b, "  Declared but not reached (%d): %s\n", len(doc.Coverage.DeclaredButNotReached), joinOrNone(doc.Coverage.DeclaredButNotReached))
	fmt.Fprintf(&b, "  Never declared (%d):           %s\n", len(doc.Coverage.NeverDeclared), joinOrNone(doc.Coverage.NeverDeclared))
	if doc.Coverage.ScanMode != "" {
		fmt.Fprintf(&b, "  Host scan mode:                %s\n", doc.Coverage.ScanMode)
	}
	if len(doc.Coverage.TargetedPaths) > 0 {
		fmt.Fprintf(&b, "  Targeted paths (%d):           %s\n", len(doc.Coverage.TargetedPaths), joinOrNone(doc.Coverage.TargetedPaths))
	}
	if len(doc.Coverage.CertStoresScanned) > 0 {
		fmt.Fprintf(&b, "  OS cert stores (%d):           %s\n", len(doc.Coverage.CertStoresScanned), joinOrNone(doc.Coverage.CertStoresScanned))
	}
	if len(doc.Coverage.SkippedDirs) > 0 {
		fmt.Fprintf(&b, "  Skipped dirs (%d):             %s\n", len(doc.Coverage.SkippedDirs), joinOrNone(doc.Coverage.SkippedDirs))
	}
	return b.String()
}

// RenderJSON emits the identical posture report structure as indented JSON.
func RenderJSON(p model.PosturePayload, postureHash string) ([]byte, error) {
	doc := BuildReportDocument(p, postureHash)
	return json.MarshalIndent(doc, "", "  ")
}

// CBOMDocument models a CycloneDX 1.6 Cryptography Bill of Materials.
type CBOMDocument struct {
	BOMFormat   string          `json:"bomFormat"`
	SpecVersion string          `json:"specVersion"`
	Version     int             `json:"version"`
	Metadata    CBOMMetadata    `json:"metadata"`
	Components  []CBOMComponent `json:"components"`
}

type CBOMMetadata struct {
	Timestamp string            `json:"timestamp"`
	Tools     []CBOMTool        `json:"tools"`
	Properties []CBOMProperty   `json:"properties"`
}

type CBOMTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type CBOMComponent struct {
	BOMRef           string               `json:"bom-ref"`
	Type             string               `json:"type"`
	Name             string               `json:"name"`
	Description      string               `json:"description"`
	CryptoProperties CBOMCryptoProperties `json:"cryptoProperties"`
	Properties       []CBOMProperty       `json:"properties,omitempty"`
}

type CBOMCryptoProperties struct {
	AssetType           string `json:"assetType"`
	Algorithm           string `json:"algorithm,omitempty"`
	Primitive           string `json:"primitive,omitempty"`
	Protocol            string `json:"protocol,omitempty"`
	CertificateIssuer   string `json:"certificateIssuer,omitempty"`
	CertificateNotAfter string `json:"certificateNotAfter,omitempty"`
}

type CBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RenderCBOM exports a CycloneDX 1.6 Cryptography Bill of Materials from the posture record.
func RenderCBOM(p model.PosturePayload, postureHash string) ([]byte, error) {
	cbom := CBOMDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: CBOMMetadata{
			Timestamp: p.IssuedAt,
			Tools: []CBOMTool{
				{Vendor: "G1163RT Security Labs", Name: "G1 Muster", Version: "0.1.0"},
			},
			Properties: []CBOMProperty{
				{Name: "g1:estate_name", Value: p.EstateName},
				{Name: "g1:posture_sha256", Value: postureHash},
				{Name: "g1:signing_profile", Value: p.SigningProfile},
			},
		},
	}

	for _, f := range p.Findings {
		assetType := "algorithm"
		switch f.Category {
		case "certificate", "acm-cert":
			assetType = "certificate"
		case "kms-key", "signing-key":
			assetType = "related-crypto-material"
		case "tls-endpoint", "ssh-endpoint", "tls-config", "sshd-config", "tls-termination":
			assetType = "protocol"
		}
		alg := f.Evidence.Algorithm
		if alg == "" {
			alg = f.Evidence.KEXGroup
		}
		if alg == "" {
			alg = f.Evidence.Configured
		}
		props := []CBOMProperty{
			{Name: "g1:class", Value: string(f.Class)},
			{Name: "g1:exposure_class", Value: string(f.ExposureClass)},
			{Name: "g1:scope_id", Value: f.ScopeID},
		}
		if le := f.HandshakeLatency; le != nil {
			props = append(props,
				CBOMProperty{Name: "g1:latency_classes", Value: joinLatencyClasses(le.Classes)},
				CBOMProperty{Name: "g1:latency_basis", Value: le.Basis},
				CBOMProperty{Name: "g1:latency_parameter_set", Value: le.ParameterSet},
				CBOMProperty{Name: "g1:latency_current_chain_bytes", Value: fmt.Sprintf("%d", le.CurrentChainBytes)},
				CBOMProperty{Name: "g1:latency_projected_chain_bytes", Value: fmt.Sprintf("%d", le.ProjectedChainBytes)},
				CBOMProperty{Name: "g1:latency_added_rtts", Value: fmt.Sprintf("%d", le.AddedRTTs)},
			)
			if le.MeasuredRTTMs != nil && le.EstimatedAddedMs != nil {
				props = append(props,
					CBOMProperty{Name: "g1:latency_measured_rtt_ms", Value: fmt.Sprintf("%.2f", *le.MeasuredRTTMs)},
					CBOMProperty{Name: "g1:latency_estimated_added_ms", Value: fmt.Sprintf("%.2f", *le.EstimatedAddedMs)},
				)
			}
		}
		cbom.Components = append(cbom.Components, CBOMComponent{
			BOMRef:      f.ID,
			Type:        "cryptographic-asset",
			Name:        f.Target,
			Description: f.Summary,
			CryptoProperties: CBOMCryptoProperties{
				AssetType:           assetType,
				Algorithm:           alg,
				Protocol:            f.Evidence.MinTLSVersion,
				CertificateIssuer:   f.Evidence.Issuer,
				CertificateNotAfter: f.Evidence.ExpiresAt,
			},
			Properties: props,
		})
	}
	return json.MarshalIndent(cbom, "", "  ")
}

// DeltaReport diffs two signed posture records by SHA-256 hash, leading with changes.
type DeltaReport struct {
	OldPostureSHA256 string           `json:"old_posture_sha256"`
	NewPostureSHA256 string           `json:"new_posture_sha256"`
	OldRecordID      string           `json:"old_record_id"`
	NewRecordID      string           `json:"new_record_id"`
	Changed          []FindingChange  `json:"changed"`
	Resolved         []model.Finding  `json:"resolved"`
	Added            []model.Finding  `json:"added"`
	OldCounts        model.ClassCounts `json:"old_counts"`
	NewCounts        model.ClassCounts `json:"new_counts"`
}

// FindingChange describes a single finding whose class or summary changed between scans.
type FindingChange struct {
	FindingID string            `json:"finding_id"`
	Target    string            `json:"target"`
	OldClass  model.CryptoClass `json:"old_class"`
	NewClass  model.CryptoClass `json:"new_class"`
	OldSummary string           `json:"old_summary"`
	NewSummary string           `json:"new_summary"`
}

// RenderDelta compares two posture records and renders a change-first drift delta naming both by hash.
func RenderDelta(oldP model.PosturePayload, oldHash string, newP model.PosturePayload, newHash string) (*DeltaReport, string) {
	oldMap := make(map[string]model.Finding, len(oldP.Findings))
	for _, f := range oldP.Findings {
		oldMap[f.ID] = f
	}
	newMap := make(map[string]model.Finding, len(newP.Findings))
	for _, f := range newP.Findings {
		newMap[f.ID] = f
	}

	rep := &DeltaReport{
		OldPostureSHA256: oldHash,
		NewPostureSHA256: newHash,
		OldRecordID:      oldP.RecordID,
		NewRecordID:      newP.RecordID,
		OldCounts:        oldP.Counts,
		NewCounts:        newP.Counts,
	}

	for _, nf := range newP.Findings {
		of, existed := oldMap[nf.ID]
		if !existed {
			rep.Added = append(rep.Added, nf)
			continue
		}
		if of.Class != nf.Class || of.Summary != nf.Summary {
			rep.Changed = append(rep.Changed, FindingChange{
				FindingID:  nf.ID,
				Target:     nf.Target,
				OldClass:   of.Class,
				NewClass:   nf.Class,
				OldSummary: of.Summary,
				NewSummary: nf.Summary,
			})
		}
	}
	for _, of := range oldP.Findings {
		if _, stillPresent := newMap[of.ID]; !stillPresent {
			rep.Resolved = append(rep.Resolved, of)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "G1 Muster — Posture Drift Delta\n")
	fmt.Fprintf(&b, "From Posture: %s (sha256: %s)\n", rep.OldRecordID, rep.OldPostureSHA256)
	fmt.Fprintf(&b, "To Posture:   %s (sha256: %s)\n\n", rep.NewRecordID, rep.NewPostureSHA256)

	fmt.Fprintf(&b, "Changes First:\n")
	fmt.Fprintf(&b, "  Changed items:  %d\n", len(rep.Changed))
	for _, ch := range rep.Changed {
		fmt.Fprintf(&b, "    ~ %s (%s): %s -> %s\n", ch.FindingID, ch.Target, ch.OldClass, ch.NewClass)
	}
	fmt.Fprintf(&b, "  Resolved items: %d\n", len(rep.Resolved))
	for _, r := range rep.Resolved {
		fmt.Fprintf(&b, "    - %s (%s): %s\n", r.ID, r.Target, r.Summary)
	}
	fmt.Fprintf(&b, "  New items:      %d\n", len(rep.Added))
	for _, a := range rep.Added {
		fmt.Fprintf(&b, "    + %s (%s): [%s] %s\n", a.ID, a.Target, a.Class, a.Summary)
	}
	fmt.Fprintf(&b, "\nClass Counts Delta:\n")
	fmt.Fprintf(&b, "  pqc:            %d -> %d\n", rep.OldCounts.PQC, rep.NewCounts.PQC)
	fmt.Fprintf(&b, "  hybrid:         %d -> %d\n", rep.OldCounts.Hybrid, rep.NewCounts.Hybrid)
	fmt.Fprintf(&b, "  classical-only: %d -> %d\n", rep.OldCounts.ClassicalOnly, rep.NewCounts.ClassicalOnly)
	fmt.Fprintf(&b, "  unknown:        %d -> %d\n", rep.OldCounts.Unknown, rep.NewCounts.Unknown)
	return rep, b.String()
}

// RenderVerifyPlain renders the first-class plain-language verify mode output.
func RenderVerifyPlain(rep *posture.VerificationReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "G1 Muster — Posture Record Verification\n")
	fmt.Fprintf(&b, "Record ID:       %s\n", rep.RecordID)
	fmt.Fprintf(&b, "Posture SHA-256: %s\n", rep.PostureSHA256)
	fmt.Fprintf(&b, "Estate:          %s\n", rep.EstateName)
	if rep.Genuine {
		fmt.Fprintf(&b, "Authenticity:    GENUINE (signature_basis: %s)\n", rep.SignatureBasis)
	} else {
		fmt.Fprintf(&b, "Authenticity:    NOT GENUINE (signature_basis: %s; error: %s)\n", rep.SignatureBasis, rep.VerifyError)
	}
	if rep.Current {
		fmt.Fprintf(&b, "Currency:        CURRENT (expires %s)\n", rep.ExpiresAt)
	} else {
		fmt.Fprintf(&b, "Currency:        EXPIRED (expired %s)\n", rep.ExpiresAt)
	}
	fmt.Fprintf(&b, "Covers:          %s\n", joinOrNone(rep.Covers))
	fmt.Fprintf(&b, "Not Reached:     %s\n", joinOrNone(rep.DeclaredButNotReached))
	fmt.Fprintf(&b, "Never Declared:  %s\n", joinOrNone(rep.NeverDeclared))
	return b.String()
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}

func joinLatencyClasses(classes []model.LatencyClass) string {
	if len(classes) == 0 {
		return string(model.LatencyNone)
	}
	parts := make([]string, 0, len(classes))
	for _, c := range classes {
		parts = append(parts, string(c))
	}
	return strings.Join(parts, ",")
}
