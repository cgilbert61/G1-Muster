package render

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

const sarifSchemaURL = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	ShortDescription sarifMessageText `json:"shortDescription"`
}

type sarifMessageText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string           `json:"ruleId"`
	Level      string           `json:"level"`
	Message    sarifMessageText `json:"message"`
	Locations  []sarifLocation  `json:"locations,omitempty"`
	Properties map[string]any   `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// RenderSARIF exports a valid SARIF 2.1.0 JSON report from a signed posture record.
// Maps harvestable-now -> error, forge-later -> warning, breaks-at-q -> note.
// Pure PQC findings are omitted from SARIF alerts.
func RenderSARIF(p model.PosturePayload, postureHash string) ([]byte, error) {
	ruleMap := make(map[string]sarifRule)
	var results []sarifResult

	for _, f := range p.Findings {
		if f.Class == model.ClassPQC {
			continue
		}
		cat := f.Category
		if cat == "" {
			cat = "cryptographic-asset"
		}
		ruleID := "G1-MUSTER/" + cat
		if _, exists := ruleMap[ruleID]; !exists {
			ruleMap[ruleID] = sarifRule{
				ID:               ruleID,
				Name:             cat,
				ShortDescription: sarifMessageText{Text: fmt.Sprintf("Post-quantum exposure in %s", cat)},
			}
		}

		level := "note"
		switch f.ExposureClass {
		case model.ExposureHarvestableNow:
			level = "error"
		case model.ExposureForgeLater:
			level = "warning"
		case model.ExposureBreaksAtQ:
			level = "note"
		}

		props := map[string]any{
			"finding_id":     f.ID,
			"scope_id":       f.ScopeID,
			"scope_type":     f.ScopeType,
			"crypto_class":   f.Class,
			"exposure_class": f.ExposureClass,
			"source":         f.Evidence.Source,
		}
		if le := f.HandshakeLatency; le != nil {
			props["latency_classes"] = le.Classes
			props["latency_basis"] = le.Basis
			props["latency_parameter_set"] = le.ParameterSet
			props["latency_current_chain_bytes"] = le.CurrentChainBytes
			props["latency_projected_chain_bytes"] = le.ProjectedChainBytes
			props["latency_added_rtts"] = le.AddedRTTs
			if le.MeasuredRTTMs != nil && le.EstimatedAddedMs != nil {
				props["latency_measured_rtt_ms"] = *le.MeasuredRTTMs
				props["latency_estimated_added_ms"] = *le.EstimatedAddedMs
			}
		}

		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessageText{Text: fmt.Sprintf("[%s] [%s] (%s) %s", f.ExposureClass, f.Class, f.ScopeID, f.Summary)},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.Target},
				},
			}},
			Properties: props,
		})
	}

	ruleIDs := make([]string, 0, len(ruleMap))
	for id := range ruleMap {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, ruleMap[id])
	}

	if results == nil {
		results = []sarifResult{}
	}

	doc := sarifLog{
		Schema:  sarifSchemaURL,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "G1 Muster",
					InformationURI: "https://github.com/cgilbert61/G1-Muster",
					Version:        "2.0.2",
					Rules:          rules,
				},
			},
			Results: results,
			Properties: map[string]any{
				"estate_name":     p.EstateName,
				"record_id":       p.RecordID,
				"posture_sha256":  postureHash,
				"signing_profile": p.SigningProfile,
				"class_counts":    p.Counts,
				"exposure_counts": p.ExposureCounts,
				"latency_counts":  p.LatencyCounts,
			},
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}
