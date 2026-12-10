package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

const oscalVersion = "1.1.2"

// deterministicUUID derives a stable RFC 4122 v5-like UUID from a seed string so OSCAL exports are reproducible.
func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte("g1-muster-oscal:" + seed))
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	h := hex.EncodeToString(sum[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// oscalControlForFinding maps a non-PQC finding to the primary NIST SP 800-53 Rev. 5 control ID:
//   - SC-8:  Transmission Confidentiality and Integrity (harvestable-now TLS/SSH/data-plane KEX)
//   - SC-12: Cryptographic Key Establishment and Management (KMS, signing keys, key-pairing)
//   - SC-13: Cryptographic Protection (classical-only certificates, algorithms, CA stores)
func oscalControlForFinding(f model.Finding) (controlID, controlTitle string) {
	cat := strings.ToLower(f.Category)
	if f.ExposureClass == model.ExposureHarvestableNow {
		return "sc-8", "SC-8 Transmission Confidentiality and Integrity"
	}
	if strings.Contains(cat, "key") || strings.Contains(cat, "kms") || strings.Contains(cat, "signing") {
		return "sc-12", "SC-12 Cryptographic Key Establishment and Management"
	}
	return "sc-13", "SC-13 Cryptographic Protection"
}

// RenderOSCAL exports a valid OSCAL 1.1.2 Assessment Results & embedded POA&M JSON document
// mapping non-PQC findings to NIST SP 800-53 controls (SC-8, SC-12, SC-13) with exact class and exposure counts.
func RenderOSCAL(p model.PosturePayload, postureHash string) ([]byte, error) {
	nowStr := p.IssuedAt
	if nowStr == "" {
		nowStr = time.Now().UTC().Format(time.RFC3339)
	}

	var observations []map[string]any
	var findings []map[string]any
	var poamItems []map[string]any
	controlSet := make(map[string]bool)

	for _, f := range p.Findings {
		if f.Class == model.ClassPQC {
			continue
		}
		ctrlID, ctrlTitle := oscalControlForFinding(f)
		controlSet[ctrlID] = true

		obsUUID := deterministicUUID("obs:" + p.RecordID + ":" + f.ID)
		findUUID := deterministicUUID("finding:" + p.RecordID + ":" + f.ID)
		poamUUID := deterministicUUID("poam:" + p.RecordID + ":" + f.ID)

		observations = append(observations, map[string]any{
			"uuid":        obsUUID,
			"title":       fmt.Sprintf("%s (%s)", f.Category, f.ScopeID),
			"description": f.Summary,
			"methods":     []string{"EXAMINE", "TEST"},
			"types":       []string{"finding"},
			"collected":   nowStr,
			"props": []map[string]any{
				{"name": "target", "value": f.Target},
				{"name": "scope_id", "value": f.ScopeID},
				{"name": "scope_type", "value": string(f.ScopeType)},
				{"name": "crypto_class", "value": string(f.Class)},
				{"name": "exposure_class", "value": string(f.ExposureClass)},
				{"name": "source", "value": f.Evidence.Source},
			},
		})

		findings = append(findings, map[string]any{
			"uuid":        findUUID,
			"title":       fmt.Sprintf("[%s] %s — %s", strings.ToUpper(ctrlID), f.Category, f.Target),
			"description": f.Summary,
			"target": map[string]any{
				"type":      "objective-id",
				"target-id": ctrlID + "_obj",
				"status": map[string]any{
					"state":  "not-satisfied",
					"reason": string(f.ExposureClass),
				},
			},
			"related-observations": []map[string]any{
				{"observation-uuid": obsUUID},
			},
			"props": []map[string]any{
				{"name": "control-id", "value": ctrlID},
				{"name": "control-title", "value": ctrlTitle},
				{"name": "crypto-class", "value": string(f.Class)},
				{"name": "exposure-class", "value": string(f.ExposureClass)},
			},
		})

		poamItems = append(poamItems, map[string]any{
			"uuid":        poamUUID,
			"title":       fmt.Sprintf("Remediate %s (%s) under %s", f.Category, f.Target, strings.ToUpper(ctrlID)),
			"description": fmt.Sprintf("[%s / %s] %s", f.ExposureClass, f.Class, f.Summary),
			"props": []map[string]any{
				{"name": "control-id", "value": ctrlID},
				{"name": "scope-id", "value": f.ScopeID},
				{"name": "exposure-class", "value": string(f.ExposureClass)},
				{"name": "crypto-class", "value": string(f.Class)},
				{"name": "finding-uuid", "value": findUUID},
			},
		})
	}

	if observations == nil {
		observations = []map[string]any{}
	}
	if findings == nil {
		findings = []map[string]any{}
	}
	if poamItems == nil {
		poamItems = []map[string]any{}
	}

	var assessedControls []map[string]any
	for _, cid := range []string{"sc-8", "sc-12", "sc-13"} {
		assessedControls = append(assessedControls, map[string]any{"control-id": cid})
	}

	metadata := map[string]any{
		"title":         fmt.Sprintf("G1 Muster Post-Quantum Assessment Results & POA&M — %s", p.EstateName),
		"last-modified": nowStr,
		"version":       p.RecordID,
		"oscal-version": oscalVersion,
		"props": []map[string]any{
			{"name": "posture_sha256", "value": postureHash},
			{"name": "signing_profile", "value": p.SigningProfile},
			{"name": "count_pqc", "value": fmt.Sprintf("%d", p.Counts.PQC)},
			{"name": "count_hybrid", "value": fmt.Sprintf("%d", p.Counts.Hybrid)},
			{"name": "count_classical_only", "value": fmt.Sprintf("%d", p.Counts.ClassicalOnly)},
			{"name": "count_unknown", "value": fmt.Sprintf("%d", p.Counts.Unknown)},
			{"name": "exposure_harvestable_now", "value": fmt.Sprintf("%d", p.ExposureCounts.HarvestableNow)},
			{"name": "exposure_forge_later", "value": fmt.Sprintf("%d", p.ExposureCounts.ForgeLater)},
			{"name": "exposure_breaks_at_q", "value": fmt.Sprintf("%d", p.ExposureCounts.BreaksAtQ)},
		},
	}

	doc := map[string]any{
		"assessment-results": map[string]any{
			"uuid":     deterministicUUID("ar:" + p.RecordID + ":" + postureHash),
			"metadata": metadata,
			"import-ap": map[string]any{
				"href": "#g1-muster-declared-scope",
			},
			"results": []map[string]any{{
				"uuid":        deterministicUUID("result:" + p.RecordID),
				"title":       fmt.Sprintf("Declared-Scope Cryptographic Posture (%s)", p.EstateName),
				"description": "Exact post-quantum cryptographic class counts and ordered exposure queue mapped to NIST SP 800-53 Rev. 5 (SC-8, SC-12, SC-13). No readiness scores or grades are computed.",
				"start":       nowStr,
				"reviewed-controls": map[string]any{
					"control-selections": []map[string]any{{
						"include-controls": assessedControls,
					}},
				},
				"observations": observations,
				"findings":     findings,
			}},
		},
		"plan-of-action-and-milestones": map[string]any{
			"uuid":       deterministicUUID("poam-doc:" + p.RecordID + ":" + postureHash),
			"metadata":   metadata,
			"poam-items": poamItems,
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
