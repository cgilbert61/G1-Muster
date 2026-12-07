package fix

import (
	"fmt"
	"slices"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

// ProjectStance applies selected fix classes on paper to a scanned posture record and emits
// a dual-signed ProjectionRecord explicitly marked as a projection inside the signed payload.
func ProjectStance(
	kr *crypto.KeyRing,
	basePosture model.PosturePayload,
	baseHash string,
	inv *investigate.InvestigationReport,
	selected []model.FixClass,
	now time.Time,
) (crypto.DSSEEnvelope, model.ProjectionPayload, string, error) {
	if kr == nil {
		return crypto.DSSEEnvelope{}, model.ProjectionPayload{}, "", fmt.Errorf("signing keyring required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	verdictByFinding := make(map[string]model.InvestigationItem, len(inv.Items))
	for _, it := range inv.Items {
		verdictByFinding[it.FindingID] = it
	}

	projected := make([]model.Finding, 0, len(basePosture.Findings))
	var resolvedIDs, unchangedIDs []string

	for _, f := range basePosture.Findings {
		fCopy := f
		if it, ok := verdictByFinding[f.ID]; ok && it.Verdict == model.VerdictFixableHere && slices.Contains(selected, it.FixClass) {
			switch it.FixClass {
			case model.FixClassLocalCA:
				fCopy.Class = model.ClassPQC
				fCopy.ExposureClass = ""
			default:
				fCopy.Class = model.ClassHybrid
			}
			fCopy.Summary = fmt.Sprintf("[PROJECTED via %s] %s", it.FixClass, f.Summary)
			resolvedIDs = append(resolvedIDs, f.ID)
		} else {
			unchangedIDs = append(unchangedIDs, f.ID)
		}
		projected = append(projected, fCopy)
	}

	counts, expCounts := scan.CountFindings(projected)
	payload := model.ProjectionPayload{
		SchemaVersion:       "1.0",
		SigningProfile:      crypto.SigningProfileDual,
		IsProjection:        true,
		ProjectionNotice:    "PAPER PROJECTION ONLY: selected fix classes modeled against base posture; not a scanned estate posture record.",
		RecordID:            fmt.Sprintf("projection-%s-%s", basePosture.EstateName, now.UTC().Format("20060102T150405Z")),
		BasePostureHash:     baseHash,
		ProjectedAt:         now.UTC().Format(time.RFC3339),
		SelectedFixClasses:  selected,
		ProjectedFindings:   projected,
		ProjectedCounts:     counts,
		ProjectedExposure:   expCounts,
		ResolvedFindingIDs:  resolvedIDs,
		UnchangedFindingIDs: unchangedIDs,
	}

	env, hash, err := kr.SignStructDual(model.PayloadTypeProjection, payload)
	if err != nil {
		return crypto.DSSEEnvelope{}, model.ProjectionPayload{}, "", err
	}
	return env, payload, hash, nil
}
