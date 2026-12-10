package render

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

func redactToken(prefix, val string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(trimmed))
	return fmt.Sprintf("redacted:%s:%s", prefix, hex.EncodeToString(sum[:])[:10])
}

// RedactPosture returns a blast-radius-safe copy of PosturePayload where internal
// hostnames, IPs, account IDs, and internal file paths are deterministically hashed
// (`redacted:<kind>:<sha256[:10]>`), while exact class counts, exposure tiers,
// categories, and public CA/provider names are preserved verbatim.
func RedactPosture(p model.PosturePayload) model.PosturePayload {
	out := p
	out.EstateName = redactToken("estate", p.EstateName)

	// Redact coverage statement internal paths & scope names
	out.Coverage = model.CoverageStatement{
		Scanned:               redactSlice("scope", p.Coverage.Scanned),
		DeclaredButNotReached: redactSlice("scope", p.Coverage.DeclaredButNotReached),
		NeverDeclared:         append([]string(nil), p.Coverage.NeverDeclared...),
		RegionsScanned:        append([]string(nil), p.Coverage.RegionsScanned...),
		SkippedDirs:           redactSlice("dir", p.Coverage.SkippedDirs),
		ScanMode:              p.Coverage.ScanMode,
		TargetedPaths:         redactSlice("path", p.Coverage.TargetedPaths),
		CertStoresScanned:     append([]string(nil), p.Coverage.CertStoresScanned...),
	}

	// Redact component refs
	out.Components = make([]model.ComponentRef, len(p.Components))
	for i, c := range p.Components {
		c.ScopeID = redactToken("scope", c.ScopeID)
		out.Components[i] = c
	}

	// Redact findings while preserving class, exposure_class, category, algorithm, and public CA/provider names
	out.Findings = make([]model.Finding, len(p.Findings))
	for i, f := range p.Findings {
		f.ScopeID = redactToken("scope", f.ScopeID)
		if f.Evidence.PublicCA {
			// Public CA roots/bundles keep their provider/issuer identity; only hash local file path prefix
			f.Target = redactToken("public-ca-path", f.Target)
		} else {
			f.Target = redactToken("target", f.Target)
			f.Summary = fmt.Sprintf("[%s] %s (%s)", f.Category, f.Class, f.Evidence.Algorithm)
			if f.Evidence.Issuer != "" {
				f.Evidence.Issuer = redactToken("issuer", f.Evidence.Issuer)
			}
		}
		if f.Evidence.Attachment != "" {
			f.Evidence.Attachment = redactToken("attachment", f.Evidence.Attachment)
		}
		if len(f.Evidence.Details) > 0 {
			cleanDetails := make(map[string]string, len(f.Evidence.Details))
			for k, v := range f.Evidence.Details {
				switch k {
				case "store", "server_stack", "transport", "mldsa65_paired", "openssl_mlkem_capable", "openssh_hybrid_capable", "kubeconfig_role":
					cleanDetails[k] = v
				default:
					cleanDetails[k] = redactToken("detail", v)
				}
			}
			f.Evidence.Details = cleanDetails
		}
		out.Findings[i] = f
	}

	// Redact disagreements
	out.Disagreements = make([]model.DisagreementFinding, len(p.Disagreements))
	for i, d := range p.Disagreements {
		d.ScopeID = redactToken("scope", d.ScopeID)
		d.Target = redactToken("target", d.Target)
		d.Summary = fmt.Sprintf("Configured-vs-observed disagreement on %s", d.Target)
		out.Disagreements[i] = d
	}

	return out
}

func redactSlice(prefix string, items []string) []string {
	if len(items) == 0 {
		return items
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = redactToken(prefix, it)
	}
	return out
}
