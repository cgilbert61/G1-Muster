package render

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

// PrintableHTMLOptions configures optional display-layer-only annotations on the HTML report.
// These never modify model.PosturePayload or any signed DSSE schema.
type PrintableHTMLOptions struct {
	SyntheticEstateID string
}

// RenderPrintableHTML renders a standalone, print-to-PDF-ready light-mode HTML auditor report
// with zero external CDN dependencies. Contains exact class counts, ordered Exposure Queue,
// optional Vendor-Gap Ledger, and the embedded Signed Coverage Statement.
func RenderPrintableHTML(p model.PosturePayload, postureHash string, ledger *investigate.VendorGapLedger) string {
	return RenderPrintableHTMLWithOptions(p, postureHash, ledger, PrintableHTMLOptions{})
}

// RenderPrintableHTMLWithOptions renders the printable HTML auditor report with optional display-layer labels.
func RenderPrintableHTMLWithOptions(p model.PosturePayload, postureHash string, ledger *investigate.VendorGapLedger, opts PrintableHTMLOptions) string {
	doc := BuildReportDocument(p, postureHash)
	var b strings.Builder

	e := html.EscapeString
	b.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>G1 Muster Auditor Report — ` + e(doc.EstateName) + `</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; padding: 28px; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: #ffffff; color: #0f172a; line-height: 1.5; }
    .wrap { max-width: 1040px; margin: 0 auto; }
    .hdr { border-bottom: 2px solid #0284c7; padding-bottom: 14px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
    h1 { margin: 0; font-size: 1.45rem; color: #0f172a; }
    .sub { color: #475569; font-size: 0.85rem; margin-top: 3px; }
    .meta { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 16px; font-size: 0.84rem; margin-bottom: 18px; }
    .meta code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.8rem; word-break: break-all; }
    .counts { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0 22px; }
    .cbox { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; text-align: center; background: #f8fafc; }
    .cbox span { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: #475569; font-weight: 700; }
    .cbox strong { display: block; font-size: 1.7rem; margin-top: 4px; }
    .c-pqc strong { color: #15803d; }
    .c-hyb strong { color: #0284c7; }
    .c-cls strong { color: #b45309; }
    .c-unk strong { color: #6d28d9; }
    h2 { font-size: 1.05rem; color: #0369a1; margin: 22px 0 8px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; margin-top: 6px; }
    th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #f1f5f9; color: #334155; font-size: 0.73rem; text-transform: uppercase; letter-spacing: 0.04em; }
    code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.78rem; }
    .pill { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }
    .p-harvest { background: #fee2e2; color: #b91c1c; }
    .p-forge { background: #fef3c7; color: #b45309; }
    .p-breaks { background: #ede9fe; color: #6d28d9; }
    .p-cls { background: #e0f2fe; color: #0369a1; }
    .cov { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 16px; font-size: 0.82rem; }
    .cov ul { margin: 4px 0 10px 18px; padding: 0; }
    .foot { margin-top: 28px; padding-top: 12px; border-top: 1px solid #cbd5e1; color: #64748b; font-size: 0.76rem; display: flex; justify-content: space-between; }
    @media print { body { padding: 0; } .no-print { display: none; } table { page-break-inside: auto; } tr { page-break-inside: avoid; } }
  </style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1>G1 Muster — Post-Quantum Estate Auditor Report</h1>
      <div class="sub">G1163RT Security Labs · Exact Counts &amp; Exposure Queue (Zero Readiness Scores)</div>
    </div>
    <button class="no-print" onclick="window.print()" style="background:#0284c7;color:#fff;border:none;border-radius:6px;padding:8px 14px;font-weight:700;cursor:pointer">Print / Save as PDF</button>
  </div>
`)

	if strings.TrimSpace(opts.SyntheticEstateID) != "" {
		fmt.Fprintf(&b, `  <div style="background:#eff6ff;border:1px solid #0284c7;border-radius:8px;padding:8px 14px;margin-bottom:14px;font-size:0.86rem;color:#0369a1"><strong>Synthetic Estate:</strong> <code>%s</code> &nbsp;<span style="color:#475569">(display-layer label; signed posture schema unchanged)</span></div>`+"\n", e(strings.TrimSpace(opts.SyntheticEstateID)))
	}

	fmt.Fprintf(&b, `  <div class="meta">
    <div><strong>Estate:</strong> %s &nbsp;|&nbsp; <strong>Record ID:</strong> <code>%s</code></div>
    <div><strong>Posture SHA-256:</strong> <code>%s</code></div>
    <div><strong>Issued / Expires:</strong> %s &rarr; %s &nbsp;|&nbsp; <strong>Signing Profile:</strong> <code>%s</code> (Ed25519 + ML-DSA-65 FIPS 204)</div>
  </div>
`, e(doc.EstateName), e(doc.RecordID), e(doc.PostureSHA256), e(doc.IssuedAt), e(doc.ExpiresAt), e(doc.SigningProfile))

	fmt.Fprintf(&b, `  <div class="counts">
    <div class="cbox c-pqc"><span>PQC</span><strong>%d</strong></div>
    <div class="cbox c-hyb"><span>Hybrid</span><strong>%d</strong></div>
    <div class="cbox c-cls"><span>Classical-Only</span><strong>%d</strong></div>
    <div class="cbox c-unk"><span>Unknown</span><strong>%d</strong></div>
  </div>
`, doc.Counts.PQC, doc.Counts.Hybrid, doc.Counts.ClassicalOnly, doc.Counts.Unknown)

	fmt.Fprintf(&b, `  <h2>Exposure Queue (harvestable-now: %d | forge-later: %d | breaks-at-q: %d)</h2>
  <table>
    <thead><tr><th>Exposure</th><th>Class</th><th>Scope</th><th>Target</th><th>Summary</th></tr></thead>
    <tbody>
`, doc.ExposureCounts.HarvestableNow, doc.ExposureCounts.ForgeLater, doc.ExposureCounts.BreaksAtQ)

	if len(doc.ExposureQueue) == 0 {
		b.WriteString(`      <tr><td colspan="5">Zero non-PQC items in the exposure queue for this scan.</td></tr>` + "\n")
	} else {
		nowUTC := time.Now().UTC()
		for _, f := range doc.ExposureQueue {
			pillCls := "p-breaks"
			if f.ExposureClass == model.ExposureHarvestableNow {
				pillCls = "p-harvest"
			} else if f.ExposureClass == model.ExposureForgeLater {
				pillCls = "p-forge"
			}
			expBadge := ""
			if f.Evidence.ExpiresAt != "" {
				if expT, err := time.Parse(time.RFC3339, f.Evidence.ExpiresAt); err == nil {
					days := int(expT.Sub(nowUTC).Hours() / 24)
					if days < 0 {
						expBadge = ` <span class="pill p-harvest">EXPIRED</span>`
					} else if days <= 30 {
						expBadge = fmt.Sprintf(` <span class="pill p-harvest">expires in %dd</span>`, days)
					} else if days <= 90 {
						expBadge = fmt.Sprintf(` <span class="pill p-forge">expires in %dd</span>`, days)
					}
				}
			}
			fmt.Fprintf(&b, `      <tr><td><span class="pill %s">%s</span></td><td><span class="pill p-cls">%s</span></td><td><code>%s</code></td><td><code>%s</code></td><td>%s%s</td></tr>`+"\n",
				pillCls, e(string(f.ExposureClass)), e(string(f.Class)), e(f.ScopeID), e(f.Target), e(f.Summary), expBadge)
		}
	}
	b.WriteString("    </tbody>\n  </table>\n")

	fmt.Fprintf(&b, `  <h2>Handshake Latency Estimate (ML-DSA Chain + X25519MLKEM768)</h2>
  <div class="grid" style="grid-template-columns:repeat(3,1fr)">
    <div class="card"><div class="lbl">LATENCY-NONE</div><div class="num c-pqc">%d</div></div>
    <div class="card"><div class="lbl">LATENCY-PLUS-ONE-RTT</div><div class="num c-cls">%d</div></div>
    <div class="card"><div class="lbl">LATENCY-CHAIN-OVERSIZE (&gt;64 KB)</div><div class="num c-unk">%d</div></div>
  </div>
`, doc.LatencyCounts.None, doc.LatencyCounts.PlusOneRTT, doc.LatencyCounts.ChainOversize)
	if len(doc.LatencyImpacted) > 0 {
		b.WriteString(`  <table>
    <thead><tr><th>Classes</th><th>Target</th><th>Basis / Set</th><th>Chain Bytes (Current → Projected)</th><th>Added RTTs / Measured RTT</th></tr></thead>
    <tbody>
`)
		for _, f := range doc.LatencyImpacted {
			le := f.HandshakeLatency
			rttDetail := fmt.Sprintf("+%d RTT (flight %d B vs ICW %d B)", le.AddedRTTs, le.ProjectedServerFlightBytes, le.ICWBytes)
			if le.MeasuredRTTMs != nil && le.EstimatedAddedMs != nil {
				rttDetail += fmt.Sprintf(" · measured %.2f ms → +%.2f ms", *le.MeasuredRTTMs, *le.EstimatedAddedMs)
			}
			fmt.Fprintf(&b, `      <tr><td><span class="pill p-harvest">%s</span></td><td><code>%s</code></td><td>%s · %s</td><td>%d B → <strong>%d B</strong> (+%d B client KEX)</td><td>%s</td></tr>`+"\n",
				e(joinLatencyClasses(le.Classes)), e(f.Target), e(le.Basis), e(le.ParameterSet),
				le.CurrentChainBytes, le.ProjectedChainBytes, le.ClientKeyShareDeltaBytes, e(rttDetail))
		}
		b.WriteString("    </tbody>\n  </table>\n")
	}
	b.WriteString(`  <div class="cov" style="margin-top:0.5rem"><strong>What this means:</strong> Post-quantum certificates (ML-DSA) are larger than classical ECDSA/RSA chains. <strong>LATENCY-NONE</strong> fits within one TCP Initial Congestion Window (&le; 14,600 B, 0 extra RTTs). <strong>LATENCY-PLUS-ONE-RTT</strong> exceeds ICW and adds +1 round-trip per new TLS handshake (hybrid X25519MLKEM768 key exchange alone adds +1,184 B and rarely adds an RTT). <strong>LATENCY-CHAIN-OVERSIZE</strong> (&gt; 64 KB chain) warns of potential firewall/load-balancer drops — shorten certificate chains before PQC cert rollout. <em>Declared</em> rows omit synthetic ms; <em>measured</em> rows show live-probed RTT.</div>` + "\n")

	if ledger != nil && len(ledger.Groups) > 0 {
		fmt.Fprintf(&b, `  <h2>Vendor-Gap Ledger (providers-move · KB %s)</h2>
  <table>
    <thead><tr><th>Provider</th><th>Scope</th><th>Target</th><th>Guidance</th></tr></thead>
    <tbody>
`, e(ledger.KBVersion))
		for _, g := range ledger.Groups {
			for _, it := range g.Items {
				fmt.Fprintf(&b, `      <tr><td><strong>%s</strong></td><td><code>%s</code></td><td><code>%s</code></td><td>%s</td></tr>`+"\n",
					e(g.Provider), e(it.ScopeID), e(it.Target), e(it.Guidance))
			}
		}
		b.WriteString("    </tbody>\n  </table>\n")
	}

	b.WriteString(`  <h2>Signed Coverage Statement</h2>
  <div class="cov">
`)
	fmt.Fprintf(&b, "    <div><strong>Scanned (%d):</strong> %s</div>\n", len(doc.Coverage.Scanned), e(joinOrNone(doc.Coverage.Scanned)))
	fmt.Fprintf(&b, "    <div><strong>Declared but not reached (%d):</strong> %s</div>\n", len(doc.Coverage.DeclaredButNotReached), e(joinOrNone(doc.Coverage.DeclaredButNotReached)))
	fmt.Fprintf(&b, "    <div><strong>Never declared (%d):</strong> %s</div>\n", len(doc.Coverage.NeverDeclared), e(joinOrNone(doc.Coverage.NeverDeclared)))
	if doc.Coverage.ScanMode != "" {
		fmt.Fprintf(&b, "    <div><strong>Host scan mode:</strong> <code>%s</code></div>\n", e(doc.Coverage.ScanMode))
	}
	if len(doc.Coverage.TargetedPaths) > 0 {
		fmt.Fprintf(&b, "    <div><strong>Targeted paths (%d):</strong> <code>%s</code></div>\n", len(doc.Coverage.TargetedPaths), e(strings.Join(doc.Coverage.TargetedPaths, ", ")))
	}
	if len(doc.Coverage.CertStoresScanned) > 0 {
		fmt.Fprintf(&b, "    <div><strong>OS cert stores (%d):</strong> <code>%s</code></div>\n", len(doc.Coverage.CertStoresScanned), e(strings.Join(doc.Coverage.CertStoresScanned, ", ")))
	}
	if len(doc.Coverage.SkippedDirs) > 0 {
		fmt.Fprintf(&b, "    <div><strong>Skipped dirs (%d):</strong> <code>%s</code></div>\n", len(doc.Coverage.SkippedDirs), e(strings.Join(doc.Coverage.SkippedDirs, ", ")))
	}
	b.WriteString(`  </div>
  <div class="foot">
    <span>Generated by G1 Muster (Apache 2.0) · G1163RT Security Labs</span>
    <span>Verify with: muster verify --in posture.dsse.json --pub muster-pub.json</span>
  </div>
</div>
</body>
</html>
`)
	return b.String()
}
