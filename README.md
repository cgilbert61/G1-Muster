<p align="center">
  <img src="docs/assets/g1_logo.jpg" alt="G1163RT Security Labs Logo" width="110" />
</p>

<h1 align="center">G1 Muster — by G1163RT Security Labs</h1>

<p align="center">
  <a href="https://github.com/cgilbert61/G1-Muster/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cgilbert61/G1-Muster/ci.yml?branch=main&label=CI" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go" alt="Go 1.26" /></a>
  <img src="https://img.shields.io/badge/Dual--Signed-Ed25519%20%2B%20ML--DSA--65%20(FIPS%20204)-7c3aed.svg" alt="Dual-Signed Ed25519 + ML-DSA-65 FIPS 204" />
  <img src="https://img.shields.io/badge/CBOM-CycloneDX%201.6-0284c7.svg" alt="CycloneDX 1.6 CBOM" />
  <img src="https://img.shields.io/badge/Compliance-NIST%20SP%20800--53%20%2F%20GovReady--Q-15803d.svg" alt="NIST SP 800-53 / GovReady-Q" />
  <a href="reports/fedsecops_report.md"><img src="https://img.shields.io/badge/Federal%20DevSecOps-Empirical%20Gates-0f766e.svg" alt="Federal DevSecOps" /></a>
  <a href="CODE_OF_CONDUCT.md"><img src="https://img.shields.io/badge/Community-Contributor%20Covenant%20v2.1-475569.svg" alt="Community Profile" /></a>
</p>

**Standalone, single-binary, zero-telemetry Post-Quantum Estate Scanner, Auditor, and Safe Remediator.**

G1 Muster is an open-source Go platform that an operator runs directly from their own seat to inventory classical and post-quantum cryptography across declared hosts, Windows Certificate Stores, network endpoints, and multi-cloud accounts (AWS, Azure, GCP) — emitting expiring, **dual-signed (`Ed25519 + ML-DSA-65`, FIPS 204)** DSSE posture records, CycloneDX 1.6 CBOMs, vendor-gap ledgers, and rollback-protected remediation fixes.

1. **Declared-Scope Scanner, Fast Targeted PC Scan, OS Cert Stores & Containers:** Inspects local and remote Linux/Windows hosts (agentless SSH for both Linux configs/certs/keys and Windows Server `Cert:\` stores + `sshd_config`), jumps directly to known OS/user crypto directories (`scan_mode: targeted`) in ~1–3 seconds, queries native **Windows CryptoAPI stores** and **macOS Keychains**, parses embedded **kubeconfig** (`~/.kube/config`) certificates and **PKCS#12 (`.p12`/`.pfx`)** bundles, inspects explicitly declared **Docker containers** (`containers[]`), probes live TLS 1.3 (`X25519MLKEM768`) and SSH (`mlkem768x25519-sha256`) endpoints, and inventories AWS, Azure, and GCP control-plane APIs read-only.
2. **Dual-Signed Estate Posture, Fleet Rollup, Handshake Latency Estimate, CBOM, SARIF & OSCAL:** Rolls up per-scope signed component records (or distributed per-host postures via **`muster rollup`**) by SHA-256 hash into an expiring, dual-signed (`Ed25519 + ML-DSA-65`) DSSE posture envelope with an embedded signed `CoverageStatement`, deterministic **Handshake Latency Estimate** (`LATENCY-NONE`, `LATENCY-PLUS-ONE-RTT`, `LATENCY-CHAIN-OVERSIZE`), CycloneDX 1.6 CBOM export, **SARIF 2.1.0** (`muster sarif`), **OSCAL 1.1.2** (`muster oscal`), and standalone **Printable HTML Auditor Report** (exact item counts per class and ordered exposure queue only — never readiness scores or grades).
3. **External KB Investigator & Vendor-Gap Ledger:** Evaluates every non-PQC gap against an external, publisher dual-signed NIST FIPS 203/204/205 knowledge base ([docs/kb.md](docs/kb.md)) — automatically separating operator-actionable items from **Waiting on Vendor (`providers-move`)** items like OS public root stores, Git CA bundles, and public CAs into a dated, evidence-backed Vendor-Gap Ledger.
4. **Propose-by-Default Fix Engine with Plain-English Summary, Local ML-DSA CA & Rollback:** Supports five fix classes (`hybrid-tls`, `ssh-hybrid-kex`, `key-pairing`, `local-ca` with passphrase-encrypted key + dual ML-DSA-65/Ed25519 root, and `aws-key-cert`) with a Plain-English Fix Summary card, pre-change snapshots, atomic writes, pre/post validation with automatic rollback, one-click **Re-Scan & Drift Delta**, and a one-click **▶ Full Demo Loop (Scan → Fix All → Re-Scan)**.
5. **First-Class Plain-Language Verify Mode & Public Go SDK:** Independently verifies dual signatures (`Ed25519 + ML-DSA-65`), expiry/currency, and signed coverage boundaries in plain language from the CLI, embedded Web GUI, or public Go SDK (`github.com/cgilbert61/G1-Muster/pkg/muster`).

> [!TIP]
> **Test & Grade G1 Muster Locally with [G1 Estate Factory](https://github.com/cgilbert61/G1-Estate-Factory):**
> Need a realistic local enterprise to scan without renting cloud estates? **G1 Estate Factory** generates deterministic `small` / `mid` / `fortune500` synthetic enterprises across 7 industries with live hybrid PQC TLS (`X25519MLKEM768`), OpenSSH 9.9 (`mlkem768x25519-sha256`), and stock OpenSSL/nginx (legacy TLS 1.0/1.1) containers, fixture host trees, dormant `.p12`/`.kubeconfig`/orphan-key artifacts, `linked_to` config-vs-observed divergences, Compose schedule windows, and correlated fault campaigns. G1 Muster v2.1.2+ auto-discovers running estates via `~/.g1/estates/<estate-id>.json` (`muster scan --estate <id>` or the GUI **Estate Selector** dropdown), and `estate-factory grade --verify-key` grades the resulting dual-signed `posture.dsse.json` against ground truth (`truth.json`).

---

## Run in GitHub Actions (1-Minute Setup)

Add deterministic post-quantum cryptography scanning and SARIF 2.1.0 Code Scanning alerts to any repository using **[cgilbert61/G1-Muster-Action](https://github.com/cgilbert61/G1-Muster-Action)**:

```yaml
- uses: cgilbert61/G1-Muster-Action@v1
  with:
    path: .
    fail-on: harvestable-now
```

- Downloads a pinned, SHA-256-verified Linux release binary of `muster` (zero telemetry, zero source-code regex guessing).
- Uploads **SARIF 2.1.0** to GitHub Code Scanning and enforces an exact-count policy gate (`harvestable-now`, `classical-only`, or `none`).
- Pass an optional `signing-key` secret to emit and upload an **Ed25519 + ML-DSA-65 (FIPS 204)** dual-signed DSSE posture record and **CycloneDX 1.6 CBOM** as workflow artifacts.
- See [`.github/workflows/pqc.yml`](.github/workflows/pqc.yml) for how this repository dogfoods `cgilbert61/G1-Muster-Action@v1`.

---

## Visual Demonstration & Console Walkthrough

### 1. Configure & Scan (Fast Targeted PC Scan, Simulated Demo & Full Demo Loop)
> Select **Fast Targeted Scan (1–3s)** to jump directly to known OS/user crypto locations, kubeconfigs, PKCS#12 bundles, and Windows Certificate Stores, declare optional **Docker Containers**, click **⚡ Simulate PC Fast Scan (Demo)**, or click **▶ Full Demo Loop (Scan → Fix All → Re-Scan)** to run the entire scan → remediate → re-scan → drift delta workflow in one click (zero real files touched).

<p align="center">
  <img src="docs/assets/gui_configure_scan.png" alt="G1 Muster Configure and Scan Tab" width="920" />
</p>

### 2. Report, Exposure Queue & Handshake Latency Estimate (Search/Filter Pills, Waiting on Vendor & Exports)
> Every scan produces exact counts per class (`pqc`, `hybrid`, `classical-only`, `unknown`), an actionable-first Exposure Queue with live search & filter pills (`All`, `harvestable-now`, `forge-later`, `breaks-at-q`, `classical-only`, `hybrid`, `Expiring <30d`, `Expiring <90d`), a dedicated **Handshake Latency Estimate** card (`LATENCY-NONE`, `LATENCY-PLUS-ONE-RTT`, `LATENCY-CHAIN-OVERSIZE` with a plain-English **"What this means"** explainer), automatic **Waiting on Vendor** triage for OS root stores and public CA bundles, and one-click exports for **Printable HTML Auditor Report**, **CycloneDX 1.6 CBOM**, **SARIF 2.1.0**, **OSCAL 1.1.2**, and **Posture DSSE**.

<p align="center">
  <img src="docs/assets/gui_report_exposure.png" alt="G1 Muster Report and Exposure Queue Tab" width="920" />
</p>

### 3. Propose & Fix (Plain-English Fix Summary + Read-Only Diff)
> Propose is always the default and modifies nothing. The **Plain-English Fix Summary** explains what the fix does, which target it touches, how snapshot/rollback safety works, and any reload command or cloud IAM permissions required, alongside the clean unified diff and collapsible signed JSON output.

<p align="center">
  <img src="docs/assets/gui_propose_fix.png" alt="G1 Muster Propose and Fix Tab with Plain-English Summary" width="920" />
</p>

### 4. First-Class Verify Mode
> Paste any dual-signed DSSE posture envelope to verify authenticity (`Ed25519 + ML-DSA-65`), currency/expiration, and exact signed coverage boundaries in plain language.

<p align="center">
  <img src="docs/assets/gui_verify.png" alt="G1 Muster Verify Record Tab" width="920" />
</p>

---

## Repository Layout

```text
G1-Muster/
├── cmd/muster/              # Single static binary CLI & embedded GUI entrypoint
├── pkg/muster/              # Public Go SDK (in-process LocalSDK + remote HTTPClient + tests)
├── internal/
│   ├── cli/                 # CLI subcommands (scan, fast-scan, rollup, posture, cbom, sarif, oscal, sign, verify-file, gate, decrypt, delta, verify, investigate, ledger, project, fix, gui, keygen, kb)
│   ├── scan/                # Declared-scope engine, targeted scanner, OS cert stores, JKS/PKCS#12/kubeconfig, data-plane TLS configs, TLS/SSH prober, deterministic latency calculator, simulated PC demo
│   ├── cloud/               # Unified read-only cloud.Provider interface (aws/, azure/, gcp/)
│   ├── crypto/              # RFC 8785 JCS canonicalization and dual-signed DSSE (Ed25519 + ML-DSA-65 FIPS 204)
│   ├── posture/             # Per-scope component records, estate rollup, hash-chaining, and verification
│   ├── investigate/         # External KB evaluator and Vendor-Gap Ledger generator
│   ├── fix/                 # Propose/apply engine with snapshots, validation, rollback, projections, and demo handlers
│   ├── kb/                  # Dual-signed external knowledge base loader & verifier
│   ├── render/              # Human, JSON, Delta, Verify, Printable HTML, CycloneDX 1.6 CBOM, SARIF 2.1.0, and OSCAL 1.1.2 renderers
│   ├── gui/                 # Embedded local web GUI server and static assets (CLI parity)
│   ├── model/               # Canonical domain types and signed payload contracts
│   └── fixtures/            # Deterministic mock estate fixtures for offline testing
├── docs/
│   ├── sdk.md               # Go SDK and CLI quickstart guide
│   ├── kb.md                # Manual external dual-signed KB verification & loading guide (zero auto-fetch)
│   └── assets/              # Institutional logo, social preview card, and live Light-Mode GUI screenshots
├── examples/mock-demo/      # Reproducible end-to-end mock estate demonstration
├── reports/
│   ├── fedsecops_report.md  # Empirical Federal DevSecOps verification report
│   └── fedsecops_summary.json # Machine-readable executed verification gates
├── tests/                   # End-to-end acceptance test suite
├── .github/workflows/       # CI (ci.yml) and dual binary + multi-arch GHCR Release (release.yml)
├── action.yml               # Declared-scope estate composite Action (for Repo Mode CI, use cgilbert61/G1-Muster-Action@v1)
├── packaging/               # Homebrew formula (muster.rb) & Winget manifest template (G1163RT.Muster.yaml)
├── Dockerfile               # Multi-arch FROM scratch container build (linux/amd64, linux/arm64)
├── docker-compose.yml       # Core and demo Docker Compose profiles
├── install.bat / install.sh # One-click Windows and Linux/macOS Docker installers
└── vendor/                  # Vendored Go dependencies for reproducible offline builds
```

---

## Core Domain Schema & Signed Contracts

### `ScopeDeclaration` (`internal/model/types.go`)
| Field | Type | Description |
|---|---|---|
| `estate_name` | `string` | Operator-declared estate identifier (required). |
| `hosts[]` | `HostScope` | Explicit SSH (`address`) or local (`local_root`, `scan_mode: targeted\|full`, `include_cert_store`, `extra_dirs`, `skip_dirs`, `only_dirs`). |
| `networks[]` | `NetworkScope` | Explicit CIDRs and `tls`/`ssh` endpoint targets (wildcards rejected). |
| `clouds[]` | `CloudScope` | Explicit `aws`, `azure`, or `gcp` accounts, regions, and storage buckets. |
| `never_declared[]` | `[]string` | Explicitly out-of-scope assets attested inside the signed coverage statement. |
| `icw_bytes` / `mldsa_parameter_set` | `int` / `string` | Optional overrides for Handshake Latency Estimate (default `14600` B ICW, `ML-DSA-65`; also overridable via `--icw-bytes` / `--mldsa-param-set`). |

### `PosturePayload` & `CoverageStatement` (Dual-Signed DSSE)
| Field | Type | Description |
|---|---|---|
| `signing_profile` | `string` | `dual:ed25519+ml-dsa-65` (Ed25519 + NIST FIPS 204 ML-DSA-65). |
| `issued_at` / `expires_at` | `RFC 3339` | Mandatory validity window (default 30 days). |
| `counts` | `ClassCounts` | Exact counts: `pqc`, `hybrid`, `classical_only`, `unknown` (never scores/grades). |
| `exposure_counts` | `ExposureCounts` | Exact counts: `harvestable_now`, `forge_later`, `breaks_at_q`. |
| `latency_counts` | `LatencyCounts` | Exact TLS handshake latency counts: `latency_none`, `latency_plus_one_rtt`, `latency_chain_oversize` (no scores/grades). |
| `coverage_statement` | `CoverageStatement` | Attests `scanned`, `declared_but_not_reached`, `never_declared`, `scan_mode`, `targeted_paths`, `cert_stores_scanned`, `skipped_dirs`, `regions_scanned`. |
| `components[]` | `ComponentRef` | SHA-256 hash links to each signed per-scope component record. |

### `FixPayload` & CycloneDX 1.6 CBOM
| Artifact | Key Guarantees |
|---|---|
| `FixPayload` (DSSE) | Hash-linked to `posture_hash`; records `fix_class`, `outcome` (`proposed`, `applied`, `written-not-live`, `already-in-place`, `failed`), `before_state`, `after_state`, `diff`, `confirmation`, and `validation` (pre/post check + rollback). |
| CycloneDX 1.6 CBOM | Exported via `muster cbom` or `POST /api/cbom`; maps every finding to `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `cryptoProperties` (`assetType`, `algorithm`, `certificateIssuer`, `certificateNotAfter`). |

---

## Quickstart — Dual Distribution Paths & Go SDK

> [!IMPORTANT]
> Choose **Option A (Native Go Binary)** whenever you want to inspect your **Windows Certificate Store** (`CurrentUser\My`, `LocalMachine\My`, `Root`, `CA`) or local Windows/macOS host directories directly. Choose **Option B (Docker `FROM scratch`)** for sandboxed Linux/CI pipelines or instant zero-install demos.

### Option A — Native Go Binary (GitHub Releases or `go install`)
Download the prebuilt static binary for your OS/arch (plus the signed external KB bundle `muster-kb.dsse.json` & `muster-pub.json`, verified via `SHA256SUMS.txt` — manual download only, zero auto-fetch) from [GitHub Releases](https://github.com/cgilbert61/G1-Muster/releases), or install directly with Go 1.26+:

#### Windows Native GUI (Download & Run in 30 Seconds — Full Windows Certificate Store Support)
1. Download **`muster_v2.1.1_windows_amd64.exe`**, **`muster-kb.dsse.json`**, and **`muster-pub.json`** from [GitHub Releases](https://github.com/cgilbert61/G1-Muster/releases) into a folder (e.g., `C:\g1-muster`).
2. Open PowerShell in that folder and run:
   ```powershell
   # Verify the external dual-signed KB (optional, recommended)
   .\muster_v2.1.1_windows_amd64.exe kb verify --kb muster-kb.dsse.json --pub muster-pub.json

   # Launch the native Windows Web GUI (localhost-only, no bearer token required)
   .\muster_v2.1.1_windows_amd64.exe gui `
     --listen 127.0.0.1:8089 `
     --key muster-keys.json `
     --kb muster-kb.dsse.json `
     --kb-pub muster-pub.json
   ```
3. Open **http://127.0.0.1:8089** in your browser, click **⚡ Fast Scan This PC** (with **Include Windows Certificate Store** checked), and click **Scan Estate & Generate Report**.

#### CLI & Build from Source
```powershell
# Install via Go
go install github.com/cgilbert61/G1-Muster/cmd/muster@latest

# Or build locally from source
CGO_ENABLED=0 go build -mod=vendor -buildvcs=false -trimpath -ldflags="-s -w" -o dist/muster.exe ./cmd/muster

# 1-command Fast Targeted PC Scan (+ Windows Certificate Store on Windows)
.\dist\muster.exe fast-scan --key muster-keys.json --out pc-posture.dsse.json

# Scan a discovered synthetic estate from ~/.g1/estates/*.json (never auto-selected when 2+ are live)
.\dist\muster.exe scan --estate <estate-id> --key muster-keys.json --out estate-posture.dsse.json

# 1-command Simulated PC Fast Scan Demo (safe anywhere, zero files touched)
.\dist\muster.exe fast-scan --demo --key muster-keys.json --out demo-pc.dsse.json

# Export SARIF 2.1.0, CycloneDX 1.6 CBOM & OSCAL 1.1.2 (optional --redact & --encrypt-passphrase)
.\dist\muster.exe sarif --in pc-posture.dsse.json --out muster.sarif.json --redact
.\dist\muster.exe cbom --in pc-posture.dsse.json --out muster-cbom.json --redact --encrypt-passphrase "vault-pass"
.\dist\muster.exe oscal --in pc-posture.dsse.json --out muster-oscal.json --redact
.\dist\muster.exe decrypt --in muster-cbom.json --passphrase "vault-pass" --out muster-cbom-plain.json

# Dual-sign & verify any release tarball or SBOM using keys paired via `key-pairing`
.\dist\muster.exe sign --file release.tar.gz --key release.key --out release.tar.gz.dsse.json --pub-out release-pub.json
.\dist\muster.exe verify-file --file release.tar.gz --sig release.tar.gz.dsse.json --pub release-pub.json

# Scan a repository directory directly (Repo Mode: PEM/DER, PKCS#12, JKS, kubeconfig, nginx/Apache/HAProxy/SSH, YAML/JSON/.properties TLS configs)
.\dist\muster.exe scan . --sarif-out muster.sarif.json --unsigned-sarif-only
.\dist\muster.exe scan . --tls-target api.example.com:443 --key muster-keys.json --out repo-posture.dsse.json --sarif-out muster.sarif.json

# CI/CD Policy Gate (exit 0 = pass, exit 3 = policy breach; exact counts & baseline regression only)
.\dist\muster.exe gate --in repo-posture.dsse.json --fail-on harvestable-now
.\dist\muster.exe gate --in pc-posture.dsse.json --max-harvestable 0 --baseline prev-posture.dsse.json --fail-on-regression

# Roll up multiple signed per-host postures into one fleet posture (zero central host creds)
.\dist\muster.exe rollup --estate prod-fleet --dir .\host-postures --pub muster-pub.json --key muster-keys.json --out fleet-posture.dsse.json

# Launch local Web GUI from a source build (no bearer token required on 127.0.0.1)
.\dist\muster.exe gui --listen 127.0.0.1:8089 --key muster-keys.json --kb muster-kb.dsse.json --kb-pub muster-pub.json
```

### Option B — Multi-Arch Docker (`ghcr.io/cgilbert61/g1-muster:latest`)
Multi-arch `FROM scratch` images (`linux/amd64`, `linux/arm64`) are published to GitHub Container Registry on every release tag:

```bash
# Pull the multi-arch image
docker pull ghcr.io/cgilbert61/g1-muster:latest

# Run the simulated PC Fast Scan demo in a sandboxed container
docker run --rm -v "$(pwd)/out:/out:rw" ghcr.io/cgilbert61/g1-muster:latest \
  fast-scan --demo --key /out/muster-keys.json --out /out/demo-pc.dsse.json

# Scan a declared scope (read-only host mounts)
docker run --rm \
  -v "$(pwd)/scope.yaml:/work/scope.yaml:ro" \
  -v "$(pwd)/host-etc:/host/etc:ro" \
  -v "$(pwd)/out:/out:rw" \
  ghcr.io/cgilbert61/g1-muster:latest \
  scan --scope /work/scope.yaml --key /out/muster-keys.json --out /out/posture.dsse.json
```

### Option C — Reusable GitHub Action (`cgilbert61/G1-Muster-Action`) & Package Managers (Homebrew / Winget)

Embed G1 Muster in any GitHub Actions workflow using the official GitHub Marketplace Action (**`cgilbert61/G1-Muster-Action@v1`** — [Marketplace](https://github.com/marketplace/actions/g1-muster)):

```yaml
- uses: cgilbert61/G1-Muster-Action@v1
  with:
    path: .
    fail-on: harvestable-now
```

Package manager templates wired to official GitHub Release binaries and `SHA256SUMS.txt`:
- **Homebrew (macOS / Linux):** `brew install --formula packaging/homebrew/muster.rb` ([packaging/homebrew/muster.rb](packaging/homebrew/muster.rb))
- **Winget (Windows):** `winget install --manifest packaging/winget/G1163RT.Muster.yaml` ([packaging/winget/G1163RT.Muster.yaml](packaging/winget/G1163RT.Muster.yaml))

### Standalone Go SDK (`github.com/cgilbert61/G1-Muster/pkg/muster`)
See [docs/sdk.md](docs/sdk.md) for complete in-process and remote HTTP client examples:

```go
sdk, _ := muster.NewLocalSDK(nil)
res, _ := sdk.FastScanPC(context.Background(), muster.FastScanOptions{
    EstateName:       "my-workstation",
    IncludeCertStore: true,
})
fmt.Println(res.Human)
```

---

## Multi-OS Fleet & Server Estate Scanning (Windows + Linux)

G1 Muster supports scanning mixed **Windows, Linux, macOS, container, and cloud** estates without installing a persistent daemon or agent. Choose the model that matches your security posture:

| Deployment Model | Target OS / Assets | How Local Certs & Configs Are Reached | Best Fit |
|---|---|---|---|
| **1. Central Live Probing & Cloud APIs** | Any Linux/Windows server port + AWS, Azure, GCP | Probes live TLS 1.3 (`X25519MLKEM768`) / SSH (`mlkem768x25519-sha256`) handshakes and leaf cert chains over the network + read-only cloud control-plane APIs — **zero OS credentials needed**. | Immediate estate-wide baseline from any operator seat (Windows, Linux, or Docker). |
| **2. Agentless Remote SSH** | Remote Linux hosts & Windows Server 2019/2022/2025 (with OpenSSH) | Connects over SSH using the operator's declared `ssh_user` + `ssh_key_path` (`hosts[].address`); auto-detects OS to inspect Linux OpenSSL/OpenSSH capabilities, nginx/Apache/HAProxy TLS configs, Let's Encrypt/`/etc/ssl` certs, and SSH keys — or Windows Server `Cert:\LocalMachine` & `CurrentUser` stores + `sshd_config`. | Centrally managed Linux and Windows SSH server fleets. |
| **3. Distributed Single-Binary Run + `muster rollup` (Zero Central Credentials)** | Windows Servers/Workstations, Linux Servers, macOS, Air-Gapped Hosts | Run the single static binary (`muster.exe fast-scan` / `muster fast-scan`) locally via **Ansible, Intune, SCCM, GPO, or CI** (inspecting PEM/DER, kubeconfig, PKCS#12, Java Keystore `.jks`/`cacerts`, backend data-plane TLS configs for **PostgreSQL, MySQL, Redis, and Vault**, and OS cert stores), then combine all signed per-host postures via CLI **`muster rollup`** or the **GUI Tab 1 Drag-and-Drop Fleet Rollup** card (verifies every host's Ed25519 + ML-DSA-65 signature before rollup). | High-security, Federal/DoD, and air-gapped estates. |
| **4. Declared Local Docker Containers** | Local Linux containers (`containers[]`) | Uses read-only `docker cp` across standard Linux crypto paths (`/etc/ssl`, `/etc/pki`, `/etc/ssh`, `/etc/nginx`, `/var/lib/postgresql`) with no SSH daemon needed inside the container. | Containerized microservices and database/proxy stacks. |

---

## One-Click Automated Installers (`install.bat` & `install.sh`)

Both installers pull (or locally build) `ghcr.io/cgilbert61/g1-muster:latest`, generate your dual-signed Ed25519 + ML-DSA-65 keys and seed KB if missing, start `g1-muster-gui` bound to `127.0.0.1:8088` with a freshly generated Bearer token, and poll `/api/health` until ready:

- **Windows:** `.\install.bat`
- **Linux / macOS:** `chmod +x install.sh && ./install.sh`

---

## Docker Compose Profiles

[docker-compose.yml](docker-compose.yml) defines `core` and `demo` profiles with `read_only: true` and `no-new-privileges:true`:

```powershell
$env:MUSTER_AUTH_TOKEN = [guid]::NewGuid().ToString("N")
docker compose --profile core up -d
```

---

## Troubleshooting & Health Polling Loop

```powershell
# Poll G1 Muster GUI health endpoint (PowerShell)
$tok = (Get-Content "$env:USERPROFILE\.g1-muster\data\gui-token.txt").Trim()
Invoke-RestMethod -Uri "http://127.0.0.1:8088/api/health" -Headers @{ Authorization = "Bearer $tok" }
```

- **Windows Certificate Store shows 0 items in Docker:** Linux containers cannot access the Windows CryptoAPI store. Run the native Windows binary (`dist\muster.exe gui --listen 127.0.0.1:8089`) for live Windows Certificate Store scanning, or click **⚡ Simulate PC Fast Scan (Demo)** inside Docker.
- **`GUI exposure fence` error on startup:** Binding to `0.0.0.0` requires both `--allow-remote` and `--auth-token <token>`. Localhost (`127.0.0.1`) requires neither.

---

## Service Architecture & Embedded HTTP API Directory

The embedded GUI server (`internal/gui/server.go`) provides 100% CLI parity with zero external CDN or runtime dependencies:

```text
http://127.0.0.1:<port>
├── GET  /                     # Embedded single-page Web GUI (Dark/Light mode)
├── GET  /api/health           # Health status, signing profile, CLI parity flag
├── GET  /api/estates          # List validated live synthetic estates discovered from ~/.g1/estates/*.json (metadata only)
├── GET  /api/fs/roots         # Dynamic OS drive/root discovery + detected known crypto locations
├── GET  /api/fs/browse?path=  # Read-only directory & file browser for scope selection
├── POST /api/scan             # Run declared-scope scan -> dual-signed posture + report
├── POST /api/demo/pc-fast-scan# Run simulated Windows PC Fast Scan demo -> dual-signed posture
├── POST /api/demo/full-loop   # Run end-to-end demo: Scan -> Apply 5 actionable fixes -> Re-Scan & Drift Delta
├── POST /api/cbom             # Export CycloneDX 1.6 CBOM JSON from posture envelope
├── POST /api/sarif            # Export SARIF 2.1.0 JSON report (harvestable-now=error, forge-later=warning, breaks-at-q=note)
├── POST /api/oscal            # Export OSCAL 1.1.2 Assessment Results & POA&M JSON (NIST SP 800-53 SC-8, SC-12, SC-13)
├── POST /api/report/html      # Export standalone, zero-CDN printable HTML auditor report (supports optional redact:true & <90d expiry highlights)
├── POST /api/investigate      # Evaluate gaps against external dual-signed KB + Vendor-Gap Ledger
├── POST /api/project          # Compute dual-signed Paper Projection (is_projection: true)
├── POST /api/fix/propose      # Non-destructive diff proposal (never modifies files)
├── POST /api/fix/apply        # Confirmed fix apply with snapshot, validation, rollback & FixRecord
├── POST /api/verify           # First-class plain-language dual-signature & coverage verification
├── POST /api/rollup           # Combine multiple signed per-host posture envelopes into one fleet posture
└── POST /api/delta            # Compare two posture records by SHA-256 hash
```

---

## Privilege Postures & Operating Fences

- **Own Estate Only, Enforced by Declaration:** Zero ambient network discovery; wildcards are rejected.
- **Zero Telemetry & Zero Unsolicited Network Calls:** Never phones home; never auto-fetches KB updates.
- **GUI Exposure Fence:** Localhost (`127.0.0.1`) by default; non-loopback binds refuse to start without both `--allow-remote` and a constant-time verified Bearer `--auth-token`.
- **No Readiness Scores:** Exact class counts and ordered exposure queue only (`harvestable-now` → `forge-later` → `breaks-at-q`).
- **Deterministic Handshake Latency Estimate (Counts & Classes Only):** Every inventoried TLS endpoint and TLS config receives a pure, offline post-quantum handshake byte & RTT projection (`ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` cert chain growth + `+1,184 B` hybrid `X25519MLKEM768` client key-share delta) compared against the Initial Congestion Window (default `14,600 B`, overridable via `--icw-bytes` / `icw_bytes`) and `64 KB` oversize threshold (`LATENCY-NONE`, `LATENCY-PLUS-ONE-RTT`, `LATENCY-CHAIN-OVERSIZE`). Live-probed endpoints record `basis: "measured"` with `measured_rtt_ms` + `estimated_added_ms`; config-only items record `basis: "declared"` without synthetic ms figures. Included in Human, Printable HTML, GUI Tab 2, CBOM 1.6, and SARIF 2.1.0 exports.
- **No Silent Mutations:** Every fix enforces `propose → confirm → snapshot → atomic write → validate (or rollback) → dual-signed record`.
- **Blast-Radius Protection & Expiry Runway:** Optional deterministic `--redact` hashes hostnames, IPs, account IDs, and internal paths (`redacted:<kind>:<sha256[:10]>`) while preserving exact counts; optional `--encrypt-passphrase` / `muster decrypt` protects exported files at rest with `scrypt + AES-256-GCM`; Tab 2 provides `Expiring <30d` / `Expiring <90d` runway pills alongside live search.

---

## Ecosystem Integrations & Third-Party OSS Licenses

| Package / Standard | Version | License | Primary Role |
|---|---|---|---|
| `github.com/cloudflare/circl` | `v1.6.5` | BSD-3-Clause | NIST FIPS 204 ML-DSA-65 post-quantum signatures |
| `golang.org/x/crypto` | `v0.59.0` | BSD-3-Clause | Agentless SSH client and scrypt local CA key protection |
| `golang.org/x/sys` | `v0.50.0` | BSD-3-Clause | OS-level system calls and cross-platform support |
| `gopkg.in/yaml.v3` | `v3.0.1` | MIT / Apache-2.0 | YAML `ScopeDeclaration` parsing |
| CycloneDX CBOM | `1.6` | Apache-2.0 | Standard Cryptography Bill of Materials export |
| DSSE + RFC 8785 JCS | `v1` | Apache-2.0 | Canonical dual-signed provenance envelopes |

---

## Federal DevSecOps, Security & Community Standards

- **Empirical Verification Reports:** [reports/fedsecops_report.md](reports/fedsecops_report.md) · [reports/fedsecops_summary.json](reports/fedsecops_summary.json)
- **Vulnerability Disclosure:** [SECURITY.md](SECURITY.md) (`security@g1163rt.ai`)
- **Contributing & Governance:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License:** Apache License 2.0 — see [LICENSE](LICENSE).
