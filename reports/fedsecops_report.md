# G1 Muster — Empirical Federal DevSecOps Verification Report

- **Project:** G1 Muster (`v2.0.0`) — G1163RT Security Labs
- **Generated:** `2026-12-07T23:33:03Z`
- **Machine-Readable Summary:** [fedsecops_summary.json](fedsecops_summary.json)

> [!NOTE]
> Per G1163RT Security Labs empirical reporting rules, only checks executed in this verification pass are marked `PASS`. External container scanners not re-run in this pass are recorded honestly as `UNVERIFIED`.

## Executed Checks

| Gate | Command / Tool | Status | Empirical Result |
|---|---|---|---|
| Static Analysis (`go vet`) | `go vet ./internal/... ./pkg/... ./cmd/...` | **PASS** | Exit code `0`, zero warnings |
| Unit & Public Go SDK Tests | `go test -count=1 ./internal/... ./pkg/...` | **PASS** | `9/9` test packages passed (`azure`, `gcp`, `crypto`, `fix`, `fixtures`, `investigate`, `posture`, `scan`, `pkg/muster`) |
| Windows Certificate Store | `TestWindowsCertStoreScan` | **PASS** | `63` certificates inspected across `4` stores (`CurrentUser/My`, `LocalMachine/My`, `Root`, `CA`) in `0.07s` |
| CLI Fast Scan Demo Smoke | `dist/muster.exe fast-scan --demo` | **PASS** | `8` demo findings (`7` classical-only, `1` hybrid), dual-signed `Ed25519 + ML-DSA-65` |
| `FROM scratch` Docker Build | `docker build -t g1-muster:latest .` | **PASS** | Multi-arch-ready static binary image built cleanly (`USER 65532:65532`) |

## External Gates (Not Re-Executed in This Pass)

| Gate | Tool | Status | Note |
|---|---|---|---|
| Secrets Scanning | `gitleaks` | **UNVERIFIED** | Re-run with `.gitleaks.toml` or GitHub Actions before publishing |
| IaC & Container Scan | `checkov` / `trivy` | **UNVERIFIED** | Re-run against updated `Dockerfile`, `docker-compose.yml`, and `.github/workflows/release.yml` |
