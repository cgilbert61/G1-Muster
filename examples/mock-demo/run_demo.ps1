# G1 Muster v2.0.0 — Full Enterprise Multi-Cloud & Multi-Drive Mock Demo
# Runs 5 fictitious drives + AWS + Azure + GCP + 5 live TLS/SSH/blocked endpoints,
# generates all signed reports/CBOM/ledger/projection/fixes/delta, and syncs drives into Docker GUI.

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Push-Location $RepoRoot
try {
    go run -mod=vendor ./examples/mock-demo

    # Mirror the 5 fictitious drives into C:\Users\chuck\.g1-muster\demo-estate for Docker GUI (/demo-estate:ro)
    $cDemo = "C:\Users\chuck\.g1-muster\demo-estate"
    if (Test-Path $cDemo) { Remove-Item -Recurse -Force $cDemo }
    New-Item -ItemType Directory -Force -Path $cDemo | Out-Null
    Copy-Item -Path "$RepoRoot\examples\mock-demo\estate\*" -Destination $cDemo -Recurse -Force
    Write-Host "`n==> Synced 5 fictitious drives to /demo-estate inside g1-muster-gui (http://127.0.0.1:8088)"
} finally {
    Pop-Location
}
