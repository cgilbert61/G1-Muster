# G1 Muster — Go SDK & CLI Quickstart

## 1. CLI Quick Commands

### Fast Targeted PC Scan (zero YAML setup)
```powershell
# Scan your Windows PC (known crypto locations + Windows Certificate Stores):
.\dist\muster.exe fast-scan --key C:\Users\chuck\.g1-muster\data\muster-keys.json

# Include extra custom folders:
.\dist\muster.exe fast-scan --extra-dirs "D:\my-certs,D:\projects\tls" --format json

# Run the simulated Windows PC Fast Scan demo (safe anywhere, including Docker/Linux):
.\dist\muster.exe fast-scan --demo
```

### Standard Declared-Scope CLI
```powershell
.\dist\muster.exe scan --scope scope.yaml --out posture.dsse.json
.\dist\muster.exe cbom --in posture.dsse.json --out cbom.json --redact
.\dist\muster.exe sarif --in posture.dsse.json --out muster.sarif.json --redact
.\dist\muster.exe oscal --in posture.dsse.json --out muster-oscal.json --redact
.\dist\muster.exe verify --in posture.dsse.json --pub muster-pub.json
```

### Paired-Key Artifact Sign & Verify (`muster sign` & `muster verify-file`)
```powershell
# Dual-sign any artifact or SBOM using a classical Ed25519 key + its paired .mldsa65 companion key
.\dist\muster.exe sign --file release.tar.gz --key release.key --out release.tar.gz.dsse.json --pub-out release-pub.json
.\dist\muster.exe verify-file --file release.tar.gz --sig release.tar.gz.dsse.json --pub release-pub.json
```

### CI/CD Policy Gate (`muster gate`) & At-Rest Encryption
```powershell
# Enforce exact count limits & baseline regression checks (exit 0 = pass, exit 3 = breach)
.\dist\muster.exe gate --in posture.dsse.json --max-harvestable 0 --max-classical 10 --baseline prev-posture.dsse.json --fail-on-regression

# Encrypt sensitive posture/CBOM/SARIF outputs at rest (scrypt + AES-256-GCM) and decrypt when needed
.\dist\muster.exe fast-scan --out pc-posture.enc.json --encrypt-passphrase "vault-pass"
.\dist\muster.exe decrypt --in pc-posture.enc.json --passphrase "vault-pass" --out pc-posture.dsse.json
```

### Downloadable Release KB Bundle (Manual Download & Verify)
Every GitHub Release attaches a publisher-signed seed KB (`muster-kb.dsse.json`) and public key bundle (`muster-pub.json`), verified in `SHA256SUMS.txt` (zero auto-fetch):
```powershell
.\dist\muster.exe kb verify --kb muster-kb.dsse.json --pub muster-pub.json
```

---

## 2. Go SDK (`github.com/cgilbert61/G1-Muster/pkg/muster`)

### In-Process SDK (embed scanner, verifier, and CBOM exporter directly in Go)
```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/cgilbert61/G1-Muster/pkg/muster"
)

func main() {
	sdk, err := muster.NewLocalSDK(nil)
	if err != nil {
		log.Fatal(err)
	}

	// Fast targeted PC scan (+ Windows Certificate Stores on Windows)
	res, err := sdk.FastScanPC(context.Background(), muster.FastScanOptions{
		EstateName:       "my-workstation",
		IncludeCertStore: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.Human)
}
```

### Remote HTTP Client SDK (talk to a running `muster gui` server)
```go
client := muster.NewHTTPClient("http://127.0.0.1:8088", "your-bearer-token")
demo, err := client.SimulatePCFastScan(context.Background())
sarifBytes, err := client.ExportSARIF(context.Background(), demo.Envelope)
oscalBytes, err := client.ExportOSCAL(context.Background(), demo.Envelope)
```
