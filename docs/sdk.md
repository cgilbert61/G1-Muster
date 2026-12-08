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
.\dist\muster.exe cbom --in posture.dsse.json --out cbom.json
.\dist\muster.exe sarif --in posture.dsse.json --out muster.sarif.json
.\dist\muster.exe verify --in posture.dsse.json --pub muster-pub.json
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
```
