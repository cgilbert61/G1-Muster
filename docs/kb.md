# G1 Muster — External Dual-Signed Remediation Knowledge Base (`muster-kb`)

G1 Muster separates **cryptographic discovery** from **remediation guidance**. Remediation verdicts (`fixable-here`, `fixable-by-upgrade`, `providers-move`, `no-known-path`) and Vendor-Gap Ledgers come from an **external, publisher dual-signed (`Ed25519 + ML-DSA-65`, FIPS 204) DSSE knowledge base file** — never hardcoded blindly and **never auto-fetched over the network**.

## Operating Fence: Zero Auto-Fetch
- G1 Muster never phones home or downloads KB updates in the background.
- Every KB entry carries a mandatory `as_of` date and `source` citation.
- If a loaded KB file is older than **90 days** (`DefaultStaleAge`), G1 Muster displays an explicit staleness warning reminding the operator to download a newer signed KB manually.

---

## 1. Manually Obtain & Verify a Publisher KB File

Download the signed KB envelope (`muster-kb.dsse.json`) and the publisher public key bundle (`muster-pub.json`) from G1163RT Security Labs releases (or generate a local seed KB for offline/air-gapped evaluation):

```powershell
# Verify dual signatures (Ed25519 + ML-DSA-65) and check staleness before using:
.\dist\muster.exe kb verify --kb muster-kb.dsse.json --pub muster-pub.json
```

If the file has been tampered with, lacks either the Ed25519 or ML-DSA-65 signature, or fails `payloadType` verification, `muster kb verify` exits non-zero and refuses to load it.

---

## 2. Generate a Local Seed KB (Offline / Air-Gapped Evaluation)

To create and dual-sign the built-in seed KB with your own operator keyring (covering NIST FIPS 203/204/205, CNSA 2.0, OpenSSL 3.5+, OpenSSH 9.9+, nginx/Apache/HAProxy, AWS, Azure, GCP, and Public CA root stores):

```powershell
.\dist\muster.exe keygen --out muster-keys.json --pub muster-pub.json
.\dist\muster.exe kb sign-seed --key muster-keys.json --out muster-kb.dsse.json
.\dist\muster.exe kb verify --kb muster-kb.dsse.json --pub muster-pub.json
```

---

## 3. Load the Verified KB in CLI & GUI

### CLI Investigation & Vendor-Gap Ledger
```powershell
# Classify every non-PQC finding against the verified external KB:
.\dist\muster.exe investigate --in posture.dsse.json --kb muster-kb.dsse.json --kb-pub muster-pub.json

# Render the dated, evidence-backed Vendor-Gap Ledger (providers-move items):
.\dist\muster.exe ledger --in posture.dsse.json --kb muster-kb.dsse.json --kb-pub muster-pub.json
```

### Local Web GUI
Pass `--kb` and `--kb-pub` when launching the GUI:
```powershell
.\dist\muster.exe gui --listen 127.0.0.1:8089 --key muster-keys.json --kb muster-kb.dsse.json --kb-pub muster-pub.json
```
Once loaded, **Investigate Gaps**, **Paper Projection**, and **Export Printable Auditor Report (HTML)** automatically include the verified KB verdicts and Vendor-Gap Ledger.
