# Contributing to G1 Muster

Thank you for contributing to G1 Muster.

## Development Setup

- Go 1.26+ (`CGO_ENABLED=0`)
- Docker (for `FROM scratch` image verification)

Run the full test suite and acceptance checks:

```bash
go vet ./...
go test -v -count=1 ./...
```

## Non-Negotiable Invariants

1. **Family DSSE Dual-Signing Contract:** Preserve `signing_profile: "dual:ed25519+ml-dsa-65"` inside RFC 8785 JCS-canonicalized payloads and verify compatibility with the Step 0 FIPS 204 golden vector.
2. **CLI/GUI Parity:** Every GUI operation must invoke the same Go service layer as the CLI and produce structurally identical signed records.
3. **No Readiness Scores:** Never introduce readiness scores, grades, or percentages in any report or UI view.
4. **Approved Vocabulary:** Use `post-quantum cryptography`, `post-quantum signatures`, `ML-DSA (FIPS 204)`, `dual-signed: Ed25519 + ML-DSA`, and `hybrid key exchange`.
5. **Zero Unsolicited Network Calls:** Never add telemetry, update checks, or undeclared discovery.
