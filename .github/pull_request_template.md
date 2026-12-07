## Summary
Describe what changed and why.

## Verification Checklist
- [ ] `go vet ./...` passes with zero warnings
- [ ] `go test ./internal/... ./pkg/...` passes cleanly
- [ ] Any new host/cloud scan mode updates `CoverageStatement` honestly
- [ ] Any new fix class enforces propose-by-default, explicit confirmation, snapshot, validation, and rollback
- [ ] No private keys (`*-keys.json`), generated postures, or compiled binaries are included in the diff
- [ ] Documentation (`README.md`, `docs/sdk.md`) updated if CLI flags, API endpoints, or SDK types changed
