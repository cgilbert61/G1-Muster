---
name: Feature Request
about: Propose a new scanner target, cloud provider capability, fix class, or SDK
  enhancement
title: "[FEATURE] "
labels: enhancement
assignees: ''

---

## Problem Statement
What cryptographic inventory, posture attestation, or post-quantum remediation gap does this solve?

## Proposed Design
Describe the CLI flag, GUI control, scope field, or `pkg/muster` SDK method.

## Operating Fence Alignment
Confirm how the proposal preserves G1 Muster's non-negotiable fences:
- [ ] Own-estate-only (explicitly declared; zero ambient discovery)
- [ ] Zero telemetry / zero unsolicited outbound calls
- [ ] Counts per class and exposure queue only (no readiness scores or grades)
- [ ] Propose-by-default with snapshot/validation/rollback for any mutation
