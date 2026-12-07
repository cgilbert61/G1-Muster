# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities in G1 Muster to `security@g1163rt.ai`.

## Security Design Guarantees

- **Localhost-only GUI by default:** Binding beyond `127.0.0.1` requires both `--allow-remote` and `--auth-token`.
- **Fail-closed external knowledge base:** Unsigned, legacy-only, or tampered knowledge base files are rejected at load.
- **Local key custody:** Operator signing keys and local CA keys (passphrase-encrypted at rest via scrypt + AES-256-GCM) are generated locally and never transmitted.
- **No silent estate changes:** Propose is always the default; applying requires explicit confirmation, pre-change snapshots, pre/post validation, and automatic rollback on validation failure.
