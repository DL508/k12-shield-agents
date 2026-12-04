# Security Policy

## Reporting a vulnerability

If you find a security issue, please report it privately via GitHub Security Advisories
("Report a vulnerability" on the Security tab) rather than opening a public issue. Include
steps to reproduce and the affected version. We aim to acknowledge within a few days.

## Scope and design notes

- This is a **defensive, read-only** monitor. The only component with write access is the
  optional response app (`src/atd/respond/`), which runs as a separate least-privilege identity,
  acts only on named human approval, refuses protected accounts, and ships disabled (dry-run).
- Secrets are read from environment variables or key files (`chmod 600`), never from the
  committed config. Do not commit `collect.toml`, `.env`, `secrets/`, or any data folder.
- Student identifiers are pseudonymized everywhere they are displayed; real identities are
  revealed only through an authorized, logged call.

See `VALIDATION_REPORT.md` for the most recent security review.
