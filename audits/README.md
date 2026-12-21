# Repository Security, Protocol & Code Audits

Point-in-time read-only adversarial audits for `titanhold-synology` are archived under `audits/YYYY-MM-DD-<sha>/` using the unified TitanHold toolkit archive format:

- `REPORT.md` — Full human-readable findings, parity matrices, and severity breakdown.
- `findings.json` — Machine-readable list of findings (`id`, `severity`, `status`, `files`, `remediation`).
- `VERIFICATION.md` & `verification.json` — Independent reproduction/verification notes and structured results.
- `REMEDIATION.md` — Matrix mapping each finding ID to its fix commit, tests, and CI run.
- `artifacts/` — Reproducible read-only verification scripts and sanitized baseline outputs.

## Audit Archive

| Date | Commit (`SHA-256`) | Summary |
| --- | --- | --- |
| *(pending initial audit)* | — | Initial `0.1.0` scaffold verified via CI & real-TLS loopback mock suite. |
