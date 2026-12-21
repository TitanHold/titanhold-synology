# Contributing to `titanhold-synology`

Human-facing counterpart to [AGENTS.md](./AGENTS.md). All contributors — human and AI — follow the same conventions.

## Repository Notes

- **Git SHA-256 object format**: Uses `64`-character commit IDs (Git 2.30+, 2.41+ recommended).
- **Encoding & line endings**: BOM-free UTF-8 and LF (`\n`) on all code/docs (including `.ps1`, `.sh`, `.py`). Only `.bat`/`.cmd` use CRLF.
- **License**: MIT ([LICENSE](./LICENSE)); external references noted in [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
- **Security**: Never commit `.env`, passwords, `_sid`, `SynoToken`, OTP codes, `.dss` backups, `*.pem`, serial numbers, QuickConnect IDs, or exported reports (`exports/`).

## Common Workflows

- **New DSM script**: Copy `scripts/_templates/template.sh` and `template.meta.json` into `scripts/dsm/<category>/`, validate with `shellcheck -s sh`, then regenerate the catalog. See [docs/authoring-scripts.md](./docs/authoring-scripts.md).
- **New blueprint or API entry**: Add JSON under `blueprints/<kind-dir>/` conforming to `schemas/blueprint.schema.json`, or update `src/syno/catalog.py`. See [docs/api-and-blueprints.md](./docs/api-and-blueprints.md).
- **Knowledge updates**: Place deep reference docs in `knowledge/`, record verification dates, and mark undocumented `SYNO.*` APIs explicitly. See [docs/curating-knowledge.md](./docs/curating-knowledge.md).

## Mandatory Checks Before Pushing

```sh
uv run --offline python tools/build_catalog.py
uv run --offline python tools/validate_repo.py
uv run --offline python -m unittest discover -s tests -v
shellcheck -s sh scripts/snippets/curl.sh scripts/snippets/ssh_diagnostics.sh scripts/dsm/*/*.sh scripts/_templates/template.sh
```

## CI Enforcement

`.github/workflows/ci.yml` runs on every push to `main` and every pull request:

1. **Ubuntu** (`ubuntu-latest`): `compileall`, `unittest` (including real-TLS loopback mock DSM E2E and repo structure tests), `tools/validate_repo.py`, `tools/build_catalog.py --check`, `shellcheck -s sh`, and UTF-8 BOM check.
2. **Windows PowerShell 5.1** (`windows-latest`): `compileall`, `unittest`, MCP stdio check under `cp1252`, and `scripts/snippets/powershell.ps1` parse check.
