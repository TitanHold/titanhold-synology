# titanhold-synology

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `titanhold-synology` is in an early Alpha stage and under active development; APIs, scripts, schemas, and interfaces may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

Dual-use standalone toolkit **and** Antigravity plugin for **Synology NAS (DSM 7.x)**: zero-dependency Python WebAPI client, compact 2-tool MCP server (`syno_search` + `syno_execute`), BusyBox `ash` Task Scheduler scripts, declarative blueprints, knowledge base, and real-TLS loopback mock testing.

Part of the TitanHold.ca infrastructure toolkit family.

> **Git SHA-256**: This repository uses the **SHA-256** Git object format (`64`-character commit IDs; requires Git 2.30+, 2.41+ recommended).

## Start Here

- **Humans**: [docs/README.md](./docs/README.md), [CONTRIBUTING.md](./CONTRIBUTING.md), and the auto-generated [docs/CATALOG.md](./docs/CATALOG.md).
- **AI Agents**: [AGENTS.md](./AGENTS.md), [rules/AGENTS.md](./rules/AGENTS.md), and `skills/*/SKILL.md`.
- **Knowledge Base**: [knowledge/README.md](./knowledge/README.md) (WebAPI, auth/security, storage/backup, apps/containers, SSH/Task Scheduler, web UI runbooks, parity matrix, and troubleshooting).

## Structure

```text
titanhold-synology/
├── plugin.json                # Antigravity plugin manifest
├── assets/logo.svg            # Square plugin icon (transparent background)
├── .agents/skills.json        # Exposes top-level skills/ in workspace mode
├── AGENTS.md                  # Always-on workspace rules & invariants
├── rules/AGENTS.md            # Plugin-scoped safety rules
├── CONTRIBUTING.md            # Human counterpart to AGENTS.md
├── skills/                    # 5 progressive-disclosure Antigravity skills
├── knowledge/                 # Verified DSM reference docs & parity matrix
├── docs/                      # Human guides + auto-generated CATALOG.md
├── blueprints/                # Declarative JSON specs (tasks, backup, snapshots, notifications, containers)
├── schemas/                   # JSON Schemas (2020-12) for script metadata & blueprints
├── src/syno/                  # Zero-dependency Python 3.11+ WebAPI client, registry, audit, mock TLS & MCP
├── scripts/
│   ├── _templates/            # Starter .sh + .meta.json template
│   ├── dsm/                   # BusyBox ash scripts + .meta.json (diagnostics, backup, security, containers)
│   ├── snippets/              # POSIX sh curl, SSH diagnostics & Windows PowerShell 5.1+ snippets
│   └── syno*.py               # Thin CLI entrypoints (incl. unified syno.py & syno_mcp_server.py)
├── tools/                     # build_catalog.py & validate_repo.py
├── tests/                     # Offline stdlib unittest suite (unit, real-TLS E2E, repo structure)
└── .github/workflows/ci.yml   # Ubuntu + Windows PS 5.1 CI (SHA-pinned, SHA-256 compatible)
```

## Quickstart

```sh
# 1. Optional live config (never commit .env)
cp .env.example .env

# 2. Check config readiness offline (or add --online to probe DSM)
uv run --offline python scripts/syno_health_check.py

# 3. Search curated SYNO.* API registry (no credentials needed)
uv run --offline python scripts/syno_search.py --query "storage smart"

# 4. Human equivalent of MCP syno_execute (read-only by default)
uv run --offline python scripts/syno_request.py --api SYNO.API.Info --method query --version 1

# 5. Inventory & read-only posture audit (table/json/html)
uv run --offline python scripts/syno_inventory.py --format table
uv run --offline python scripts/syno_audit.py --html-out exports/syno-audit.html

# 6. Unified CLI entrypoint & local real-TLS mock DSM server
uv run --offline python scripts/syno.py --help
uv run --offline python scripts/syno_mock_server.py --port 5443

# 7. Run the 2-tool stdio MCP server (copy mcp_config.example.json into your client)
uv run --offline python scripts/syno_mcp_server.py

# 8. Build catalog, validate repo & run full offline test suite
uv run --offline python tools/build_catalog.py --check
uv run --offline python tools/validate_repo.py
uv run --offline python -m unittest discover -s tests -v
```

## Read-Only by Default (`(api, method)` Guard)

Synology DSM routes reads and writes through `/webapi/entry.cgi` and often uses `POST` for read-only calls. Because HTTP verbs alone are unsafe, `src/syno/client.py` enforces read-only protection using an explicit **`(api, method)` allowlist** from `src/syno/catalog.py`.

- **CLI**: Mutating or unallowlisted calls fail unless `--allow-writes` is explicitly passed.
- **MCP**: Dual-lock — writes require **both** `SYNO_MCP_ALLOW_WRITES=1` in the server process environment **and** `confirm_write: true` on the tool call.

## Use as an Antigravity Plugin or Workspace

- **As a workspace**: Open this folder directly — `.agents/skills.json` registers `skills/`, and `AGENTS.md` loads workspace guardrails.
- **As a plugin**: Copy or symlink this repo into `~/.gemini/config/plugins/titanhold-synology/`.
