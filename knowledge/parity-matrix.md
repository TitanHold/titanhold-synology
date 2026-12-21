# AI ↔ Human Parity Matrix

Every skill and MCP tool in `titanhold-synology` has a direct human-accessible CLI script, snippet, or guide. Checked automatically by `tests/test_repo_structure.py`.

| AI Tool / Skill | Human Equivalent | Primary Reference |
| :--- | :--- | :--- |
| `syno_search` (MCP) | `scripts/syno_search.py` (`syno.py search`) | [knowledge/dsm-webapi.md](./dsm-webapi.md) |
| `syno_execute` (MCP) | `scripts/syno_request.py` (`syno.py request`) | [knowledge/mcp-architecture-design.md](./mcp-architecture-design.md) |
| `syno-webapi` (Skill) | `scripts/syno_health_check.py`, `scripts/syno_request.py`, `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | [docs/api-and-blueprints.md](../docs/api-and-blueprints.md) |
| `syno-storage-backup` (Skill) | `scripts/syno_audit.py`, `scripts/syno_inventory.py`, `blueprints/backup-policies/` | [knowledge/storage-and-backup.md](./storage-and-backup.md) |
| `syno-apps-containers` (Skill) | `scripts/syno_inventory.py`, `scripts/dsm/containers/get_container_status.sh`, `blueprints/containers/` | [knowledge/apps-and-containers.md](./apps-and-containers.md) |
| `syno-ssh-tasks` (Skill) | `scripts/dsm/*/*.sh`, `scripts/snippets/ssh_diagnostics.sh`, `scripts/_templates/` | [docs/authoring-scripts.md](../docs/authoring-scripts.md) |
| `syno-web-ui` (Skill) | [docs/curating-knowledge.md](../docs/curating-knowledge.md), [knowledge/web-ui-runbooks.md](./web-ui-runbooks.md) | [knowledge/auth-and-security.md](./auth-and-security.md) |
