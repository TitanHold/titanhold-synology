# Human Operations & Contributor Guides

Every AI agent rule, skill, and MCP tool in `titanhold-synology` has a direct human-accessible guide and CLI equivalent:

| Human Guide / Tool | AI Equivalent | Purpose |
| :--- | :--- | :--- |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | [AGENTS.md](../AGENTS.md) | Repo conventions, security hygiene, Git SHA-256 note, CI gates |
| [authoring-scripts.md](./authoring-scripts.md) | [syno-ssh-tasks](../skills/syno-ssh-tasks/SKILL.md) | Create, lint, and catalog BusyBox `ash` DSM scripts & `.meta.json` |
| [api-and-blueprints.md](./api-and-blueprints.md) | [syno-webapi](../skills/syno-webapi/SKILL.md) · [syno-storage-backup](../skills/syno-storage-backup/SKILL.md) | Use the Python WebAPI CLIs, MCP server, and declarative blueprints |
| [curating-knowledge.md](./curating-knowledge.md) | [syno-web-ui](../skills/syno-web-ui/SKILL.md) | Verify DSM facts, mark undocumented APIs, regenerate `CATALOG.md` |
| [CATALOG.md](./CATALOG.md) | `syno_search` | Auto-generated index of all DSM scripts, blueprints, and `SYNO.*` APIs |

See also [knowledge/parity-matrix.md](../knowledge/parity-matrix.md) for the complete AI ↔ human mapping.
