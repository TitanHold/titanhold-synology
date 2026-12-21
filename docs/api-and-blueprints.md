# Using the WebAPI CLI, MCP Server & Blueprints

## CLI Workflow (Offline-First & Read-Only by Default)

```sh
# Offline SYNO.* discovery (no credentials needed)
uv run --offline python scripts/syno_search.py --query "backup snapshot"

# Read-only API call (human equivalent of MCP syno_execute)
uv run --offline python scripts/syno_request.py --api SYNO.DSM.Info --method getinfo --version 2

# Inventory & posture audit (table/json/html)
uv run --offline python scripts/syno_inventory.py --format table
uv run --offline python scripts/syno_audit.py --html-out exports/syno-audit.html
```

Writes require explicit `--allow-writes` (CLI) or **both** `SYNO_MCP_ALLOW_WRITES=1` in server env **and** `confirm_write: true` (MCP).

## Declarative Blueprints

Store JSON specs under `blueprints/<category>/` conforming to `schemas/blueprint.schema.json`. After adding or editing a blueprint:

```sh
uv run --offline python tools/build_catalog.py
uv run --offline python tools/validate_repo.py
```
