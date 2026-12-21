# Declarative Synology DSM Blueprints

All JSON files under this directory conform to [schemas/blueprint.schema.json](../schemas/blueprint.schema.json) and are indexed into [docs/CATALOG.md](../docs/CATALOG.md).

- `tasks/` — Task Scheduler job specs referencing `scripts/dsm/` scripts
- `backup-policies/` — Hyper Backup 3-2-1 and immutable Btrfs snapshot schedules
- `notifications/` — Critical DSM alerting baselines
- `containers/` — Hardened Container Manager Compose templates
