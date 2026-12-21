---
name: syno-storage-backup
description: Use when auditing or planning Synology storage pools, RAID/SHR health, SMART drives, Btrfs scrubbing, Hyper Backup tasks, Active Backup for Business, or immutable Snapshot Replication policies.
---

# Synology Storage & Backup

## Workflow

1. Gather pool, volume, SMART, backup, and snapshot telemetry read-only via `scripts/syno_audit.py` or `scripts/dsm/diagnostics/get_storage_smart_summary.sh`.
2. Treat missing or permission-denied telemetry as `UNKNOWN` — never report it as healthy.
3. Apply baseline policies from `blueprints/backup-policies/` and `blueprints/tasks/`.
4. Require explicit confirmation and verified backup status before any pool, drive, or snapshot mutation.

## References

- [Storage & Backup Guide](../../knowledge/storage-and-backup.md)
- [Blueprints](../../blueprints/README.md)
- [Human API & Blueprints Guide](../../docs/api-and-blueprints.md)
