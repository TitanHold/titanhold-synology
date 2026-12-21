# API Changelog & Reference Sources

**Initial verification date:** `2026-12-21`

- Official Synology Knowledge Center (`https://kb.synology.com/`) — DSM 7.x admin guides, Task Scheduler, Snapshot Replication, Hyper Backup, Container Manager.
- Official Synology Developer Guides (FileStation, Download Station, Surveillance Station, Virtual Machine Manager WebAPI PDFs).
- Community-observed internal DSM APIs (`SYNO.DSM.Info`, `SYNO.Core.*`, `SYNO.Storage.*`, `SYNO.Backup.*`, `SYNO.ActiveBackup.*`, `SYNO.DisasterRecovery.*`, `SYNO.Docker.*`) are flagged `official: false` in `src/syno/catalog.py`. Always verify against the live NAS's `SYNO.API.Info` response.

## Pending Live-Hardware Verification

- Confirm exact `SYNO.DisasterRecovery.Snapshot` and `SYNO.Backup.Task` response shapes against target DSM 7.2 / 7.3 NAS units and update `src/syno/audit.py` if field names differ by package version.
- Record scrubbed live `SYNO.API.Info` diff notes as DSM updates ship.
