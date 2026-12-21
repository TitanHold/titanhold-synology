# Storage, RAID, Btrfs & Backup Best Practices

- **Storage & SMART**: Monitor pool status (`SYNO.Storage.CGI.Storage.load_info` / `/proc/mdstat`) and SMART health (`SYNO.Storage.CGI.Smart.get_health` / `smartctl -H`). Schedule monthly Btrfs data scrubbing outside backup windows.
- **3-2-1 Backups (Hyper Backup)**: Maintain at least one off-site encrypted Hyper Backup task with Smart Recycle rotation, scheduled integrity checks, and periodic test restores.
- **Active Backup for Business (ABB)**: Use `SYNO.ActiveBackup.Overview` (community-observed) for read-only visibility into device/task/storage overview.
- **Immutable Snapshots (DSM 7.2+)**: Configure Snapshot Replication on critical Btrfs shares with WriteOnce immutability locks (7+ days) to protect against ransomware and accidental deletion.
- **Unknown != Healthy**: Always surface permission-denied or missing SMART/backup checks as `UNKNOWN`, never `PASS`.
