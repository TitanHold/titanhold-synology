# Apps, FileStation, Container Manager & Virtualization

- **FileStation (`SYNO.FileStation.*`, official)**: Prefer `list_share` / `list` / `getinfo` for read-only inspection; gate `create` and `delete`.
- **Container Manager (`SYNO.Docker.*`, community-observed)**: Available on DSM 7.2+ (replaces Docker package). Pin image digests, bind internal ports to `127.0.0.1`, set `no-new-privileges:true`, and avoid mounting `/var/run/docker.sock` unless required. See [hardened-compose-template.json](../blueprints/containers/hardened-compose-template.json).
- **Reverse Proxy**: Terminate TLS on DSM Reverse Proxy (`Control Panel > Login Portal > Advanced > Reverse Proxy`) with strict ACLs rather than exposing raw container ports.
- **VMM / Surveillance / Download Station**: Official WebAPI namespaces exist (`SYNO.Virtualization.API.Guest`, `SYNO.SurveillanceStation.Camera`, `SYNO.DownloadStation.Task`); confirm installed version ranges via `SYNO.API.Info`.
