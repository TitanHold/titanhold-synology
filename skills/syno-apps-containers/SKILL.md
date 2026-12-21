---
name: syno-apps-containers
description: Use when working with Synology FileStation, Container Manager (Docker/Compose), Virtual Machine Manager (VMM), Surveillance Station, Download Station, or DSM Reverse Proxy configurations.
---

# Synology Apps & Containers

## Workflow

1. Prefer official APIs (`SYNO.FileStation.*`, `SYNO.Virtualization.*`, `SYNO.SurveillanceStation.*`, `SYNO.DownloadStation.*`) before internal `SYNO.Docker.*` APIs.
2. Check running containers read-only via `scripts/syno_inventory.py` or `scripts/dsm/containers/get_container_status.sh`.
3. Follow `blueprints/containers/hardened-compose-template.json` when designing new Compose stacks (bind to `127.0.0.1`, pin digests, avoid unnecessary `docker.sock` mounts).

## References

- [Apps & Containers Guide](../../knowledge/apps-and-containers.md)
- [DSM WebAPI Guide](../../knowledge/dsm-webapi.md)
