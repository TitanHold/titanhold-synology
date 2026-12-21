# Third-Party Notices

This repository contains original zero-dependency Python code, POSIX `sh` scripts, PowerShell snippets, declarative JSON blueprints, and curated documentation. No third-party source packages are vendored or bundled.

## Referenced Specifications & Documentation

- **Synology Official Knowledge Base & Developer Guides** (`kb.synology.com`, `global.download.synology.com`): Referenced for DSM WebAPI (`entry.cgi`), `SYNO.API.Info`, `SYNO.API.Auth`, FileStation, Download Station, Surveillance Station, Virtual Machine Manager, and DSM administration runbooks. All trademarks and documentation copyrights remain with Synology Inc.
- **Community-Observed `SYNO.*` APIs**: APIs outside Synology's officially published developer PDFs are explicitly marked as `official: false` / `undocumented` in `src/syno/catalog.py` and `knowledge/`, and should always be verified against the target NAS's live `SYNO.API.Info` response.
