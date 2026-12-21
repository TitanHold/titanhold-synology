# Curating Knowledge & Regenerating the Catalog

1. Put deep technical reference documentation under `knowledge/` (keep `skills/*/SKILL.md` concise and link out).
2. Record verification date (`YYYY-MM-DD`) and DSM version scope (`DSM 7.1`, `7.2`, `7.3`).
3. Mark APIs not listed in Synology's published developer PDFs explicitly as **Community-observed / Undocumented** and advise verifying via live `SYNO.API.Info`.
4. Scrub serial numbers, QuickConnect IDs, hostnames, LAN/WAN IPs, usernames, emails, and tokens from all examples.
5. Regenerate `docs/CATALOG.md` and validate links:
   ```sh
   uv run --offline python tools/build_catalog.py
   uv run --offline python tools/validate_repo.py
   ```
