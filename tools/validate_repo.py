"""Offline repository validator (zero third-party dependencies).

Checks:
- UTF-8 validity & no BOM on all tracked-style text files
- LF line endings on text files (CRLF only allowed for .bat/.cmd)
- Common secret patterns
- JSON Schema conformance (subset validator) for script .meta.json and blueprints
- Paired script_path existence & duplicate IDs
- Relative Markdown link integrity
- Antigravity plugin.json & skills/*/SKILL.md frontmatter
- docs/CATALOG.md freshness
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_catalog  # noqa: E402

SKIP_DIRS = {".git", ".venv", "__pycache__", "exports", "logs", "secrets"}
TEXT_EXTS = {".py", ".sh", ".ps1", ".psm1", ".psd1", ".json", ".md", ".yml", ".yaml", ".toml", ".svg", ".txt", ".example"}
CRLF_EXTS = {".bat", ".cmd"}

ALLOWED_PLUGIN_FIELDS = {
    "name",
    "description",
    "logo",
    "suggestedPrompts",
    "displayName",
    "version",
    "author",
    "homepage",
    "repository",
    "disabled",
}

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")


def _iter_files() -> list[Path]:
    files: list[Path] = []
    for p in ROOT.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts):
            continue
        files.append(p)
    return sorted(files)


def _check_json_against_schema(obj: Any, schema: dict[str, Any], label: str, errors: list[str]) -> None:
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(obj, dict):
            errors.append(f"{label}: expected object")
            return
        for req in schema.get("required", []):
            if req not in obj:
                errors.append(f"{label}: missing required field '{req}'")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(obj.keys()) - set(props.keys())
            if extra:
                errors.append(f"{label}: unexpected field(s) {sorted(extra)}")
        elif isinstance(schema.get("additionalProperties"), dict):
            for k, v in obj.items():
                if k not in props:
                    _check_json_against_schema(v, schema["additionalProperties"], f"{label}.{k}", errors)
        for k, sub_schema in props.items():
            if k in obj:
                _check_json_against_schema(obj[k], sub_schema, f"{label}.{k}", errors)
    elif expected_type == "array":
        if not isinstance(obj, list):
            errors.append(f"{label}: expected array")
            return
        if "minItems" in schema and len(obj) < schema["minItems"]:
            errors.append(f"{label}: fewer than {schema['minItems']} items")
        if "items" in schema:
            for idx, item in enumerate(obj):
                _check_json_against_schema(item, schema["items"], f"{label}[{idx}]", errors)
    elif expected_type == "string":
        if not isinstance(obj, str):
            errors.append(f"{label}: expected string")
            return
        if "minLength" in schema and len(obj) < schema["minLength"]:
            errors.append(f"{label}: shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(obj) > schema["maxLength"]:
            errors.append(f"{label}: longer than maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], obj):
            errors.append(f"{label}: value {obj!r} does not match pattern {schema['pattern']}")
    elif expected_type == "integer":
        if not isinstance(obj, int) or isinstance(obj, bool):
            errors.append(f"{label}: expected integer")
            return
        if "minimum" in schema and obj < schema["minimum"]:
            errors.append(f"{label}: below minimum {schema['minimum']}")
        if "maximum" in schema and obj > schema["maximum"]:
            errors.append(f"{label}: above maximum {schema['maximum']}")
    elif expected_type == "boolean":
        if not isinstance(obj, bool):
            errors.append(f"{label}: expected boolean")
            return
    elif isinstance(expected_type, list):
        ok = any(
            (t == "string" and isinstance(obj, str))
            or (t == "integer" and isinstance(obj, int) and not isinstance(obj, bool))
            or (t == "boolean" and isinstance(obj, bool))
            or (t == "null" and obj is None)
            for t in expected_type
        )
        if not ok:
            errors.append(f"{label}: value {obj!r} not in allowed types {expected_type}")
            return

    if "enum" in schema and obj not in schema["enum"]:
        errors.append(f"{label}: value {obj!r} not in enum {schema['enum']}")


def validate() -> list[str]:
    errors: list[str] = []
    files = _iter_files()

    # 1. Hygiene: BOM, UTF-8, LF endings, secret scan
    for p in files:
        rel = p.relative_to(ROOT).as_posix()
        raw = p.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: contains UTF-8 BOM")
        if p.suffix in TEXT_EXTS or p.name in {"LICENSE", ".editorconfig", ".gitattributes", ".gitignore"}:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                errors.append(f"{rel}: invalid UTF-8 ({exc})")
                continue
            if p.suffix not in CRLF_EXTS and b"\r\n" in raw:
                errors.append(f"{rel}: contains CRLF line endings (expected LF)")
            for pat in SECRET_PATTERNS:
                if pat.search(text):
                    errors.append(f"{rel}: matched secret pattern {pat.pattern}")

    # 2. Script metadata schemas, script_path existence & duplicate IDs
    script_schema = json.loads((ROOT / "schemas" / "script-meta.schema.json").read_text(encoding="utf-8"))
    seen_script_ids: set[str] = set()
    meta_files = sorted(
        list((ROOT / "scripts" / "dsm").rglob("*.meta.json"))
        + list((ROOT / "scripts" / "_templates").glob("*.meta.json"))
    )
    for mp in meta_files:
        rel = mp.relative_to(ROOT).as_posix()
        data = json.loads(mp.read_text(encoding="utf-8"))
        _check_json_against_schema(data, script_schema, rel, errors)
        sid = data.get("id")
        if sid in seen_script_ids:
            errors.append(f"{rel}: duplicate script id '{sid}'")
        elif sid:
            seen_script_ids.add(sid)
        sp = data.get("script_path", "")
        if sp and not (ROOT / sp).is_file():
            errors.append(f"{rel}: missing script_path '{sp}'")

    # Every .sh under scripts/dsm/ must have a paired .meta.json
    for sh_file in sorted((ROOT / "scripts" / "dsm").rglob("*.sh")):
        meta_file = sh_file.with_suffix(".meta.json")
        if not meta_file.is_file():
            errors.append(f"{sh_file.relative_to(ROOT).as_posix()}: missing companion .meta.json")

    # 3. Blueprint schemas & duplicate IDs
    bp_schema = json.loads((ROOT / "schemas" / "blueprint.schema.json").read_text(encoding="utf-8"))
    seen_bp_ids: set[str] = set()
    for bp in sorted((ROOT / "blueprints").rglob("*.json")):
        rel = bp.relative_to(ROOT).as_posix()
        data = json.loads(bp.read_text(encoding="utf-8"))
        _check_json_against_schema(data, bp_schema, rel, errors)
        bid = data.get("id")
        if bid in seen_bp_ids:
            errors.append(f"{rel}: duplicate blueprint id '{bid}'")
        elif bid:
            seen_bp_ids.add(bid)

    # 4. plugin.json & .agents/skills.json & skills/*/SKILL.md
    plugin = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
    extra_plugin = set(plugin.keys()) - ALLOWED_PLUGIN_FIELDS
    if extra_plugin:
        errors.append(f"plugin.json: disallowed top-level fields {sorted(extra_plugin)}")
    if plugin.get("logo") and not (ROOT / plugin["logo"]).is_file():
        errors.append(f"plugin.json: missing logo asset {plugin['logo']}")

    skills_cfg = json.loads((ROOT / ".agents" / "skills.json").read_text(encoding="utf-8"))
    for entry in skills_cfg.get("entries", []):
        if not (ROOT / entry["path"]).is_dir():
            errors.append(f".agents/skills.json: missing directory {entry['path']}")

    for sdir in sorted(p for p in (ROOT / "skills").iterdir() if p.is_dir()):
        sm = sdir / "SKILL.md"
        if not sm.is_file():
            errors.append(f"skills/{sdir.name}: missing SKILL.md")
            continue
        text = sm.read_text(encoding="utf-8")
        if not text.startswith("---\n") or "\n---\n" not in text[4:]:
            errors.append(f"skills/{sdir.name}/SKILL.md: missing YAML frontmatter")
            continue
        fm = text[4:].split("\n---\n", 1)[0]
        keys = set(re.findall(r"^([A-Za-z0-9_-]+):", fm, re.MULTILINE))
        if keys != {"name", "description"}:
            errors.append(f"skills/{sdir.name}/SKILL.md: unexpected frontmatter keys {sorted(keys)}")
        nm = re.search(r"^name:\s*([a-z0-9-]+)\s*$", fm, re.MULTILINE)
        if not nm or nm.group(1) != sdir.name:
            errors.append(f"skills/{sdir.name}/SKILL.md: name does not match directory")

    # 5. Relative Markdown links
    for md in [p for p in files if p.suffix == ".md"]:
        rel = md.relative_to(ROOT).as_posix()
        text = md.read_text(encoding="utf-8")
        for m in MD_LINK_RE.finditer(text):
            target = m.group(1)
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (md.parent / target).resolve()
            if not resolved.exists():
                errors.append(f"{rel}: broken relative link '{target}'")

    # 6. Catalog freshness
    cat_path = ROOT / "docs" / "CATALOG.md"
    if not cat_path.is_file() or cat_path.read_text(encoding="utf-8") != build_catalog.render_catalog():
        errors.append("docs/CATALOG.md: out of date (run tools/build_catalog.py)")

    return errors


def main() -> int:
    errs = validate()
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"Validation FAILED ({len(errs)} issue(s)).", file=sys.stderr)
        return 1
    print("VALIDATE_REPO_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
