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

SYNO_SECRET_PATTERNS = (
    re.compile(
        r"""(?im)^\s*(?:export\s+)?SYNO_PASSWORD\s*=\s*['"]?(?!['"]|\$\{|replace|change-?me|your[-_]|example|mock|test|dummy|<)([^\s'"#]{6,})"""
    ),
    re.compile(
        r"""(?im)^\s*(?:export\s+)?SYNO_OTP_CODE\s*=\s*['"]?([0-9]{6})['"]?\s*(?:#.*)?$"""
    ),
    re.compile(
        r"""(?i)(?:[?&]|["'])_sid(?:["']\s*[:=]\s*["']|=)(?!\$\{|\[REDACTED\]|example|mock|sid_)[A-Za-z0-9._-]{16,}"""
    ),
)

SYNO_SECRET_SKIP_PREFIXES = ("tests/", "docs/", "knowledge/")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
INLINE_CODE_RE = re.compile(r"(`+)(?!`)(.*?)(?<!`)\1(?!`)")


def _strip_markdown_code(text: str) -> str:
    """Remove fenced code blocks and inline code spans before Markdown link scanning."""
    out_lines: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        if fence_char:
            stripped = line.lstrip()
            close_m = re.match(rf"^({re.escape(fence_char)}{{{fence_len},}})\s*$", stripped)
            if close_m:
                fence_char = ""
                fence_len = 0
            continue
        open_m = FENCE_OPEN_RE.match(line)
        if open_m:
            marker = open_m.group(1)
            fence_char = marker[0]
            fence_len = len(marker)
            continue
        out_lines.append(INLINE_CODE_RE.sub("", line))
    return "\n".join(out_lines)


def _iter_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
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


def _check_variable_defaults(data: dict[str, Any], label: str, errors: list[str]) -> None:
    variables = data.get("variables")
    if not isinstance(variables, list):
        return
    for idx, var in enumerate(variables):
        if not isinstance(var, dict) or "default" not in var:
            continue
        default_val = var["default"]
        if default_val is None:
            continue
        vtype = var.get("type")
        valid = (
            (vtype == "boolean" and type(default_val) is bool)
            or (vtype == "integer" and type(default_val) is int)
            or (vtype in ("string", "secret") and type(default_val) is str)
        )
        if not valid:
            errors.append(
                f"{label}: variables[{idx}] ({var.get('name', '?')}) default {default_val!r} does not match declared type '{vtype}'"
            )


def _validate_markdown_links(md: Path, root_resolved: Path, errors: list[str]) -> None:
    rel = md.relative_to(root_resolved).as_posix()
    text = _strip_markdown_code(md.read_text(encoding="utf-8"))
    for m in MD_LINK_RE.finditer(text):
        target = m.group(1)
        target_lower = target.lower()
        if target_lower.startswith("file://"):
            errors.append(f"{rel}: disallowed file:// link '{target}'")
            continue
        if target_lower.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = (md.parent / target).resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            errors.append(f"{rel}: relative link escapes repo root '{target}'")
            continue
        if not resolved.exists():
            errors.append(f"{rel}: broken relative link '{target}'")


def validate(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    root_resolved = root.resolve()
    files = _iter_files(root_resolved)

    # 1. Hygiene: BOM, UTF-8, LF endings (incl. bare CR), secret scan
    for p in files:
        rel = p.relative_to(root_resolved).as_posix()
        raw = p.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: contains UTF-8 BOM")
        if p.suffix in TEXT_EXTS or p.name in {"LICENSE", ".editorconfig", ".gitattributes", ".gitignore"}:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                errors.append(f"{rel}: invalid UTF-8 ({exc})")
                continue
            if p.suffix not in CRLF_EXTS and b"\r" in raw:
                if b"\r\n" in raw:
                    errors.append(f"{rel}: contains CRLF line endings (expected LF)")
                else:
                    errors.append(f"{rel}: contains bare CR byte(s) (expected LF)")
            for pat in SECRET_PATTERNS:
                if pat.search(text):
                    errors.append(f"{rel}: matched secret pattern {pat.pattern}")
            if (
                p.suffix != ".example"
                and not rel.endswith(".env.example")
                and rel != "tools/validate_repo.py"
                and not rel.startswith(SYNO_SECRET_SKIP_PREFIXES)
            ):
                for pat in SYNO_SECRET_PATTERNS:
                    if pat.search(text):
                        errors.append(f"{rel}: matched Synology secret pattern {pat.pattern}")

    # 2. Script metadata schemas, script_path existence, stem equality, default types & duplicate IDs
    script_schema_path = root_resolved / "schemas" / "script-meta.schema.json"
    if script_schema_path.is_file():
        try:
            script_schema = json.loads(script_schema_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"schemas/script-meta.schema.json: invalid JSON ({exc})")
            script_schema = None
        seen_script_ids: set[str] = set()
        dsm_dir = root_resolved / "scripts" / "dsm"
        tpl_dir = root_resolved / "scripts" / "_templates"
        meta_files = sorted(
            (list(dsm_dir.rglob("*.meta.json")) if dsm_dir.is_dir() else [])
            + (list(tpl_dir.glob("*.meta.json")) if tpl_dir.is_dir() else [])
        )
        for mp in meta_files:
            rel = mp.relative_to(root_resolved).as_posix()
            try:
                data = json.loads(mp.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel}: invalid JSON ({exc})")
                continue
            if script_schema is not None:
                _check_json_against_schema(data, script_schema, rel, errors)
            _check_variable_defaults(data, rel, errors)
            sid = data.get("id")
            if sid in seen_script_ids:
                errors.append(f"{rel}: duplicate script id '{sid}'")
            elif sid:
                seen_script_ids.add(sid)
            sp = data.get("script_path", "")
            if sp:
                sp_path = (root_resolved / sp).resolve()
                try:
                    sp_path.relative_to(root_resolved)
                except ValueError:
                    errors.append(f"{rel}: script_path escapes repo root '{sp}'")
                else:
                    if not sp_path.is_file():
                        errors.append(f"{rel}: missing script_path '{sp}'")
                    elif dsm_dir.is_dir() and mp.is_relative_to(dsm_dir):
                        expected_script = mp.with_name(mp.name[: -len(".meta.json")] + ".sh").resolve()
                        if sp_path != expected_script:
                            errors.append(
                                f"{rel}: script_path '{sp}' must match companion script "
                                f"'{expected_script.relative_to(root_resolved).as_posix()}'"
                            )

        # Every .sh under scripts/dsm/ must have a paired .meta.json
        if dsm_dir.is_dir():
            for sh_file in sorted(dsm_dir.rglob("*.sh")):
                meta_file = sh_file.with_suffix(".meta.json")
                if not meta_file.is_file():
                    errors.append(f"{sh_file.relative_to(root_resolved).as_posix()}: missing companion .meta.json")

    # 3. Blueprint schemas & duplicate IDs
    bp_schema_path = root_resolved / "schemas" / "blueprint.schema.json"
    bp_dir = root_resolved / "blueprints"
    if bp_schema_path.is_file() and bp_dir.is_dir():
        try:
            bp_schema = json.loads(bp_schema_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"schemas/blueprint.schema.json: invalid JSON ({exc})")
            bp_schema = None
        seen_bp_ids: set[str] = set()
        for bp in sorted(bp_dir.rglob("*.json")):
            rel = bp.relative_to(root_resolved).as_posix()
            try:
                data = json.loads(bp.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel}: invalid JSON ({exc})")
                continue
            if bp_schema is not None:
                _check_json_against_schema(data, bp_schema, rel, errors)
            bid = data.get("id")
            if bid in seen_bp_ids:
                errors.append(f"{rel}: duplicate blueprint id '{bid}'")
            elif bid:
                seen_bp_ids.add(bid)

    # 4. plugin.json & .agents/skills.json & skills/*/SKILL.md
    plugin_path = root_resolved / "plugin.json"
    if plugin_path.is_file():
        try:
            plugin = json.loads(plugin_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"plugin.json: invalid JSON ({exc})")
        else:
            extra_plugin = set(plugin.keys()) - ALLOWED_PLUGIN_FIELDS
            if extra_plugin:
                errors.append(f"plugin.json: disallowed top-level fields {sorted(extra_plugin)}")
            if plugin.get("logo") and not (root_resolved / plugin["logo"]).is_file():
                errors.append(f"plugin.json: missing logo asset {plugin['logo']}")

    skills_cfg_path = root_resolved / ".agents" / "skills.json"
    if skills_cfg_path.is_file():
        try:
            skills_cfg = json.loads(skills_cfg_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f".agents/skills.json: invalid JSON ({exc})")
        else:
            for entry in skills_cfg.get("entries", []):
                if not (root_resolved / entry["path"]).is_dir():
                    errors.append(f".agents/skills.json: missing directory {entry['path']}")

    skills_dir = root_resolved / "skills"
    if skills_dir.is_dir():
        for sdir in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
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

    # 5. Relative Markdown links (code stripped, file:// rejected, repo-root containment enforced)
    for md in [p for p in files if p.suffix == ".md"]:
        _validate_markdown_links(md, root_resolved, errors)

    # 6. Catalog freshness (only when validating the real repository root)
    if root_resolved == ROOT.resolve():
        cat_path = root_resolved / "docs" / "CATALOG.md"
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
