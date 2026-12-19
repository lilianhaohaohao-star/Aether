#!/usr/bin/env python3
"""Apply fork-specific, unsigned iOS export metadata before Xcode builds it."""

from __future__ import annotations

import argparse
from pathlib import Path
import plistlib
import re
import sys


OFFICIAL_BUNDLE_ID = "com.liuyu.aether.aether"
BUNDLE_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$")
PRODUCT_BUNDLE_ID_PATTERN = re.compile(
    r"(?m)^(\s*PRODUCT_BUNDLE_IDENTIFIER\s*=\s*)(\"[^\"]*\"|[^;]+)(;)"
)
DEVELOPMENT_TEAM_PATTERN = re.compile(
    r'(?m)^(\s*DEVELOPMENT_TEAM\s*=\s*)("[^"]*"|[^;]+)(;)'
)


class PackagingError(ValueError):
    """The generated export is not safe to rewrite."""


def validate_bundle_id(bundle_id: str) -> str:
    if bundle_id == OFFICIAL_BUNDLE_ID:
        raise PackagingError(
            "A public fork build must not reuse the upstream production Bundle ID "
            f"{OFFICIAL_BUNDLE_ID!r}"
        )
    if len(bundle_id) > 200 or not BUNDLE_ID_PATTERN.fullmatch(bundle_id):
        raise PackagingError(
            "Bundle ID must be lowercase reverse-DNS syntax using letters, digits, "
            f"hyphens and periods (received {bundle_id!r})"
        )
    if bundle_id.endswith(".gameimport") or ".gameimport." in bundle_id:
        raise PackagingError("Bundle ID must not contain the reserved GameImport suffix")
    return bundle_id


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def rewrite_project_text(project_text: str, bundle_id: str) -> tuple[str, int, str]:
    """Return rewritten pbxproj text, replacement count and previous identifier."""
    validate_bundle_id(bundle_id)
    previous = {
        _unquote(match.group(2))
        for match in PRODUCT_BUNDLE_ID_PATTERN.finditer(project_text)
    }
    if len(previous) != 1:
        raise PackagingError(
            "Expected one generated PRODUCT_BUNDLE_IDENTIFIER before staging; "
            f"found {sorted(previous)!r}"
        )
    old_bundle_id = previous.pop()

    def replace(match: re.Match[str]) -> str:
        return f'{match.group(1)}"{bundle_id}"{match.group(3)}'

    rewritten, count = PRODUCT_BUNDLE_ID_PATTERN.subn(replace, project_text)
    if not count:
        raise PackagingError("Generated Xcode project has no bundle identifier settings")
    # The unsigned artifact is not associated with the upstream Apple team.
    rewritten = DEVELOPMENT_TEAM_PATTERN.sub(r'\1""\3', rewritten)
    return rewritten, count, old_bundle_id


def rewrite_info_plist(info_path: Path, bundle_id: str) -> bool:
    """Rewrite a literal generated CFBundleIdentifier; preserve build-setting references."""
    data = plistlib.loads(info_path.read_bytes())
    if not isinstance(data, dict):
        raise PackagingError(f"{info_path} is not a property-list dictionary")
    current = data.get("CFBundleIdentifier")
    if not isinstance(current, str) or "$(" in current:
        return False
    if current != bundle_id:
        data["CFBundleIdentifier"] = bundle_id
        info_path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=False))
    return True


def rewrite_export(project: Path, bundle_id: str) -> tuple[str, int, str]:
    validate_bundle_id(bundle_id)
    project = project.resolve()
    project_file = project / "project.pbxproj" if project.is_dir() else project
    if not project_file.is_file():
        raise PackagingError(f"Generated Xcode project file not found: {project_file}")
    original = project_file.read_text(encoding="utf-8")
    rewritten, count, previous = rewrite_project_text(original, bundle_id)
    if rewritten != original:
        project_file.write_text(rewritten, encoding="utf-8", newline="")

    info_path = project_file.parent.parent / "Aether" / "Aether-Info.plist"
    info_note = "no literal Info.plist identifier"
    if info_path.is_file():
        changed = rewrite_info_plist(info_path, bundle_id)
        info_note = "Info.plist updated" if changed else "Info.plist uses a build setting"
    return previous, count, info_note


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    rewrite = subparsers.add_parser(
        "rewrite-export", help="rewrite a generated iOS Xcode project before staging"
    )
    rewrite.add_argument("--project", required=True, type=Path)
    rewrite.add_argument("--bundle-id", required=True)
    validate = subparsers.add_parser(
        "validate-bundle-id", help="validate a fork Bundle ID without touching files"
    )
    validate.add_argument("--bundle-id", required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "validate-bundle-id":
            print(f"Valid public Bundle ID: {validate_bundle_id(args.bundle_id)}")
        elif args.command == "rewrite-export":
            previous, count, info_note = rewrite_export(args.project, args.bundle_id)
            print(
                f"Rewrote public iOS Bundle ID {previous!r} -> {args.bundle_id!r} "
                f"in {count} build settings; {info_note}."
            )
    except (OSError, PackagingError, plistlib.InvalidFileException) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
