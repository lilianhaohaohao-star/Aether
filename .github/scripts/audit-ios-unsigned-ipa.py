#!/usr/bin/env python3
"""Audit the structure and native metadata of an unsigned Aether iOS IPA."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterable
from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath
import plistlib
import re
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile


APP_PREFIX = "Payload/Aether.app/"
EXECUTABLE_SUFFIX = "Payload/Aether.app/"
OFFICIAL_BUNDLE_ID = "com.liuyu.aether.aether"
RESTRICTED_SIDELOAD_KEYS = (
    "AetherImportAppGroup",
    "AetherSaveCloudContainer",
    "NSUbiquitousContainers",
)
SYSTEM_PREFIXES = ("/System/Library/", "/usr/lib/")
SYSTEM_RPATH_PREFIXES = ("libswift", "libc++", "libSystem")
CPU_NAMES = {
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    0x01000007: "x86_64",
    7: "i386",
    12: "arm",
}
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
ToolRunner = Callable[[str, list[str]], str]


class AuditError(ValueError):
    """The IPA cannot be audited because a required member is malformed."""


@dataclass(frozen=True)
class AuditReport:
    bundle_id: str
    executable: str
    architectures: tuple[str, ...]
    minimum_ios: str
    dependencies: tuple[str, ...]
    embedded_binaries: int
    extension_bundle_id: str | None


def _cpu_name(value: int) -> str:
    return CPU_NAMES.get(value, f"cputype-0x{value:08x}")


def macho_architectures(header: bytes) -> tuple[str, ...]:
    """Read architectures from a thin or universal Mach-O file header."""
    if len(header) < 8:
        raise AuditError("Mach-O header is shorter than 8 bytes")

    for byte_order in ("<", ">"):
        magic = struct.unpack_from(f"{byte_order}I", header, 0)[0]
        if magic in (MH_MAGIC, MH_MAGIC_64):
            return (_cpu_name(struct.unpack_from(f"{byte_order}I", header, 4)[0]),)
        if magic in (FAT_MAGIC, FAT_MAGIC_64):
            count = struct.unpack_from(f"{byte_order}I", header, 4)[0]
            entry_size = 20 if magic == FAT_MAGIC else 32
            if count == 0 or count > 32 or len(header) < 8 + count * entry_size:
                raise AuditError("Mach-O universal header has an invalid architecture table")
            return tuple(
                _cpu_name(
                    struct.unpack_from(
                        f"{byte_order}I", header, 8 + index * entry_size
                    )[0]
                )
                for index in range(count)
            )
    raise AuditError(f"Unrecognized Mach-O magic: {header[:4].hex()}")


def _member_header(archive: zipfile.ZipFile, name: str) -> bytes:
    with archive.open(name) as stream:
        return stream.read(4096)


def _read_plist(archive: zipfile.ZipFile, name: str) -> dict:
    try:
        value = plistlib.loads(archive.read(name))
    except (KeyError, plistlib.InvalidFileException, ValueError) as error:
        raise AuditError(f"Cannot parse {name}: {error}") from error
    if not isinstance(value, dict):
        raise AuditError(f"{name} is not a property-list dictionary")
    return value


def _version_tuple(value: str) -> tuple[int, ...]:
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", value):
        raise AuditError(f"Invalid iOS version: {value!r}")
    return tuple(int(part) for part in value.split("."))


def _version_matches(actual: str, expected: str) -> bool:
    actual_parts = _version_tuple(actual)
    expected_parts = _version_tuple(expected)
    width = max(len(actual_parts), len(expected_parts))
    return actual_parts + (0,) * (width - len(actual_parts)) == expected_parts + (0,) * (
        width - len(expected_parts)
    )


def default_tool_runner(tool: str, args: list[str]) -> str:
    result = subprocess.run(
        ["xcrun", tool, *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def _dependencies_from_otool(output: str) -> list[str]:
    dependencies: list[str] = []
    for line in output.splitlines()[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"(.+?)\s+\(compatibility version", stripped)
        if not match:
            raise AuditError(f"Cannot parse otool dependency line: {stripped!r}")
        dependencies.append(match.group(1))
    return dependencies


def _resolve_bundled_dependency(
    dependency: str, packaged_files: set[str]
) -> str | None:
    if dependency.startswith("@rpath/"):
        suffix = dependency[len("@rpath/") :]
        candidates = (f"Frameworks/{suffix}",)
    elif dependency.startswith("@executable_path/"):
        candidates = (dependency[len("@executable_path/") :],)
    elif dependency.startswith("@loader_path/"):
        candidates = (dependency[len("@loader_path/") :],)
    else:
        return None

    for candidate in candidates:
        normalized = str(PurePosixPath(candidate))
        if normalized.startswith("../") or normalized == "..":
            continue
        if normalized in packaged_files:
            return normalized
        # Framework symlinks can be represented by their versioned archive member.
        suffix = "/" + normalized
        if any(name.endswith(suffix) for name in packaged_files):
            return normalized
    return None


def _framework_binaries(names: Iterable[str], symlinks: set[str]) -> list[str]:
    result: list[str] = []
    for name in names:
        if name in symlinks:
            continue
        relative = name[len(APP_PREFIX) :]
        parts = relative.split("/")
        if parts[0] != "Frameworks" or len(parts) < 3:
            continue
        if parts[-1].endswith(".dylib"):
            result.append(name)
            continue
        for index, part in enumerate(parts[:-1]):
            if not part.endswith(".framework"):
                continue
            framework_name = part[: -len(".framework")]
            direct = len(parts) == index + 2 and parts[-1] == framework_name
            versioned = (
                len(parts) >= index + 4
                and parts[index + 1] == "Versions"
                and parts[-1] == framework_name
            )
            if direct or versioned:
                result.append(name)
                break
    return result


def audit_ipa(
    ipa: Path,
    *,
    mode: str,
    bundle_id: str,
    minimum_ios: str = "16.0",
    tool_runner: ToolRunner = default_tool_runner,
) -> AuditReport:
    """Return an audit report or raise AuditError with every detected failure."""
    failures: list[str] = []
    if mode not in ("full", "sideload"):
        raise AuditError(f"Unknown package mode: {mode}")
    _version_tuple(minimum_ios)

    try:
        archive = zipfile.ZipFile(ipa)
    except (OSError, zipfile.BadZipFile) as error:
        raise AuditError(f"IPA is not a valid ZIP archive: {error}") from error

    with archive:
        bad_member = archive.testzip()
        if bad_member:
            raise AuditError(f"IPA has a corrupt ZIP member: {bad_member}")
        names = archive.namelist()
        files = [name for name in names if not name.endswith("/")]
        symlinks = {
            info.filename
            for info in archive.infolist()
            if stat.S_ISLNK(info.external_attr >> 16)
        }
        packaged = {name[len(APP_PREFIX) :] for name in files if name.startswith(APP_PREFIX)}

        for name in files:
            path = PurePosixPath(name)
            if name.startswith("/") or ".." in path.parts:
                failures.append(f"unsafe archive path: {name}")
            elif not name.startswith(APP_PREFIX):
                failures.append(f"archive member is outside Payload/Aether.app: {name}")

        info_name = APP_PREFIX + "Info.plist"
        if info_name not in files:
            raise AuditError(f"Missing {info_name}")
        info = _read_plist(archive, info_name)
        actual_bundle_id = info.get("CFBundleIdentifier")
        executable = info.get("CFBundleExecutable")
        if actual_bundle_id != bundle_id:
            failures.append(
                f"CFBundleIdentifier is {actual_bundle_id!r}, expected {bundle_id!r}"
            )
        if not isinstance(executable, str) or not executable:
            failures.append("CFBundleExecutable is missing or empty")
            executable = "Aether"
        if bundle_id == OFFICIAL_BUNDLE_ID:
            failures.append("public audit must not use the upstream production Bundle ID")

        declared_minimum = info.get("MinimumOSVersion")
        if not isinstance(declared_minimum, str) or not _version_matches(
            declared_minimum, minimum_ios
        ):
            failures.append(
                f"MinimumOSVersion is {declared_minimum!r}, expected {minimum_ios!r}"
            )
        if info.get("DTPlatformName") != "iphoneos":
            failures.append(
                f"DTPlatformName is {info.get('DTPlatformName')!r}, expected 'iphoneos'"
            )

        executable_name = APP_PREFIX + executable
        if executable_name not in files:
            raise AuditError(f"Missing application executable: {executable_name}")
        executable_header = _member_header(archive, executable_name)
        try:
            architectures = macho_architectures(executable_header)
        except AuditError as error:
            raise AuditError(f"Invalid application executable: {error}") from error
        if architectures != ("arm64",):
            failures.append(
                f"application executable architectures are {architectures!r}, expected ('arm64',)"
            )

        signature = APP_PREFIX + "_CodeSignature/CodeSignature"
        if signature in files:
            failures.append("application contains a code signature; expected unsigned input")

        framework_binaries = _framework_binaries(files, symlinks)
        for member in framework_binaries:
            try:
                framework_architectures = macho_architectures(
                    _member_header(archive, member)
                )
            except AuditError as error:
                failures.append(f"{member}: {error}")
                continue
            if framework_architectures != ("arm64",):
                failures.append(
                    f"{member} architectures are {framework_architectures!r}, expected ('arm64',)"
                )

        extension_bundle_id: str | None = None
        appex_prefix = APP_PREFIX + "PlugIns/AetherGameImport.appex/"
        appex_members = [name for name in files if name.startswith(appex_prefix)]
        if mode == "sideload":
            if appex_members:
                failures.append(
                    "sideload mode unexpectedly embeds PlugIns/AetherGameImport.appex"
                )
            for key in RESTRICTED_SIDELOAD_KEYS:
                if key in info:
                    failures.append(f"sideload Info.plist contains restricted key {key!r}")
        else:
            appex_info_name = appex_prefix + "Info.plist"
            if appex_info_name not in files:
                failures.append(
                    "full mode is missing PlugIns/AetherGameImport.appex/Info.plist"
                )
            else:
                appex_info = _read_plist(archive, appex_info_name)
                extension_bundle_id = appex_info.get("CFBundleIdentifier")
                expected_extension = bundle_id + ".GameImport"
                if extension_bundle_id != expected_extension:
                    failures.append(
                        "GameImport CFBundleIdentifier is "
                        f"{extension_bundle_id!r}, expected {expected_extension!r}"
                    )
                appex_executable = appex_info.get("CFBundleExecutable")
                appex_binary_name = (
                    appex_prefix + appex_executable
                    if isinstance(appex_executable, str)
                    else ""
                )
                if not appex_executable or appex_binary_name not in files:
                    failures.append("GameImport extension executable is missing")
                else:
                    try:
                        appex_architectures = macho_architectures(
                            _member_header(archive, appex_binary_name)
                        )
                    except AuditError as error:
                        failures.append(f"GameImport executable: {error}")
                    else:
                        if appex_architectures != ("arm64",):
                            failures.append(
                                "GameImport architectures are "
                                f"{appex_architectures!r}, expected ('arm64',)"
                            )
            expected_group = f"group.{bundle_id}.game-import"
            expected_cloud = f"iCloud.{bundle_id}"
            if info.get("AetherImportAppGroup") != expected_group:
                failures.append(
                    f"AetherImportAppGroup is {info.get('AetherImportAppGroup')!r}, "
                    f"expected {expected_group!r}"
                )
            if info.get("AetherSaveCloudContainer") != expected_cloud:
                failures.append(
                    f"AetherSaveCloudContainer is {info.get('AetherSaveCloudContainer')!r}, "
                    f"expected {expected_cloud!r}"
                )

        dependencies: list[str] = []
        native_minimum: str | None = None
        with tempfile.TemporaryDirectory(prefix="aether-ipa-audit-") as temporary:
            binary = Path(temporary) / executable
            with archive.open(executable_name) as source, binary.open("wb") as destination:
                while chunk := source.read(1024 * 1024):
                    destination.write(chunk)
            try:
                otool_output = tool_runner("otool", ["-L", str(binary)])
                dependencies = _dependencies_from_otool(otool_output)
                vtool_output = tool_runner("vtool", ["-show-build", str(binary)])
            except (OSError, subprocess.CalledProcessError) as error:
                details = getattr(error, "stderr", "") or str(error)
                raise AuditError(f"Cannot inspect Mach-O executable: {details}") from error

        match = re.search(r"^\s*minos\s+([0-9.]+)\s*$", vtool_output, re.MULTILINE)
        if not match:
            failures.append("vtool output does not contain a minimum iOS version")
        else:
            native_minimum = match.group(1)
            if not _version_matches(native_minimum, minimum_ios):
                failures.append(
                    f"Mach-O minimum OS is {native_minimum!r}, expected {minimum_ios!r}"
                )

        for dependency in dependencies:
            if dependency.startswith(SYSTEM_PREFIXES):
                continue
            if dependency.startswith("@rpath/") and PurePosixPath(
                dependency
            ).name.startswith(SYSTEM_RPATH_PREFIXES):
                continue
            bundled = _resolve_bundled_dependency(dependency, packaged)
            if bundled is None:
                failures.append(f"unresolved dynamic dependency: {dependency}")

    if failures:
        raise AuditError("\n".join(f"- {failure}" for failure in failures))
    return AuditReport(
        bundle_id=bundle_id,
        executable=executable,
        architectures=architectures,
        minimum_ios=native_minimum or minimum_ios,
        dependencies=tuple(dependencies),
        embedded_binaries=len(framework_binaries),
        extension_bundle_id=extension_bundle_id,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("full", "sideload"))
    parser.add_argument("--bundle-id", required=True)
    parser.add_argument("--min-ios", default="16.0")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    args = parser.parse_args(argv)

    try:
        report = audit_ipa(
            args.ipa,
            mode=args.mode,
            bundle_id=args.bundle_id,
            minimum_ios=args.min_ios,
        )
    except (AuditError, OSError) as error:
        print(f"IPA audit failed:\n{error}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report.__dict__, indent=2))
    else:
        print(f"IPA audit passed: {args.ipa}")
        print(f"  Bundle ID:            {report.bundle_id}")
        print(f"  Executable:           {report.executable}")
        print(f"  Architectures:        {', '.join(report.architectures)}")
        print(f"  Minimum iOS:          {report.minimum_ios}")
        print(f"  Embedded binaries:    {report.embedded_binaries}")
        print(f"  Dynamic dependencies: {len(report.dependencies)}")
        if report.extension_bundle_id:
            print(f"  GameImport extension: {report.extension_bundle_id}")
        else:
            print("  GameImport extension: omitted (sideload mode)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
