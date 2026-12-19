import importlib.util
from pathlib import Path
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile


REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github/scripts/audit-ios-unsigned-ipa.py"
SPEC = importlib.util.spec_from_file_location("audit_ios_unsigned_ipa", SCRIPT)
assert SPEC and SPEC.loader
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

BUNDLE_ID = "io.github.alice.aether"
ARM64_HEADER = struct.pack("<II", 0xFEEDFACF, 0x0100000C)
X86_64_HEADER = struct.pack("<II", 0xFEEDFACF, 0x01000007)


class IOSIPAAuditTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="aether-ipa-audit-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.ipa = self.root / "Aether-Release-Unsigned.ipa"

    def runners(self, *, dependencies=("/usr/lib/libSystem.B.dylib",), minos="16.0"):
        def run(tool, args):
            self.assertIn(tool, ("otool", "vtool"))
            if tool == "otool":
                lines = [f"{args[-1]}:"]
                lines.extend(
                    f"\t{dependency} (compatibility version 1.0.0, current version 1.0.0)"
                    for dependency in dependencies
                )
                return "\n".join(lines) + "\n"
            return (
                "Load command 8\n"
                "      cmd LC_BUILD_VERSION\n"
                "  platform IOS\n"
                f"     minos {minos}\n"
                "       sdk 27.1\n"
            )

        return run

    def build_ipa(
        self,
        *,
        mode="sideload",
        info_overrides=None,
        extra=None,
        main_header=ARM64_HEADER,
    ):
        info = {
            "CFBundleIdentifier": BUNDLE_ID,
            "CFBundleExecutable": "Aether",
            "MinimumOSVersion": "16.0",
            "DTPlatformName": "iphoneos",
        }
        if mode == "full":
            info.update(
                {
                    "AetherImportAppGroup": f"group.{BUNDLE_ID}.game-import",
                    "AetherSaveCloudContainer": f"iCloud.{BUNDLE_ID}",
                }
            )
        info.update(info_overrides or {})
        members = {
            "Payload/Aether.app/Info.plist": plistlib.dumps(
                info, fmt=plistlib.FMT_XML
            ),
            "Payload/Aether.app/Aether": main_header + b"\0" * 64,
        }
        if mode == "full":
            prefix = "Payload/Aether.app/PlugIns/AetherGameImport.appex/"
            members[prefix + "Info.plist"] = plistlib.dumps(
                {
                    "CFBundleIdentifier": BUNDLE_ID + ".GameImport",
                    "CFBundleExecutable": "AetherGameImport",
                },
                fmt=plistlib.FMT_XML,
            )
            members[prefix + "AetherGameImport"] = ARM64_HEADER + b"\0" * 64
        members.update(extra or {})
        with zipfile.ZipFile(self.ipa, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, body in members.items():
                archive.writestr(name, body)

    def audit(self, **kwargs):
        return audit.audit_ipa(
            self.ipa,
            mode=kwargs.pop("mode", "sideload"),
            bundle_id=BUNDLE_ID,
            tool_runner=kwargs.pop("tool_runner", self.runners()),
            **kwargs,
        )

    def test_valid_sideload_package_has_arm64_and_no_extension(self):
        self.build_ipa()
        report = self.audit(mode="sideload")
        self.assertEqual(report.bundle_id, BUNDLE_ID)
        self.assertEqual(report.executable, "Aether")
        self.assertEqual(report.architectures, ("arm64",))
        self.assertEqual(report.minimum_ios, "16.0")
        self.assertEqual(report.embedded_binaries, 0)
        self.assertIsNone(report.extension_bundle_id)

    def test_valid_full_package_has_matching_game_import_extension(self):
        self.build_ipa(mode="full")
        report = self.audit(mode="full")
        self.assertEqual(report.extension_bundle_id, BUNDLE_ID + ".GameImport")

    def test_sideload_rejects_extension_and_restricted_info_keys(self):
        prefix = "Payload/Aether.app/PlugIns/AetherGameImport.appex/"
        self.build_ipa(
            info_overrides={
                "AetherImportAppGroup": f"group.{BUNDLE_ID}.game-import",
                "AetherSaveCloudContainer": f"iCloud.{BUNDLE_ID}",
            },
            extra={prefix + "Info.plist": plistlib.dumps({})},
        )
        with self.assertRaises(audit.AuditError) as caught:
            self.audit(mode="sideload")
        message = str(caught.exception)
        self.assertIn("unexpectedly embeds PlugIns/AetherGameImport.appex", message)
        self.assertIn("AetherImportAppGroup", message)
        self.assertIn("AetherSaveCloudContainer", message)

    def test_rejects_non_arm64_main_executable(self):
        self.build_ipa(main_header=X86_64_HEADER)
        with self.assertRaisesRegex(audit.AuditError, "architectures.*x86_64"):
            self.audit()

    def test_bundled_rpath_dependency_is_accepted(self):
        member = "Payload/Aether.app/Frameworks/Foo.framework/Foo"
        self.build_ipa(extra={member: ARM64_HEADER + b"\0" * 64})
        report = self.audit(
            tool_runner=self.runners(dependencies=("@rpath/Foo.framework/Foo",))
        )
        self.assertEqual(report.embedded_binaries, 1)
        self.assertEqual(report.dependencies, ("@rpath/Foo.framework/Foo",))

    def test_missing_bundled_dependency_is_rejected(self):
        self.build_ipa()
        with self.assertRaisesRegex(audit.AuditError, "unresolved dynamic dependency"):
            self.audit(
                tool_runner=self.runners(
                    dependencies=("@rpath/Missing.framework/Missing",)
                )
            )

    def test_non_arm64_embedded_binary_is_rejected(self):
        member = "Payload/Aether.app/Frameworks/Foo.framework/Foo"
        self.build_ipa(extra={member: X86_64_HEADER + b"\0" * 64})
        with self.assertRaisesRegex(audit.AuditError, "Foo.framework/Foo.*x86_64"):
            self.audit()

    def test_rejects_minimum_os_mismatch_in_plist_and_macho(self):
        self.build_ipa(info_overrides={"MinimumOSVersion": "15.0"})
        with self.assertRaises(audit.AuditError) as caught:
            self.audit(minimum_ios="16.0", tool_runner=self.runners(minos="15.0"))
        message = str(caught.exception)
        self.assertIn("MinimumOSVersion", message)
        self.assertIn("Mach-O minimum OS", message)

    def test_rejects_signed_main_application_marker(self):
        self.build_ipa(
            extra={"Payload/Aether.app/_CodeSignature/CodeSignature": b"signed"}
        )
        with self.assertRaisesRegex(audit.AuditError, "expected unsigned"):
            self.audit()

    def test_rejects_upstream_production_bundle_id(self):
        self.ipa.write_bytes(b"not a zip")
        with self.assertRaisesRegex(audit.AuditError, "valid ZIP"):
            self.audit()
        self.build_ipa()
        with self.assertRaisesRegex(audit.AuditError, "upstream production Bundle ID"):
            audit.audit_ipa(
                self.ipa,
                mode="sideload",
                bundle_id=audit.OFFICIAL_BUNDLE_ID,
                tool_runner=self.runners(),
            )

    def test_macho_parser_reads_thin_and_universal_architectures(self):
        self.assertEqual(audit.macho_architectures(ARM64_HEADER), ("arm64",))
        fat = (
            struct.pack(">II", 0xCAFEBABE, 2)
            + struct.pack(">IIIII", 0x0100000C, 0, 4096, 8, 0)
            + struct.pack(">IIIII", 0x01000007, 3, 8192, 8, 0)
        )
        self.assertEqual(audit.macho_architectures(fat), ("arm64", "x86_64"))
        with self.assertRaises(audit.AuditError):
            audit.macho_architectures(b"not-macho")


if __name__ == "__main__":
    unittest.main()
