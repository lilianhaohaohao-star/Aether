import importlib.util
from pathlib import Path
import plistlib
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github/scripts/ios_public_packaging.py"
SPEC = importlib.util.spec_from_file_location("ios_public_packaging", SCRIPT)
assert SPEC and SPEC.loader
packaging = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(packaging)


class IOSPublicPackagingTests(unittest.TestCase):
    def test_bundle_id_validation_accepts_fork_reverse_dns_identifier(self):
        self.assertEqual(
            packaging.validate_bundle_id("io.github.alice.aether"),
            "io.github.alice.aether",
        )

    def test_bundle_id_validation_rejects_official_and_ambiguous_values(self):
        invalid = (
            "com.liuyu.aether.aether",
            "Com.Example.Aether",
            "single",
            "com.example.aether.GameImport",
            "com..example.aether",
            "com.example_bad.aether",
        )
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(packaging.PackagingError):
                    packaging.validate_bundle_id(value)

    def test_rewrites_all_build_configs_and_clears_upstream_team(self):
        project = """
		DE01 /* Debug */ = {
			buildSettings = {
				DEVELOPMENT_TEAM = 3JL7FE9XQT;
				PRODUCT_BUNDLE_IDENTIFIER = com.liuyu.aether.aether;
			};
		};
		DE02 /* Release */ = {
			buildSettings = {
				DEVELOPMENT_TEAM = "3JL7FE9XQT";
				PRODUCT_BUNDLE_IDENTIFIER = "com.liuyu.aether.aether";
			};
		};
"""
        rewritten, count, previous = packaging.rewrite_project_text(
            project, "io.github.alice.aether"
        )
        self.assertEqual(previous, "com.liuyu.aether.aether")
        self.assertEqual(count, 2)
        self.assertNotIn("com.liuyu.aether.aether", rewritten)
        self.assertNotIn("3JL7FE9XQT", rewritten)
        self.assertEqual(rewritten.count('"io.github.alice.aether"'), 2)
        self.assertEqual(rewritten.count('DEVELOPMENT_TEAM = "";'), 2)

    def test_rewrite_is_idempotent_after_first_pass(self):
        project = "PRODUCT_BUNDLE_IDENTIFIER = com.liuyu.aether.aether;\n"
        first, _, _ = packaging.rewrite_project_text(project, "io.github.alice.aether")
        second, count, previous = packaging.rewrite_project_text(
            first, "io.github.alice.aether"
        )
        self.assertEqual(second, first)
        self.assertEqual(count, 1)
        self.assertEqual(previous, "io.github.alice.aether")

    def test_rejects_missing_or_conflicting_generated_settings(self):
        with self.assertRaisesRegex(packaging.PackagingError, "found \\[\\]"):
            packaging.rewrite_project_text("", "io.github.alice.aether")
        conflicting = (
            "PRODUCT_BUNDLE_IDENTIFIER = com.liuyu.aether.aether;\n"
            "PRODUCT_BUNDLE_IDENTIFIER = com.example.other;\n"
        )
        with self.assertRaisesRegex(packaging.PackagingError, "Expected one"):
            packaging.rewrite_project_text(conflicting, "io.github.alice.aether")

    def test_rewrites_literal_info_plist_identifier_but_preserves_build_setting(self):
        with tempfile.TemporaryDirectory(prefix="aether-public-plist-") as temporary:
            plist = Path(temporary) / "Aether-Info.plist"
            plist.write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "com.liuyu.aether.aether",
                        "CFBundleName": "Aether",
                    },
                    fmt=plistlib.FMT_XML,
                )
            )
            self.assertTrue(packaging.rewrite_info_plist(plist, "io.github.alice.aether"))
            data = plistlib.loads(plist.read_bytes())
            self.assertEqual(data["CFBundleIdentifier"], "io.github.alice.aether")
            self.assertEqual(data["CFBundleName"], "Aether")

            plist.write_bytes(
                plistlib.dumps(
                    {"CFBundleIdentifier": "$(PRODUCT_BUNDLE_IDENTIFIER)"},
                    fmt=plistlib.FMT_XML,
                )
            )
            self.assertFalse(packaging.rewrite_info_plist(plist, "io.github.alice.aether"))
            self.assertEqual(
                plistlib.loads(plist.read_bytes())["CFBundleIdentifier"],
                "$(PRODUCT_BUNDLE_IDENTIFIER)",
            )

    def test_ios_build_hook_rewrites_before_staging_and_can_omit_game_import(self):
        script = (REPO / "scripts/build_ios.sh").read_text(encoding="utf-8")
        self.assertIn("AETHER_IOS_PUBLIC_BUNDLE_ID", script)
        self.assertIn("AETHER_IOS_SIDELOAD_COMPAT", script)
        rewrite = script.index(".github/scripts/ios_public_packaging.py")
        stage_import = script.index("tools/stage_ios_game_import.py")
        self.assertLess(rewrite, stage_import)
        self.assertIn('if [[ "$SIDELOAD_COMPAT" == "1" ]]; then', script)
        self.assertIn("omitting GameImport extension and restricted entitlements", script)

    def test_public_workflow_checks_out_repository_before_running_repo_scripts(self):
        workflow = (REPO / ".github/workflows/build-ios-public.yml").read_text(
            encoding="utf-8"
        )
        checkout = workflow.index("- name: Checkout Repository")
        validation = workflow.index("- name: Validate public packaging inputs")
        self.assertLess(checkout, validation)


if __name__ == "__main__":
    unittest.main()
