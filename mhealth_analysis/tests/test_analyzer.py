import csv
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

from mhealth_analysis.analyzer import _component_review, analyze_archives, write_reports


ANDROID_NS = "http://schemas.android.com/apk/res/android"


class FakeAPK:
    def __init__(self, _path):
        self.manifest = ElementTree.fromstring(
            f"""
            <manifest xmlns:android="{ANDROID_NS}" package="org.example.health">
              <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33" />
              <uses-permission android:name="android.permission.CAMERA" />
              <uses-permission android:name="android.permission.READ_CONTACTS" />
              <application android:allowBackup="true" android:debuggable="true"
                           android:usesCleartextTraffic="true">
                <activity android:name=".PublicActivity" android:exported="true" />
                <receiver android:name=".LegacyReceiver">
                  <intent-filter><action android:name="org.example.ACTION" /></intent-filter>
                </receiver>
                <service android:name=".PrivateService" android:exported="false" />
              </application>
            </manifest>
            """
        )

    def get_android_manifest_xml(self):
        return self.manifest

    def get_androidversion_name(self):
        return "1.2"

    def get_androidversion_code(self):
        return "12"


class MHealthAnalyzerTests(unittest.TestCase):
    def _archive(self, path, members):
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in members.items():
                archive.writestr(name, content)

    def test_analyzes_manifest_flags_and_exported_components(self):
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "apps.zip"
            self._archive(archive_path, {"Healthcare_APKs/example.apk": b"not-executed"})

            with patch("mhealth_analysis.analyzer.APK", FakeAPK):
                report = analyze_archives([archive_path])

            self.assertEqual(report["summary"]["analyzed"], 1)
            app = report["apps"][0]
            self.assertEqual(app["package_name"], "org.example.health")
            self.assertEqual(
                app["sensitive_permissions"],
                {
                    "camera": ["android.permission.CAMERA"],
                    "contacts": ["android.permission.READ_CONTACTS"],
                },
            )
            self.assertEqual(
                app["review_flags"],
                [
                    "potentially_sensitive_permission_declared",
                    "component_access_needs_review",
                    "backup_allowed",
                    "debuggable_build_enabled",
                    "cleartext_traffic_allowed_by_manifest_or_platform_default",
                ],
            )
            self.assertEqual(
                app["manifest_settings"]["uses_cleartext_traffic_source"],
                "manifest",
            )
            self.assertEqual(
                app["manifest_settings"]["allow_backup_source"],
                "manifest",
            )
            self.assertEqual(
                app["component_review"][0]["issues"],
                ["exported_without_declared_permission"],
            )
            self.assertEqual(
                app["component_review"][1]["issues"],
                ["exported_attribute_missing_for_target_31_or_newer"],
            )
            self.assertIsNone(app["component_review"][1]["exported"])
            self.assertEqual(
                app["component_review"][1]["exported_source"],
                "missing_required_attribute",
            )

    def test_oversized_apk_is_reported_as_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "apps.zip"
            self._archive(archive_path, {"large.apk": b"0123456789"})

            report = analyze_archives([archive_path], max_apk_size=5)

            self.assertEqual(report["summary"]["skipped"], 1)
            self.assertEqual(report["summary"]["analyzed"], 0)
            self.assertIn("size limit", report["skipped_entries"][0]["reason"])

    def test_invalid_manifest_is_reported_and_other_entries_continue(self):
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "apps.zip"
            self._archive(
                archive_path,
                {"invalid.apk": b"bad", "valid.apk": b"also-not-executed"},
            )

            with patch(
                "mhealth_analysis.analyzer.APK",
                side_effect=[ValueError("bad manifest"), FakeAPK("unused")],
            ):
                report = analyze_archives([archive_path])

            self.assertEqual(report["summary"]["failed"], 1)
            self.assertEqual(report["summary"]["analyzed"], 1)
            self.assertEqual(report["apps"][0]["analysis_error"], "ValueError: bad manifest")

    def test_writes_json_and_csv_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "apps.zip"
            json_path = Path(directory) / "results.json"
            csv_path = Path(directory) / "results.csv"
            self._archive(archive_path, {"example.apk": b"not-executed"})
            with patch("mhealth_analysis.analyzer.APK", FakeAPK):
                report = analyze_archives([archive_path])

            write_reports(report, json_path, csv_path)

            self.assertIn('"analysis": "android_manifest_static_review"', json_path.read_text())
            with csv_path.open(encoding="utf-8", newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["package_name"], "org.example.health")

    def test_network_security_config_is_reported_for_follow_up(self):
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "apps.zip"
            self._archive(archive_path, {"example.apk": b"not-executed"})
            fake = FakeAPK("unused")
            application = fake.manifest.find("application")
            application.set(f"{{{ANDROID_NS}}}networkSecurityConfig", "@xml/network_config")

            with patch("mhealth_analysis.analyzer.APK", return_value=fake):
                report = analyze_archives([archive_path])

            app = report["apps"][0]
            self.assertIn("network_security_config_needs_review", app["review_flags"])
            self.assertNotIn(
                "cleartext_traffic_allowed_by_manifest_or_platform_default",
                app["review_flags"],
            )

    def test_legacy_component_export_defaults_are_accounted_for(self):
        manifest = ElementTree.fromstring(
            f"""
            <application xmlns:android="{ANDROID_NS}">
              <activity android:name=".ImplicitActivity">
                <intent-filter><action android:name="org.example.ACTION" /></intent-filter>
              </activity>
              <provider android:name=".LegacyProvider" />
            </application>
            """
        )

        counts, review = _component_review(manifest, target_sdk=16)

        self.assertEqual(counts["activity"], 1)
        self.assertEqual(counts["provider"], 1)
        self.assertEqual([entry["exported"] for entry in review], [True, True])
        self.assertTrue(
            all(
                "exported_without_declared_permission" in entry["issues"]
                for entry in review
            )
        )


if __name__ == "__main__":
    unittest.main()
