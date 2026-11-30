"""Tests for AndroidManifest.xml parsing (text XML and binary AXML fallbacks)."""

from __future__ import annotations

import unittest

from aar2uts.manifest import parse_android_manifest
from tests.fixtures_builder import build_axml_bytes


class ManifestParserTest(unittest.TestCase):
    def test_parses_text_xml_manifest_with_permissions_and_components(self) -> None:
        xml_text = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.synthetic.sdk">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission-sdk-23 android:name="android.permission.BLUETOOTH_SCAN" />
    <application>
        <service android:name=".ScanService" android:exported="false" android:permission="com.example.BIND_SCAN" />
        <receiver android:name="com.example.synthetic.sdk.BootReceiver" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED" />
            </intent-filter>
        </receiver>
    </application>
</manifest>
"""
        parsed = parse_android_manifest(xml_text.encode("utf-8"))
        self.assertTrue(parsed["present"])
        self.assertEqual(parsed["format"], "xml")
        self.assertEqual(parsed["package"], "com.example.synthetic.sdk")
        self.assertEqual(parsed["min_sdk_version"], 24)
        self.assertEqual(parsed["target_sdk_version"], 35)
        self.assertEqual(
            parsed["permissions"],
            ["android.permission.CAMERA", "android.permission.BLUETOOTH_SCAN"],
        )
        self.assertEqual(
            parsed["services"],
            [
                {
                    "name": "com.example.synthetic.sdk.ScanService",
                    "exported": False,
                    "permission": "com.example.BIND_SCAN",
                    "actions": [],
                }
            ],
        )
        self.assertEqual(
            parsed["receivers"],
            [
                {
                    "name": "com.example.synthetic.sdk.BootReceiver",
                    "exported": True,
                    "permission": None,
                    "actions": ["android.intent.action.BOOT_COMPLETED"],
                }
            ],
        )

    def test_parses_binary_axml_utf8_and_utf16(self) -> None:
        for utf8 in (True, False):
            with self.subTest(utf8=utf8):
                axml = build_axml_bytes(
                    package="com.example.axml",
                    min_sdk=26,
                    permissions=["android.permission.ACCESS_FINE_LOCATION"],
                    services=[".WorkerService"],
                    receivers=["com.example.axml.AlarmReceiver"],
                    utf8=utf8,
                )
                parsed = parse_android_manifest(axml)
                self.assertEqual(parsed["format"], "axml")
                self.assertEqual(parsed["package"], "com.example.axml")
                self.assertEqual(parsed["min_sdk_version"], 26)
                self.assertEqual(parsed["permissions"], ["android.permission.ACCESS_FINE_LOCATION"])
                self.assertEqual(parsed["services"][0]["name"], "com.example.axml.WorkerService")
                self.assertFalse(parsed["services"][0]["exported"])
                self.assertEqual(parsed["receivers"][0]["name"], "com.example.axml.AlarmReceiver")
                self.assertTrue(parsed["receivers"][0]["exported"])

    def test_graceful_fallback_on_truncated_axml_and_corrupt_xml(self) -> None:
        axml = build_axml_bytes(
            package="com.example.truncated",
            min_sdk=21,
            permissions=["android.permission.NFC"],
        )
        truncated = parse_android_manifest(axml[: len(axml) - 10])
        self.assertEqual(truncated["format"], "axml_fallback")
        self.assertIn("android.permission.NFC", truncated["permissions"])
        self.assertTrue(truncated["warnings"])

        bad_xml = parse_android_manifest(b"<manifest package='broken'>android.permission.CAMERA")
        self.assertEqual(bad_xml["format"], "xml_fallback")
        self.assertIn("android.permission.CAMERA", bad_xml["permissions"])
        self.assertTrue(bad_xml["warnings"])

        absent = parse_android_manifest(None)
        self.assertFalse(absent["present"])
        self.assertEqual(absent["format"], "absent")


if __name__ == "__main__":
    unittest.main()
