"""Tests for pure-Python .class parser, descriptor mapping, and optional javap fallback."""

from __future__ import annotations

import shutil
import unittest
from unittest.mock import patch

from aar2uts.classfile import (
    ACC_ABSTRACT,
    ACC_INTERFACE,
    ACC_PUBLIC,
    ACC_STATIC,
    ACC_SYNTHETIC,
    ClassParseError,
    javap_available,
    jvm_type_to_uts,
    parse_class_bytes,
    parse_method_descriptor,
    run_javap_fallback,
)
from tests.fixtures_builder import build_class_bytes


class ClassFileTest(unittest.TestCase):
    def test_descriptor_mapping_to_uts_types(self) -> None:
        cases = [
            ("Ljava/lang/String;", "string"),
            ("C", "string"),
            ("Z", "boolean"),
            ("Ljava/lang/Boolean;", "boolean"),
            ("I", "number"),
            ("J", "number"),
            ("D", "number"),
            ("Ljava/lang/Integer;", "number"),
            ("V", "void"),
            ("[Ljava/lang/String;", "Array<string>"),
            ("[[I", "Array<Array<number>>"),
            ("Ljava/util/List;", "Array<any>"),
            ("Landroid/content/Context;", "any"),
        ]
        for desc, expected in cases:
            with self.subTest(desc=desc):
                self.assertEqual(jvm_type_to_uts(desc), expected)

        self.assertEqual(
            jvm_type_to_uts(
                "Lcom/example/ScanListener;",
                known_classes={"com.example.ScanListener"},
            ),
            "ScanListener",
        )

    def test_parses_method_descriptor_and_rejects_malformed(self) -> None:
        params, ret = parse_method_descriptor("(ILjava/lang/String;[Z)D")
        self.assertEqual(params, ["I", "Ljava/lang/String;", "[Z"])
        self.assertEqual(ret, "D")
        for bad in ("", "IV", "(V)V", "(Ljava/lang/String)V", "()Vtrailing"):
            with self.subTest(bad=bad):
                with self.assertRaises(ClassParseError):
                    parse_method_descriptor(bad)

    def test_parses_synthetic_interface_and_class_with_long_double_cp(self) -> None:
        listener_bytes = build_class_bytes(
            "com/example/sdk/ScanListener",
            access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
            methods=[
                {
                    "name": "onResult",
                    "descriptor": "(Ljava/lang/String;I)V",
                    "flags": ACC_PUBLIC | ACC_ABSTRACT,
                    "param_names": ["barcode", "quality"],
                }
            ],
        )
        parsed_iface = parse_class_bytes(listener_bytes)
        self.assertEqual(parsed_iface["kind"], "interface")
        self.assertTrue(parsed_iface["is_public"])
        self.assertTrue(parsed_iface["is_callback_candidate"])
        self.assertEqual(parsed_iface["methods"][0]["name"], "onResult")
        self.assertEqual(
            [p["name"] for p in parsed_iface["methods"][0]["params"]],
            ["barcode", "quality"],
        )
        self.assertEqual(
            [p["uts_type"] for p in parsed_iface["methods"][0]["params"]],
            ["string", "number"],
        )

        scanner_bytes = build_class_bytes(
            "com/example/sdk/ScannerClient",
            include_long_double_cp=True,
            methods=[
                {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
                {"name": "<clinit>", "descriptor": "()V", "flags": ACC_STATIC},
                {
                    "name": "start",
                    "descriptor": "(Lcom/example/sdk/ScanListener;)Z",
                    "flags": ACC_PUBLIC,
                },
                {
                    "name": "batchTags",
                    "descriptor": "([Ljava/lang/String;)I",
                    "flags": ACC_PUBLIC | ACC_STATIC,
                },
                {
                    "name": "privateHelper",
                    "descriptor": "()V",
                    "flags": 0x0002,  # ACC_PRIVATE
                },
                {
                    "name": "syntheticBridge",
                    "descriptor": "()V",
                    "flags": ACC_PUBLIC | ACC_SYNTHETIC,
                },
            ],
        )
        parsed_cls = parse_class_bytes(
            scanner_bytes,
            known_classes={"com.example.sdk.ScanListener", "com.example.sdk.ScannerClient"},
        )
        self.assertEqual(parsed_cls["kind"], "class")
        self.assertFalse(parsed_cls["is_callback_candidate"])
        self.assertEqual(len(parsed_cls["constructors"]), 1)
        self.assertEqual([m["name"] for m in parsed_cls["methods"]], ["start", "batchTags"])
        self.assertEqual(parsed_cls["methods"][0]["params"][0]["uts_type"], "ScanListener")
        self.assertEqual(parsed_cls["methods"][1]["params"][0]["uts_type"], "Array<string>")
        self.assertTrue(parsed_cls["methods"][1]["is_static"])

    def test_rejects_bad_magic_and_handles_absent_javap(self) -> None:
        with self.assertRaises(ClassParseError):
            parse_class_bytes(b"NOT_A_CLASS_FILE")
        with patch.object(shutil, "which", return_value=None):
            self.assertFalse(javap_available())
            self.assertIsNone(run_javap_fallback(b"\xca\xfe\xba\xbe"))

    def test_mocked_javap_fallback_parses_public_methods(self) -> None:
        import subprocess
        fake_stdout = (
            "public interface com.example.FallbackListener {\n"
            "  public abstract void onReady(java.lang.String);\n"
            "}\n"
        )
        fake_proc = subprocess.CompletedProcess(
            args=["javap"], returncode=0, stdout=fake_stdout, stderr=""
        )
        with patch.object(shutil, "which", return_value="/usr/bin/javap"):
            with patch("aar2uts.classfile.subprocess.run", return_value=fake_proc):
                parsed = run_javap_fallback(b"\xca\xfe\xba\xbe")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["parser_engine"], "javap_fallback")
        self.assertEqual(parsed["java_name"], "com.example.FallbackListener")
        self.assertTrue(parsed["is_callback_candidate"])
        self.assertEqual(parsed["methods"][0]["return_uts_type"], "void")
        self.assertEqual(parsed["methods"][0]["params"][0]["uts_type"], "string")


if __name__ == "__main__":
    unittest.main()
