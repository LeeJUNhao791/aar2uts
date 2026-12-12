"""Absolute plugin audit tests. Every AAR/ELF fixture is synthetic."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from aar2uts.audit16k import audit_plugin_16k
from aar2uts.upgrade import audit_archive_upgrade
from tests.fixtures_builder import build_aar_bytes, build_elf_bytes, build_jar_bytes


def aar(align=16384, *, abi="arm64-v8a", payload=None):
    return build_aar_bytes(
        manifest_bytes=b'<manifest package="example.synthetic"/>',
        native_libs={} if align is None else {
            f"jni/{abi}/libvendor.so": payload if payload is not None else build_elf_bytes(
                elf_class=64, e_machine=183, pt_load_aligns=[align])},
    )


class PluginAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aar2uts-audit-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.plugin = self.root / "plugin"
        self.libs = self.plugin / "utssdk/app-android/libs"
        self.libs.mkdir(parents=True)
        (self.plugin / "package.json").write_text('{"id":"synthetic-plugin"}', encoding="utf-8")
        self.config([])

    def config(self, dependencies):
        (self.libs.parent / "config.json").write_text(
            json.dumps({"dependencies": dependencies}), encoding="utf-8")

    def manifest(self, records):
        path = self.root / "resolved-aars.json"
        path.write_text(json.dumps({"consumer_configuration": ":app:debugRuntimeClasspath",
                                    "artifacts": records}), encoding="utf-8")
        return path

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", "-m", "aar2uts", "audit-16k",
                               str(self.plugin), "--json", *map(str, args)],
                              capture_output=True, text=True)

    def test_absolute_failure_is_not_relative_upgrade_success(self):
        path = self.libs / "old4k.aar"
        path.write_bytes(aar(4096))
        self.assertEqual(audit_archive_upgrade(path, path)["exit_code"], 0)
        report = audit_plugin_16k(self.plugin)
        self.assertEqual((report["status"], report["exit_code"]), ("fail", 1))
        archive = report["archives"][0]
        self.assertEqual(archive["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        library = archive["libraries"][0]
        self.assertEqual(library["status"], "fail")
        self.assertEqual(library["elf"]["min_p_align"], 4096)
        self.assertEqual(report["supplier_actions"][0]["native_sha256"], library["sha256"])
        self.assertFalse(report["supplier_actions"][0]["issue_created"])

    def test_local_scope_unknown_vendor_and_no_native_is_separate(self):
        path = self.libs / "looks-like-vendor-1.2.aar"
        path.write_bytes(aar())
        report = audit_plugin_16k(self.plugin)
        self.assertEqual((report["status"], report["exit_code"]), ("pass", 0))
        self.assertEqual(report["scope"], "local_bundled_aars")
        self.assertEqual(report["archives"][0]["origin"]["source_kind"], "unknown")
        self.assertEqual(report["archives"][0]["bundle"]["plugin_id"], "synthetic-plugin")
        self.assertFalse(report["boundaries"]["dependency_graph_verified"])
        self.assertFalse(report["boundaries"]["final_apk_verified"])
        self.assertFalse(report["boundaries"]["relro_verified"])
        path.write_bytes(aar(None))
        no_native = audit_plugin_16k(self.plugin)
        self.assertEqual((no_native["status"], no_native["exit_code"]), ("unable", 2))
        self.assertEqual(no_native["applicability"], "not_applicable")
        self.assertEqual(no_native["coverage"], "no_native")

    def test_congruence_power_of_two_and_32bit_applicability(self):
        path = self.libs / "sdk.aar"
        for align, offset, status in ((16384, 4096, "fail"), (24576, 0, "fail"), (32768, 0, "pass")):
            with self.subTest(align=align, offset=offset):
                path.write_bytes(aar(payload=build_elf_bytes(
                    elf_class=64, e_machine=183, pt_load_aligns=[align], p_offset=offset)))
                report = audit_plugin_16k(self.plugin)
                self.assertEqual(report["status"], status)
        path.write_bytes(aar(abi="armeabi-v7a", payload=build_elf_bytes(
            elf_class=32, e_machine=40, pt_load_aligns=[4096])))
        report = audit_plugin_16k(self.plugin)
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["applicability"], "not_applicable")
        self.assertEqual(report["archives"][0]["libraries"][0]["status"], "not_applicable")

    def test_declared_coordinates_need_resolved_bytes_and_exact_versions(self):
        (self.libs / "sdk-2.aar").write_bytes(aar())
        self.config(["vendor:sdk:2"])
        missing = audit_plugin_16k(self.plugin)
        self.assertEqual((missing["status"], missing["exit_code"]), ("unable", 2))
        self.assertEqual(missing["dependency_coverage"], "partial")
        manifest = self.manifest([{"coordinate": "vendor:sdk:2", "path": "missing.aar"}])
        self.assertEqual(audit_plugin_16k(self.plugin, aar_manifest=manifest)["exit_code"], 2)
        manifest = self.manifest([{"coordinate": "vendor:sdk:1", "path": str(self.libs / "sdk-2.aar")}])
        self.assertEqual(audit_plugin_16k(self.plugin, aar_manifest=manifest)["exit_code"], 2)
        manifest = self.manifest([{"coordinate": "vendor:sdk:2", "path": str(self.libs / "sdk-2.aar")}])
        report = audit_plugin_16k(self.plugin, aar_manifest=manifest)
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["archives"][0]["origin"]["coordinate"], "vendor:sdk:2")
        self.assertEqual(report["evidence"]["aar_manifest"]["sha256"],
                         hashlib.sha256(manifest.read_bytes()).hexdigest())

    def test_distinct_vendor_basename_hashes_and_all_archive_entries_are_retained(self):
        records = []
        for vendor, align in (("one", 16384), ("two", 4096)):
            path = self.root / vendor / "sdk.aar"
            path.parent.mkdir()
            path.write_bytes(aar(align))
            records.append({"coordinate": f"{vendor}:sdk:1", "path": f"{vendor}/sdk.aar"})
        report = audit_plugin_16k(self.plugin, aar_manifest=self.manifest(records))
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(len(report["archives"]), 2)
        self.assertEqual(len({a["sha256"] for a in report["archives"]}), 2)
        self.assertEqual({a["origin"]["coordinate"] for a in report["archives"]}, {"one:sdk:1", "two:sdk:1"})
        native = build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[16384])
        (self.libs / "both.aar").write_bytes(build_aar_bytes(
            manifest_bytes=b"<manifest/>", native_libs={
                "jni/arm64-v8a/libsame.so": native, "lib/arm64-v8a/libsame.so": native}))
        self.assertEqual(len(audit_plugin_16k(self.plugin)["archives"][0]["libraries"]), 2)

    def test_invalid_abi_zip_manifest_and_elf_are_unable_not_clean(self):
        path = self.libs / "invalid.aar"
        bad_inputs = [
            b"not a zip",
            build_jar_bytes({"x": b"no Android manifest"}),
            build_jar_bytes({"AndroidManifest.xml": b"<manifest/>", "../escape": b"x"}),
            build_aar_bytes(manifest_bytes=b"<manifest"),
            aar(payload=b"not ELF"),
            aar(abi="x86_64"),  # AArch64 bytes in x86_64 path
            aar(abi="unsupported"),
            aar(payload=build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[])),
            build_aar_bytes(manifest_bytes=b"<manifest/>", extra_entries={"liboutside.so": b"x"}),
        ]
        for raw in bad_inputs:
            with self.subTest(raw=hashlib.sha256(raw).hexdigest()):
                path.write_bytes(raw)
                report = audit_plugin_16k(self.plugin)
                self.assertEqual((report["status"], report["exit_code"]), ("unable", 2))
                self.assertTrue(report["errors"])
        path.write_bytes(aar(4096))
        self.config(["missing:sdk:1"])
        report = audit_plugin_16k(self.plugin)
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["supplier_actions"][0]["action"], "request_16kb_rebuilt_aar")
        report = audit_plugin_16k(self.plugin, aar_manifest=self.root / "absent-manifest.json")
        self.assertEqual(report["exit_code"], 2)
        self.assertTrue(report["supplier_actions"])

    def test_manifest_path_traversal_conflicts_and_unbound_uts_claim(self):
        (self.libs / "sdk.aar").write_bytes(aar())
        for records in ([{"coordinate": "a:sdk:1", "path": "../sdk.aar"}],
                        [{"coordinate": "a:sdk:1", "path": str(self.libs / "sdk.aar")},
                         {"coordinate": "b:sdk:1", "path": str(self.libs / "sdk.aar")}],
                        [{"uts_module": str(self.plugin), "path": str(self.root / "sdk.aar")} ]):
            with self.subTest(records=records):
                report = audit_plugin_16k(self.plugin, aar_manifest=self.manifest(records))
                self.assertEqual(report["exit_code"], 2)

    def test_json_nesting_limit_is_structured_unable_at_every_json_entry(self):
        alias = self.root / "path-alias"
        alias.mkdir()
        self.plugin = alias / ".." / "plugin"
        self.assertEqual(self.plugin.resolve(), (self.root / "plugin").resolve())
        self.assertNotEqual(str(self.plugin), str(self.plugin.resolve()))
        (self.libs / "sdk.aar").write_bytes(aar())
        module = self.root / "resolved-module"
        module_libs = module / "utssdk/app-android/libs"
        module_libs.mkdir(parents=True)
        (module_libs / "sdk.aar").write_bytes(aar())
        module_package = module / "package.json"
        module_package.write_text('{"id":"resolved-module"}', encoding="utf-8")
        manifest = self.manifest([{"uts_module": str(module), "path": str(module_libs / "sdk.aar")}])
        deep = "[" * 1100 + "0" + "]" * 1100
        for label, path, options in (
            ("package", self.plugin / "package.json", ()),
            ("config", self.libs.parent / "config.json", ()),
            ("manifest", manifest, ("--aar-manifest", manifest)),
            ("resolved-module-package", module_package, ("--aar-manifest", manifest)),
        ):
            with self.subTest(label=label):
                original = path.read_bytes()
                path.write_text(original.decode("utf-8").rstrip()[:-1] + ',"extra":' + deep + "}", encoding="utf-8")
                try:
                    before = {p: hashlib.sha256(p.read_bytes()).hexdigest()
                              for p in self.root.rglob("*") if p.is_file()}
                    proc = self.cli(*options)
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertEqual(proc.stderr, "")
                    report = json.loads(proc.stdout)
                    self.assertEqual(report["status"], "unable")
                    self.assertTrue(any("nesting limit" in item["message"] for item in report["errors"]))
                    self.assertTrue(any(str(path.resolve()) in item["message"] for item in report["errors"]))
                    self.assertEqual(before, {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before})
                finally:
                    path.write_bytes(original)
        self.assertEqual(self.cli().returncode, 0)
        self.assertEqual(self.cli("--aar-manifest", manifest).returncode, 0)

    def test_cli_report_exits_evidence_and_readonly_input(self):
        path = self.libs / "sdk.aar"
        for align, status, expected in ((16384, "pass", 0), (4096, "fail", 1),
                                        (None, "unable", 2)):
            path.write_bytes(aar(align))
            before = {p.relative_to(self.plugin).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in self.plugin.rglob("*") if p.is_file()}
            out = self.root / f"evidence-{expected}"
            proc = self.cli("--out", out)
            self.assertEqual(proc.returncode, expected, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], status)
            self.assertEqual(report, json.loads((out / "report.json").read_text(encoding="utf-8")))
            self.assertEqual(before, {p.relative_to(self.plugin).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                      for p in self.plugin.rglob("*") if p.is_file()})
            self.assertEqual(self.cli("--out", out).returncode, 2)
        self.config(["required:missing:1"])
        proc = self.cli()
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["status"], "unable")
        self.assertEqual(self.cli("--out", self.plugin / "new-report").returncode, 2)
        self.assertFalse((self.plugin / "new-report").exists())


if __name__ == "__main__":
    unittest.main()
