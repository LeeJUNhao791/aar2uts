"""Upgrade advisories bind every native entry to its actual bytes."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import warnings
from zipfile import ZipFile
from aar2uts.upgrade import audit_archive_upgrade, run_upgrade_to_dir
from aar2uts.errors import Aar2UtsError
from tests.fixtures_builder import build_aar_bytes, build_elf_bytes

ENTRY = "jni/arm64-v8a/libnative.so"


class PageGuardUpgrade(unittest.TestCase):
    def test_preexisting_failure_keeps_upgrade_exit_but_requires_supplier_rebuild(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[4096])
            old, new = root / "old.aar", root / "new.aar"
            raw = build_aar_bytes(manifest_bytes=b'<manifest package="test"/>', classes={}, native_libs={ENTRY: payload})
            old.write_bytes(raw)
            new.write_bytes(raw)
            report = run_upgrade_to_dir(old, new, root / "out")
            self.assertEqual(report["exit_code"], 0)
            advisory = report["pageguard"]
            lib = advisory["libraries"]["new"][0]
            self.assertEqual(lib["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(lib["archive_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(lib["source_kind"], "unknown")
            self.assertEqual(lib["remediation"], "supplier_upgrade")
            self.assertEqual(len(advisory["supplier_actions"]), 1)
            self.assertFalse(advisory["device_verified"])
            self.assertFalse(advisory["final_apk_verified"])
            self.assertIn("common-page-size=16384", advisory["guidance"])
            self.assertEqual(json.loads((root / "out/report.json").read_text())["pageguard"], advisory)
            self.assertEqual(len(list((root / "out").iterdir())), 6)
            self.assertEqual(old.read_bytes(), raw)
            self.assertEqual(new.read_bytes(), raw)

    def test_same_named_libraries_have_distinct_byte_hashes_and_no_coordinate_inference(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            values = []
            for name, align in (("old", 4096), ("new", 16384)):
                payload = build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[align])
                path = root / (name + ".aar")
                path.write_bytes(build_aar_bytes(manifest_bytes=b'<manifest package="test"/>', classes={}, native_libs={ENTRY: payload}))
                values.append(path)
            report = audit_archive_upgrade(*values)
            old, new = [report["pageguard"]["libraries"][side][0] for side in ("old", "new")]
            self.assertNotEqual(old["sha256"], new["sha256"])
            self.assertEqual(new["remediation"], "none")
            self.assertEqual(report["pageguard"]["supplier_actions"], [])
            self.assertNotIn("coordinate", new)
            self.assertEqual(report["dimensions"]["page_size_16kb"]["libraries"]["new"][0]["sha256"], new["sha256"])

    def test_invalid_elf_is_information_gap_and_never_advised_as_repairable_by_flags(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "invalid.aar"
            path.write_bytes(build_aar_bytes(manifest_bytes=b'<manifest package="test"/>', classes={}, native_libs={ENTRY: b"not ELF"}))
            report = audit_archive_upgrade(path, path)
            self.assertEqual(report["pageguard"]["libraries"]["new"][0]["remediation"], "needs_evidence")
            self.assertEqual(report["pageguard"]["supplier_actions"], [])

class AmbiguousArchiveInput(unittest.TestCase):
    def test_duplicate_native_members_are_rejected_before_hash_attribution(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "duplicate.aar"
            path.write_bytes(build_aar_bytes(manifest_bytes=b'<manifest package="test"/>', classes={}, native_libs={ENTRY: b"first"}))
            with warnings.catch_warnings(), ZipFile(path, "a") as archive:
                warnings.simplefilter("ignore", UserWarning)
                archive.writestr(ENTRY, b"different second bytes")
            with self.assertRaisesRegex(Aar2UtsError, "Duplicate ZIP"):
                audit_archive_upgrade(path, path)


if __name__ == "__main__":
    unittest.main()
