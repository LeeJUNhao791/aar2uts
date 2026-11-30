"""Tests for pure-Python ELF32/ELF64 PT_LOAD 16 KB alignment checker."""

from __future__ import annotations

import io
import unittest
from zipfile import ZipFile

from aar2uts.elf_check import check_archive_native_libs, check_elf_bytes
from tests.fixtures_builder import build_elf_bytes


class ElfCheckTest(unittest.TestCase):
    def test_elf64_16k_pass_and_4k_fail(self) -> None:
        ok_16k = check_elf_bytes(
            build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[16384, 65536]),
            entry_name="jni/arm64-v8a/libdemo.so",
            expected_abi="arm64-v8a",
        )
        self.assertEqual(ok_16k["status"], "pass")
        self.assertEqual(ok_16k["elf_class"], 64)
        self.assertEqual(ok_16k["detected_abi"], "arm64-v8a")
        self.assertTrue(ok_16k["abi_match"])
        self.assertTrue(ok_16k["aligned_16k"])
        self.assertEqual(ok_16k["min_p_align"], 16384)

        bad_4k = check_elf_bytes(
            build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[16384, 4096]),
            entry_name="jni/arm64-v8a/libdemo.so",
            expected_abi="arm64-v8a",
        )
        self.assertEqual(bad_4k["status"], "fail")
        self.assertFalse(bad_4k["aligned_16k"])
        self.assertEqual(bad_4k["min_p_align"], 4096)

    def test_elf32_only_reports_no_64bit_native_libs_honestly(self) -> None:
        buf = io.BytesIO()
        with ZipFile(buf, "w") as zf:
            zf.writestr(
                "jni/armeabi-v7a/libdemo.so",
                build_elf_bytes(elf_class=32, e_machine=40, pt_load_aligns=[4096]),
            )
        with ZipFile(buf, "r") as zf:
            report = check_archive_native_libs(zf, zf.namelist())
        self.assertEqual(report["status"], "no_64bit_native_libs")
        self.assertEqual(report["elf64_count"], 0)
        self.assertEqual(report["elf32_count"], 1)
        self.assertEqual(report["failing_elf64_entries"], [])
        self.assertIn("No 64-bit native libraries found", report["summary"])

    def test_mixed_elf32_4k_and_elf64_16k_passes_while_elf64_4k_fails(self) -> None:
        buf_pass = io.BytesIO()
        with ZipFile(buf_pass, "w") as zf:
            zf.writestr(
                "jni/armeabi-v7a/libdemo.so",
                build_elf_bytes(elf_class=32, e_machine=40, pt_load_aligns=[4096]),
            )
            zf.writestr(
                "jni/arm64-v8a/libdemo.so",
                build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[16384]),
            )
        with ZipFile(buf_pass, "r") as zf:
            res_pass = check_archive_native_libs(zf, zf.namelist())
        self.assertEqual(res_pass["status"], "pass")
        self.assertEqual(res_pass["elf64_count"], 1)
        self.assertEqual(res_pass["elf32_count"], 1)

        buf_fail = io.BytesIO()
        with ZipFile(buf_fail, "w") as zf:
            zf.writestr(
                "jni/armeabi-v7a/libdemo.so",
                build_elf_bytes(elf_class=32, e_machine=40, pt_load_aligns=[4096]),
            )
            zf.writestr(
                "jni/x86_64/libdemo.so",
                build_elf_bytes(elf_class=64, e_machine=62, pt_load_aligns=[4096]),
            )
        with ZipFile(buf_fail, "r") as zf:
            res_fail = check_archive_native_libs(zf, zf.namelist())
        self.assertEqual(res_fail["status"], "fail")
        self.assertEqual(res_fail["failing_elf64_entries"], ["jni/x86_64/libdemo.so"])

    def test_invalid_elf_bytes_flagged(self) -> None:
        invalid = check_elf_bytes(b"not an elf", entry_name="jni/arm64-v8a/libbad.so")
        self.assertEqual(invalid["status"], "invalid_elf")
        self.assertFalse(invalid["aligned_16k"])

    def test_big_endian_abi_mismatch_and_zero_pt_load(self) -> None:
        be_16k = check_elf_bytes(
            build_elf_bytes(elf_class=64, e_machine=62, pt_load_aligns=[16384], little_endian=False),
            entry_name="jni/arm64-v8a/libmismatch.so",
            expected_abi="arm64-v8a",
        )
        self.assertEqual(be_16k["status"], "pass")
        self.assertEqual(be_16k["endianness"], "big")
        self.assertEqual(be_16k["detected_abi"], "x86_64")
        self.assertFalse(be_16k["abi_match"])

        no_load = check_elf_bytes(
            build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[], include_non_load_phdr=True),
            entry_name="jni/arm64-v8a/libempty.so",
        )
        self.assertEqual(no_load["status"], "fail")
        self.assertEqual(no_load["pt_load_count"], 0)


if __name__ == "__main__":
    unittest.main()
