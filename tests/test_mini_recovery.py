"""Offline unit tests for test_mini_recovery."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "recovery"))

import build_echo_fastboot as fb
import build_initramfs as bi
import donor_ota
import package_release as pr


def _fake_elf(tag: bytes) -> bytes:
    return b"\x7fELF\x01\x01\x01\x00" + tag.ljust(56, b"\0")


class MiniRecoveryTests(unittest.TestCase):
    def test_build_initramfs_is_deterministic_and_normalizes_lf(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in bi.REQUIRED_ARM_BINARIES:
                (bin_dir / name).write_bytes(_fake_elf(name.encode()))
            (bin_dir / "busybox").write_bytes(_fake_elf(b"busybox"))
            out1 = root / "rd1.cpio.gz"
            out2 = root / "rd2.cpio.gz"
            m1 = bi.build_initramfs(bin_dir, out1)
            m2 = bi.build_initramfs(bin_dir, out2)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            self.assertEqual(m1["sha256"], m2["sha256"])

            raw = gzip.decompress(out1.read_bytes())
            entries = {name: raw[off:off + sz] for name, off, sz in fb.cpio_entries(raw)}
            self.assertIn("init", entries)
            self.assertNotIn(b"\r\n", entries["init"])
            self.assertIn("sbin/busybox", entries)
            self.assertIn("sbin/getprop", entries)
            self.assertIn("sbin/crumpet-mount.sh", entries)
            self.assertIn("sbin/crumpet-storage.sh", entries)
            for name in bi.REQUIRED_ARM_BINARIES:
                self.assertIn(f"sbin/{name}", entries)
                self.assertTrue(entries[f"sbin/{name}"].startswith(b"\x7fELF"))

    def test_package_release_is_oem_free_and_pins_helper_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in bi.REQUIRED_ARM_BINARIES:
                (bin_dir / name).write_bytes(_fake_elf(name.encode()))
            (bin_dir / "busybox").write_bytes(_fake_elf(b"busybox"))
            initramfs = root / "crumpet-initramfs.cpio.gz"
            manifest_path = root / "initramfs-manifest.json"
            manifest_data = bi.build_initramfs(bin_dir, initramfs)
            manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")
            dist = root / "dist"
            zip_path = pr.package_release(initramfs, dist, manifest_path=manifest_path)
            self.assertTrue(zip_path.is_file())
            self.assertTrue(zip_path.with_suffix(".zip.sha256").is_file())
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("assets/recovery/crumpet-initramfs.cpio.gz", names)
                self.assertIn("recovery-tools.json", names)
                self.assertIn("assets/rollback/tools.json", names)
                self.assertIn("Install-Echo.ps1", names)
                self.assertIn("install-echo.sh", names)
                self.assertIn("tools/doebrite_bootchain.py", names)
                self.assertIn("tools/doebrite_stage2.S", names)
                self.assertIn("tools/device_report.py", names)
                self.assertIn("assets/root-adb/busybox", names)
                self.assertIn("docs/DotBoard.jpeg", names)
                self.assertIn("NOTICE", names)
                self.assertIn("licenses/GPL-2.0.txt", names)
                self.assertIn("licenses/Apache-2.0.txt", names)
                self.assertIn("licenses/LGPL-2.1.txt", names)
                self.assertIn("licenses/adbd-NOTICE.txt", names)
                self.assertNotIn("crumpet-recovery.bin", names)
                self.assertEqual(zf.read("assets/root-adb/busybox"), _fake_elf(b"busybox"))
                root_adb_manifest = json.loads(zf.read("assets/root-adb/manifest.json"))
                self.assertEqual(
                    root_adb_manifest["busybox_sha256"],
                    hashlib.sha256(_fake_elf(b"busybox")).hexdigest(),
                )
                rec_tools = json.loads(zf.read("recovery-tools.json"))
                self.assertEqual(
                    rec_tools["crumpet-bootchain_sha256"],
                    hashlib.sha256(_fake_elf(b"crumpet-bootchain")).hexdigest(),
                )

    def test_extract_kernel_from_boot_strips_mtk_header_and_verifies_hash(self):
        fake_kernel = bytearray(0x120000)
        fake_kernel[0x24:0x28] = bytes.fromhex("18286f01")
        fake_kernel_bytes = bytes(fake_kernel)
        fake_sha = hashlib.sha256(fake_kernel_bytes).hexdigest()

        mtk_hdr = struct.pack("<II", 0x58881688, len(fake_kernel_bytes)) + b"KERNEL\0".ljust(0x1F8, b"\xff")
        boot = bytearray(0x800 + len(mtk_hdr) + len(fake_kernel_bytes))
        boot[:8] = b"ANDROID!"
        struct.pack_into("<I", boot, 8, len(mtk_hdr) + len(fake_kernel_bytes))
        struct.pack_into("<I", boot, 36, 0x800)
        boot[0x800:0x800 + len(mtk_hdr)] = mtk_hdr
        boot[0x800 + len(mtk_hdr):] = fake_kernel_bytes

        with patch.object(donor_ota, "KERNEL_SIZE", len(fake_kernel_bytes)), \
                patch.object(donor_ota, "KERNEL_SHA", fake_sha):
            extracted = donor_ota.extract_kernel_from_boot(bytes(boot))
            self.assertEqual(extracted, fake_kernel_bytes)
            tampered = bytearray(boot)
            tampered[-1] ^= 1
            with self.assertRaises(ValueError):
                donor_ota.extract_kernel_from_boot(bytes(tampered))

    def test_fastboot_builder_supports_ns6548_kernel_geometry(self):
        strings = b"bootargs\0"
        prop = struct.pack(">III", 3, 5, 0) + b"init\0\0\0\0"
        struct_blk = (
            struct.pack(">I", 1) + b"\0\0\0\0"
            + struct.pack(">I", 1) + b"chosen\0\0"
            + prop
            + struct.pack(">II", 2, 2)
            + struct.pack(">I", 9)
        )
        hdr_size = 40
        off_struct = hdr_size
        off_strings = off_struct + len(struct_blk)
        totalsize = off_strings + len(strings)
        fdt = (
            struct.pack(">IIIIIIIIII", 0xD00DFEED, totalsize, off_struct, off_strings, hdr_size, 17, 16, 0, len(strings), len(struct_blk))
            + struct_blk + strings
        )
        ns6548_len = donor_ota.KERNEL_SIZE
        kernel = bytearray(ns6548_len)
        kernel[0x24:0x28] = bytes.fromhex("18286f01")
        ramdisk = fb.minimal_ramdisk()

        bundle, manifest = fb.build(bytes(kernel), fdt, ramdisk, "b", stage="minimal")
        self.assertEqual(manifest["kernel_actual"], hex(ns6548_len))
        self.assertEqual(manifest["kernel_size"], hex(ns6548_len + 0x200))
        self.assertLess(int(manifest["dummy_ramdisk_offset"], 16) + int(manifest["dummy_ramdisk_size"], 16), fb.STAGE_OFF)
        self.assertEqual(bundle[:8], b"ANDROID!")

    def test_active_slot_script_retries_transient_bcb_failure_and_keeps_stderr_clean(self):
        git_sh = Path(r"C:\Program Files\Git\bin\sh.exe")
        sh = shutil.which("sh") or (str(git_sh) if git_sh.is_file() else None)
        if not sh:
            self.skipTest("POSIX sh unavailable")
        script = REPO / "recovery/initramfs/sbin/crumpet-active-slot.sh"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sbin = root / "sbin"
            sbin.mkdir()
            (sbin / "sleep").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
            (sbin / "sleep").chmod(0o755)
            mtd = sbin / "crumpet-mtd"
            mtd.write_text(
                "#!/bin/sh\n"
                "n=$(cat ./count 2>/dev/null || echo 0)\n"
                "n=$((n + 1))\n"
                "printf '%s' \"$n\" > ./count\n"
                "if [ \"$n\" -le \"$FAIL_COUNT\" ]; then echo \"mtdtool: busy ($n)\" >&2; exit 1; fi\n"
                "echo 'record_block=3 slot_a=8f slot_b=8e'\n",
                encoding="utf-8", newline="\n",
            )
            mtd.chmod(0o755)
            base_env = {**os.environ, "CRUMPET_STORAGE_ROOT": "."}
            # 1. Transient failure on first 2 calls -> retries silently and resolves slot 'a'.
            r_ok = subprocess.run(
                [sh, str(script)], cwd=td, env={**base_env, "FAIL_COUNT": "2"},
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(r_ok.stdout.strip(), "a")
            self.assertEqual(r_ok.stderr, "")
            # 2. Persistent failure on all 5 calls -> exits 1 and surfaces final stderr.
            (root / "count").unlink()
            r_fail = subprocess.run(
                [sh, str(script)], cwd=td, env={**base_env, "FAIL_COUNT": "9"},
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(r_fail.returncode, 0)
            self.assertIn("mtdtool: busy (5)", r_fail.stderr)


if __name__ == "__main__":
    unittest.main()
