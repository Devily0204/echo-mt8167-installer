"""Offline unit tests for test_root_adb."""
from __future__ import annotations

import gzip
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import build_echo_fastboot as boot_util
import patch_fireos_root_adb as root_adb
import sepolicy_patch


def _pack_ebitmap(bits: set[int]) -> bytes:
    if not bits:
        return struct.pack("<3I", 64, 0, 0)
    high = ((max(bits) // 64) + 1) * 64
    chunks = {}
    for b in bits:
        sb = (b // 64) * 64
        chunks[sb] = chunks.get(sb, 0) | (1 << (b - sb))
    out = bytearray(struct.pack("<3I", 64, high, len(chunks)))
    for sb in sorted(chunks):
        out += struct.pack("<IQ", sb, chunks[sb])
    return bytes(out)


def _pack_context(user: int, role: int, typ: int) -> bytes:
    return struct.pack("<3I", user, role, typ) + struct.pack("<2I", 1, 1) + _pack_ebitmap(set())


def _make_synthetic_sepolicy(*, su_permissive: bool = True, existing_avtab: bool = True, include_ramfs: bool = False) -> bytes:
    out = bytearray()
    out += struct.pack("<2I", sepolicy_patch.SELINUX_MAGIC, 8) + b"SE Linux"
    out += struct.pack("<4I", 30, 1, 8, 7)
    out += _pack_ebitmap(set())
    out += _pack_ebitmap({2} if su_permissive else set())

    out += struct.pack("<2I", 0, 0)
    out += struct.pack("<2I", 1, 1)
    out += struct.pack("<6I", 7, 0, 1, 1, 1, 0) + b"process"
    out += struct.pack("<2I", 10, 3) + b"transition"
    out += struct.pack("<5I", 0, 0, 0, 0, 0)
    out += struct.pack("<2I", 0, 0)
    out += struct.pack("<2I", 2, 2)
    out += struct.pack("<4I", 4, 1, 1, 0) + b"init"
    out += struct.pack("<4I", 2, 2, 1, 0) + b"su"
    for _ in range(4):
        out += struct.pack("<2I", 0, 0)

    if existing_avtab:
        out += struct.pack("<I", 1)
        out += struct.pack("<HHHHI", 1, 2, 1, sepolicy_patch.AVTAB_ALLOWED, 0x10)
    else:
        out += struct.pack("<I", 0)

    out += struct.pack("<4I", 0, 0, 0, 0)
    out += struct.pack("<7I", 0, 0, 0, 0, 0, 0, 0)

    genfs_entries = [("proc", 1), ("rootfs", 2)]
    if include_ramfs:
        genfs_entries.insert(1, ("ramfs", 2))
    out += struct.pack("<I", len(genfs_entries))
    for fs, typ in genfs_entries:
        fb = fs.encode("ascii")
        out += struct.pack("<I", len(fb)) + fb + struct.pack("<I", 1)
        out += struct.pack("<I", 1) + b"/" + struct.pack("<I", 0) + _pack_context(1, 1, typ)

    out += b"\x00" * 16
    return bytes(out)


def _extract_ramdisk(image: bytes) -> bytes:
    ks, _, rs, _, _, _, _, page = struct.unpack_from("<8I", image, 8)
    align = lambda n: ((n + page - 1) // page) * page
    off = page + align(ks)
    return image[off:off + rs]


def _make_synthetic_boot(
    kernel_body: bytes,
    *,
    dt_size: int = 0,
    second_size: int = 0,
    kernel_addr: int = 0x40008000,
    ramdisk_addr: int = 0x44000000,
    tags_addr: int = 0x4E000000,
    mtk_payload_size: int | None = None,
    stamp_zimage_magic: bool = True,
    stamp_zimage_bounds: bool = True,
) -> bytes:
    page = 2048
    kbody = bytearray(kernel_body)
    if stamp_zimage_magic and len(kbody) >= 0x30:
        struct.pack_into("<I", kbody, 0x24, 0x016F2818)
        if stamp_zimage_bounds:
            struct.pack_into("<2I", kbody, 0x28, 0, len(kbody))
    mtk = bytearray(512)
    struct.pack_into("<2I", mtk, 0, 0x58881688, len(kbody) if mtk_payload_size is None else mtk_payload_size)
    mtk[8:14] = b"KERNEL"
    ksec = bytes(mtk) + bytes(kbody)
    ramdisk = gzip.compress(boot_util.newc_record("TRAILER!!!", b"", 0), mtime=0)
    align = lambda n: ((n + page - 1) // page) * page
    hdr = bytearray(page)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into(
        "<10I", hdr, 8,
        len(ksec), kernel_addr, len(ramdisk), ramdisk_addr,
        second_size, 0, tags_addr, page, dt_size, 0,
    )
    img = hdr + ksec.ljust(align(len(ksec)), b"\0") + ramdisk.ljust(align(len(ramdisk)), b"\0")
    img[576:608] = boot_util.android_id(img) + bytes(12)
    return bytes(img)


class TestSepolicyPatch(unittest.TestCase):
    def test_patches_existing_avtab_and_inserts_ramfs_sorted(self):
        raw = _make_synthetic_sepolicy(existing_avtab=True)
        patched = sepolicy_patch.patch_sepolicy(raw)
        self.assertGreater(len(patched), len(raw))
        with self.assertRaisesRegex(ValueError, "already defines genfscon ramfs"):
            sepolicy_patch.patch_sepolicy(patched)

    def test_inserts_new_avtab_entry_when_missing(self):
        raw = _make_synthetic_sepolicy(existing_avtab=False)
        patched = sepolicy_patch.patch_sepolicy(raw)
        self.assertGreater(len(patched), len(raw) + 12)

    def test_rejects_non_permissive_su(self):
        raw = _make_synthetic_sepolicy(su_permissive=False)
        with self.assertRaisesRegex(ValueError, "su domain is not permissive"):
            sepolicy_patch.patch_sepolicy(raw)

    def test_ota_only_sepolicy_skips_su_transition_and_avtab(self):
        raw = _make_synthetic_sepolicy(su_permissive=False, existing_avtab=False)
        patched = sepolicy_patch.patch_sepolicy(raw, allow_su_transition=False)
        self.assertGreater(len(patched), len(raw))
        # Inserts genfscon ramfs / without adding an avtab entry or requiring permissive su.
        with self.assertRaisesRegex(ValueError, "already defines genfscon ramfs"):
            sepolicy_patch.patch_sepolicy(patched, allow_su_transition=False)
        # Comparing size against allow_su_transition=True (on a permissive policy without avtab):
        raw_perm = _make_synthetic_sepolicy(su_permissive=True, existing_avtab=False)
        patched_root = sepolicy_patch.patch_sepolicy(raw_perm, allow_su_transition=True)
        patched_ota = sepolicy_patch.patch_sepolicy(raw_perm, allow_su_transition=False)
        self.assertEqual(len(patched_root) - len(patched_ota), 12)


class TestOtaBlocker(unittest.TestCase):
    def test_disable_otad_in_rc_comments_only_otad_service(self):
        sample = (
            b"service ace_tokend /system/bin/ace_tokend\n"
            b"    class core\n"
            b"\n"
            b"service otad /system/bin/otad\n"
            b"    class main\n"
            b"    user ace_otad\n"
            b"    group ace_otad system misc cache\n"
            b"    seclabel u:r:otad:s0\n"
            b"\n"
            b"# Keep rollback untouched\n"
            b"service rollback /system/bin/rollback\n"
            b"    class main\n"
            b"    oneshot\n"
        )
        patched = root_adb.disable_otad_in_rc(sample)
        self.assertIsNotNone(patched)
        assert patched is not None
        self.assertIn(b"# [ota-blocker] service otad /system/bin/otad\n", patched)
        self.assertIn(b"# [ota-blocker]     class main\n", patched)
        self.assertIn(b"# [ota-blocker]     seclabel u:r:otad:s0\n", patched)
        self.assertIn(b"service ace_tokend /system/bin/ace_tokend\n    class core\n", patched)
        self.assertIn(b"# Keep rollback untouched\nservice rollback /system/bin/rollback\n    class main\n", patched)
        # Already disabled -> returns None (idempotent detection)
        self.assertIsNone(root_adb.disable_otad_in_rc(patched))

    def test_disable_otad_in_rc_returns_none_when_absent(self):
        sample = b"service update_verifier /system/bin/update_verifier\n    class main\n"
        self.assertIsNone(root_adb.disable_otad_in_rc(sample))

    def test_disable_otad_in_rc_respects_indented_section_boundaries(self):
        sample = (
            b"service otad /system/bin/otad\n"
            b"    class main\n"
            b"    service rollback /system/bin/rollback\n"
            b"        class main\n"
            b"    on boot\n"
            b"        start rollback\n"
            b"    import /init.extra.rc\n"
        )
        patched = root_adb.disable_otad_in_rc(sample)
        self.assertIsNotNone(patched)
        assert patched is not None
        self.assertIn(b"# [ota-blocker] service otad /system/bin/otad\n", patched)
        self.assertIn(b"# [ota-blocker]     class main\n", patched)
        self.assertIn(b"    service rollback /system/bin/rollback\n        class main\n", patched)
        self.assertIn(b"    on boot\n        start rollback\n", patched)
        self.assertIn(b"    import /init.extra.rc\n", patched)


class TestRootAdbBuilder(unittest.TestCase):
    def setUp(self):
        self.fake_pub = ("QAAA" + "A" * 696 + " user@host\n").encode("ascii")

    def test_real_assets_integrity(self):
        assets_dir = ROOT / "assets/root-adb"
        manifest = json.loads((assets_dir / "manifest.json").read_text(encoding="utf-8"))
        shim = (assets_dir / "slot-entry.bin").read_bytes()
        self.assertEqual(len(shim), 1266)
        self.assertEqual(root_adb.sha(shim), manifest["slot_entry_sha256"])
        self.assertGreaterEqual(len(manifest["adbd_patches"]), 1)
        if (assets_dir / "busybox").is_file():
            loaded_manifest, loaded_shim, busybox = root_adb.load_assets()
            self.assertEqual(loaded_shim, shim)
            self.assertEqual(busybox[:4], b"\x7fELF")
            self.assertEqual(root_adb.sha(busybox), loaded_manifest["busybox_sha256"])
        else:
            self.assertIsNone(manifest.get("busybox_sha256"))
            with self.assertRaises(FileNotFoundError):
                root_adb.load_assets()

    def test_build_usb_wlan_and_idempotent_repatch(self):
        with tempfile.TemporaryDirectory() as td:
            assets = Path(td) / "assets"
            assets.mkdir()
            shim = (ROOT / "assets/root-adb/slot-entry.bin").read_bytes()
            busybox = b"\x7fELF\x01\x01\x01\x00" + b"busybox".ljust(56, b"\0")
            (assets / "slot-entry.bin").write_bytes(shim)
            (assets / "busybox").write_bytes(busybox)

            fake_adbd = bytearray(2048)
            fake_adbd[0x596:0x59A] = bytes.fromhex("19f02dfb")
            patched_expected = bytearray(fake_adbd)
            patched_expected[0x596:0x59A] = bytes.fromhex("012000bf")
            (assets / "manifest.json").write_text(json.dumps({
                "slot_entry_sha256": root_adb.sha(shim),
                "busybox_sha256": root_adb.sha(busybox),
                "adbd_patches": [{
                    "name": "test-adbd",
                    "source_sha256": root_adb.sha(bytes(fake_adbd)),
                    "offset": 0x596,
                    "expected_hex": "19f02dfb",
                    "replacement_hex": "012000bf",
                    "patched_sha256": root_adb.sha(bytes(patched_expected)),
                }],
            }))

            src_boot = _make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256)
            sys_files = {
                "sbin/adbd": bytes(fake_adbd),
                "init.rc": b"import /init.aosp.rc\n",
                "sepolicy": _make_synthetic_sepolicy(),
                "init.usb.rc": b"on boot\n",
                "init.mt8167.usb.rc": b"on boot\n",
            }

            boot_wlan, report_wlan = root_adb.build_root_adb_boot_image(
                src_boot, sys_files, self.fake_pub, enable_wlan=True, assets_dir=assets
            )
            self.assertFalse(report_wlan["already_shimmed_source"])
            self.assertTrue(report_wlan["enable_wlan"])
            self.assertIn("WLAN tcp/5555", report_wlan["root_adb_transport"])
            raw_cpio = gzip.decompress(_extract_ramdisk(boot_wlan))
            entries = {n: raw_cpio[o:o + l] for n, o, l in boot_util.cpio_entries(raw_cpio)}
            self.assertIn(b"setprop service.adb.tcp.port 5555", entries["root-adb/init.root-adb.rc"])
            self.assertIn(b"on property:init.svc.def_firewall=stopped", entries["root-adb/init.root-adb.rc"])
            self.assertIn(b"allow-adb-wifi.sh", entries["root-adb/init.root-adb.rc"])
            self.assertIn("root-adb/allow-adb-wifi.sh", entries)
            self.assertIn(b"-i wlan0 -p tcp --dport 5555 -j ACCEPT", entries["root-adb/allow-adb-wifi.sh"])
            self.assertIn(b"-o wlan0 -p tcp --sport 5555 -j ACCEPT", entries["root-adb/allow-adb-wifi.sh"])
            self.assertIn(b"log_err", entries["root-adb/allow-adb-wifi.sh"])
            self.assertIn(b"missing executable", entries["root-adb/allow-adb-wifi.sh"])
            self.assertIn(b">/dev/kmsg", entries["root-adb/install-overlay.sh"])
            self.assertEqual(entries["root-adb/host-adb.pub"], self.fake_pub)
            self.assertEqual(entries["root-adb/adbd-root"], bytes(patched_expected))

            boot_usb, report_usb = root_adb.build_root_adb_boot_image(
                boot_wlan, sys_files, self.fake_pub, enable_wlan=False, assets_dir=assets
            )
            self.assertTrue(report_usb["already_shimmed_source"])
            self.assertEqual(report_usb["original_zimage_sha256"], report_wlan["original_zimage_sha256"])
            raw_cpio2 = gzip.decompress(_extract_ramdisk(boot_usb))
            entries2 = {n: raw_cpio2[o:o + l] for n, o, l in boot_util.cpio_entries(raw_cpio2)}
            self.assertIn(b"setprop service.adb.tcp.port -1", entries2["root-adb/init.root-adb.rc"])
            self.assertNotIn("root-adb/allow-adb-wifi.sh", entries2)
            self.assertNotIn(b"allow-adb-wifi.sh", entries2["root-adb/init.root-adb.rc"])
            self.assertTrue(report_usb["amazon_ota_block_requested"])
            self.assertFalse(report_usb["ota_overlays_configured"])  # synthetic sys_files had no OTA files
            self.assertFalse(report_usb["ota_protection_runtime_verified"])
            self.assertNotIn("amazon_ota_blocked", report_usb)
            self.assertIn(b"stop ace_otad", entries2["root-adb/init.root-adb.rc"])

    def test_build_root_adb_with_and_without_ota_blocking(self):
        with tempfile.TemporaryDirectory() as td:
            assets = Path(td) / "assets"
            assets.mkdir()
            shim = (ROOT / "assets/root-adb/slot-entry.bin").read_bytes()
            busybox = b"\x7fELF\x01\x01\x01\x00" + b"busybox".ljust(56, b"\0")
            (assets / "slot-entry.bin").write_bytes(shim)
            (assets / "busybox").write_bytes(busybox)

            fake_adbd = bytearray(2048)
            fake_adbd[0x596:0x59A] = bytes.fromhex("19f02dfb")
            patched_expected = bytearray(fake_adbd)
            patched_expected[0x596:0x59A] = bytes.fromhex("012000bf")
            (assets / "manifest.json").write_text(json.dumps({
                "slot_entry_sha256": root_adb.sha(shim),
                "busybox_sha256": root_adb.sha(busybox),
                "adbd_patches": [{
                    "name": "test-adbd",
                    "source_sha256": root_adb.sha(bytes(fake_adbd)),
                    "offset": 0x596,
                    "expected_hex": "19f02dfb",
                    "replacement_hex": "012000bf",
                    "patched_sha256": root_adb.sha(bytes(patched_expected)),
                }],
            }))

            src_boot = _make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256)
            sys_files = {
                "sbin/adbd": bytes(fake_adbd),
                "init.rc": b"import /init.aosp.rc\n",
                "sepolicy": _make_synthetic_sepolicy(),
                "init.usb.rc": b"on boot\n",
                "init.mt8167.usb.rc": b"on boot\n",
                "system/etc/init/init.ace.otad.rc": b"service ace_otad /system/bin/ace_otad\n    class core\n\nservice keep_ace /system/bin/keep_ace\n    class core\n",
                "system/etc/init/on_demand_update_engine.rc": b"service update_engine /system/bin/update_engine\n    disabled\n\nservice keep_ue /system/bin/keep_ue\n    disabled\n",
                "init.mt8516.rc": b"service otad /system/bin/otad\n    class main\n\nservice keepme /system/bin/keepme\n    class main\n",
            }

            boot_blk, rep_blk = root_adb.build_root_adb_boot_image(
                src_boot, sys_files, self.fake_pub, enable_wlan=True, block_ota=True, assets_dir=assets
            )
            self.assertTrue(rep_blk["ota_overlays_configured"])
            self.assertFalse(rep_blk["ota_protection_runtime_verified"])
            self.assertNotIn("amazon_ota_blocked", rep_blk)
            self.assertFalse(rep_blk["ota_only"])
            self.assertEqual(
                rep_blk["blocked_ota_files"],
                [
                    "system/etc/init/init.ace.otad.rc",
                    "system/etc/init/on_demand_update_engine.rc",
                    "init.mt8516.rc",
                ],
            )
            raw_cpio = gzip.decompress(_extract_ramdisk(boot_blk))
            entries = {n: raw_cpio[o:o + l] for n, o, l in boot_util.cpio_entries(raw_cpio)}
            self.assertIn(b"# [ota-blocker] service ace_otad /system/bin/ace_otad", entries["root-adb/ota-init.ace.otad.rc"])
            self.assertIn(b"service keep_ace /system/bin/keep_ace", entries["root-adb/ota-init.ace.otad.rc"])
            self.assertIn(b"# [ota-blocker] service update_engine /system/bin/update_engine", entries["root-adb/ota-on_demand_update_engine.rc"])
            self.assertIn(b"service keep_ue /system/bin/keep_ue", entries["root-adb/ota-on_demand_update_engine.rc"])
            self.assertIn(b"# [ota-blocker] service otad /system/bin/otad", entries["root-adb/ota-init.mt8516.rc"])
            self.assertIn(b"service keepme /system/bin/keepme", entries["root-adb/ota-init.mt8516.rc"])
            self.assertIn(b"ota-init.ace.otad.rc system/etc/init/init.ace.otad.rc\n", entries["root-adb/overlays"])
            self.assertIn(b"ota-init.mt8516.rc init.mt8516.rc\n", entries["root-adb/overlays"])
            self.assertIn(b"system/etc/init/init.ace.otad.rc\n", entries["root-adb/checksums"])
            self.assertIn(b"stop otad", entries["root-adb/init.root-adb.rc"])

            boot_noblk, rep_noblk = root_adb.build_root_adb_boot_image(
                src_boot, sys_files, self.fake_pub, enable_wlan=True, block_ota=False, assets_dir=assets
            )
            self.assertFalse(rep_noblk["ota_overlays_configured"])
            self.assertEqual(rep_noblk["blocked_ota_files"], [])
            raw_cpio_nb = gzip.decompress(_extract_ramdisk(boot_noblk))
            entries_nb = {n: raw_cpio_nb[o:o + l] for n, o, l in boot_util.cpio_entries(raw_cpio_nb)}
            self.assertNotIn("root-adb/ota-init.ace.otad.rc", entries_nb)
            self.assertNotIn(b"stop ace_otad", entries_nb["root-adb/init.root-adb.rc"])

    def test_build_ota_only_boot_image_without_adbd_or_host_key(self):
        with tempfile.TemporaryDirectory() as td:
            assets = Path(td) / "assets"
            assets.mkdir()
            shim = (ROOT / "assets/root-adb/slot-entry.bin").read_bytes()
            busybox = b"\x7fELF\x01\x01\x01\x00" + b"busybox".ljust(56, b"\0")
            (assets / "slot-entry.bin").write_bytes(shim)
            (assets / "busybox").write_bytes(busybox)
            (assets / "manifest.json").write_text(json.dumps({
                "slot_entry_sha256": root_adb.sha(shim),
                "busybox_sha256": root_adb.sha(busybox),
                "adbd_patches": [],
            }))

            src_boot = _make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256)
            sys_files = {
                "init.rc": b"import /init.aosp.rc\n",
                "sepolicy": _make_synthetic_sepolicy(su_permissive=False),
                "system/etc/init/init.ace.otad.rc": b"service ace_otad /system/bin/ace_otad\n    class core\n",
                "system/etc/init/on_demand_update_engine.rc": b"service update_engine /system/bin/update_engine\n    disabled\n",
                # Doebrite-like init.mt8516.rc with no service otad
                "init.mt8516.rc": b"service other /system/bin/other\n    class main\n",
            }
            boot_ota, rep_ota = root_adb.build_root_adb_boot_image(
                src_boot, sys_files, None, ota_only=True, assets_dir=assets
            )
            self.assertTrue(rep_ota["ota_only"])
            self.assertTrue(rep_ota["ota_overlays_configured"])
            self.assertFalse(rep_ota["ota_protection_runtime_verified"])
            self.assertNotIn("amazon_ota_blocked", rep_ota)
            self.assertIsNone(rep_ota["adbd_profile"])
            self.assertIsNone(rep_ota["adbd_root_sha256"])
            self.assertIsNone(rep_ota["host_public_key_sha256"])
            self.assertEqual(
                rep_ota["blocked_ota_files"],
                ["system/etc/init/init.ace.otad.rc", "system/etc/init/on_demand_update_engine.rc"],
            )
            self.assertEqual(boot_ota[48:64].rstrip(b"\0"), b"OTA-Block")
            raw_cpio = gzip.decompress(_extract_ramdisk(boot_ota))
            entries = {n: raw_cpio[o:o + l] for n, o, l in boot_util.cpio_entries(raw_cpio)}
            self.assertIn("root-adb/init.ota-block.rc", entries)
            self.assertNotIn("root-adb/adbd-root", entries)
            self.assertNotIn("root-adb/allow-adb-wifi.sh", entries)
            self.assertNotIn("root-adb/host-adb.pub", entries)
            self.assertNotIn("root-adb/seed-adb.sh", entries)
            self.assertNotIn("root-adb/init.usb.rc", entries)
            self.assertNotIn("root-adb/ota-init.mt8516.rc", entries)
            self.assertIn(b"import /sbin/root-adb/init.ota-block.rc\n", entries["root-adb/init.rc"])
            self.assertIn(b"stop ace_otad\n", entries["root-adb/init.ota-block.rc"])

            # Comment-only OR unrelated-service OTA rc files must NOT qualify as Stock FireOS OTA services
            for non_ota_files in (
                {
                    "init.rc": b"import /init.aosp.rc\n",
                    "sepolicy": _make_synthetic_sepolicy(su_permissive=False),
                    "system/etc/init/init.ace.otad.rc": b"# just a comment\n",
                    "system/etc/init/on_demand_update_engine.rc": b"\n# nothing here\n",
                },
                {
                    "init.rc": b"import /init.aosp.rc\n",
                    "sepolicy": _make_synthetic_sepolicy(su_permissive=False),
                    "system/etc/init/init.ace.otad.rc": b"service unrelated_daemon /system/bin/foo\n    class core\n",
                    "system/etc/init/on_demand_update_engine.rc": b"service other_svc /system/bin/bar\n    disabled\n",
                },
            ):
                with self.assertRaisesRegex(ValueError, "No Stock FireOS OTA service files"):
                    root_adb.build_root_adb_boot_image(src_boot, non_ota_files, None, ota_only=True, assets_dir=assets)

            # H2 negative tests: zero kernel, 48-byte stub, 4096-byte shim-only (no underlying kernel),
            # nonzero dt_size, nonzero second_size, mismatched MTK payload size, bad addresses, missing zImage magic
            shim_only = bytearray(shim.ljust(4096, b"\0"))
            struct.pack_into("<I", shim_only, 0x2C, len(shim_only))
            tiny_magic_only = bytearray(48)
            struct.pack_into("<I", tiny_magic_only, 0x24, 0x016F2818)
            invalid_boots = (
                (_make_synthetic_boot(b"", stamp_zimage_magic=False), "invalid kernel_size"),
                (_make_synthetic_boot(bytes(tiny_magic_only), stamp_zimage_magic=False), "MTK payload size mismatch"),
                (_make_synthetic_boot(bytes(shim_only), stamp_zimage_magic=False), "without an underlying kernel"),
                (_make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256, stamp_zimage_bounds=False), "invalid ARM zImage bounds"),
                (_make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256, dt_size=4096), "nonzero dt_size"),
                (_make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256, second_size=2048), "nonzero second_size"),
                (_make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256, mtk_payload_size=123), "MTK payload size mismatch"),
                (_make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256, kernel_addr=0x41008000), "unsupported load addresses"),
                (_make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256, stamp_zimage_magic=False), "zImage magic"),
            )
            for bad_boot, pattern in invalid_boots:
                with self.assertRaisesRegex(ValueError, pattern):
                    root_adb.build_root_adb_boot_image(bad_boot, sys_files, None, ota_only=True, assets_dir=assets)

            # Fails cleanly when init.rc is EchoMuse/non-Stock FireOS
            with self.assertRaisesRegex(ValueError, "not Stock FireOS"):
                root_adb.build_root_adb_boot_image(
                    src_boot, {**sys_files, "init.rc": b"import /init.environ.rc\non early-init\n    setprop echomuse.recovery_request 0\n"},
                    None, ota_only=True, assets_dir=assets,
                )

            # Fails cleanly when no OTA files exist at all
            with self.assertRaisesRegex(ValueError, "No Stock FireOS OTA service files"):
                root_adb.build_root_adb_boot_image(
                    src_boot,
                    {"init.rc": b"import /init.aosp.rc\n", "sepolicy": _make_synthetic_sepolicy(su_permissive=False)},
                    None,
                    ota_only=True,
                    assets_dir=assets,
                )

    def test_select_target_slot_scenarios(self):
        same_a = {"supported": True, "fingerprint": "NS6575/8349N", "hashes": {"a": "1"}}
        same_b = {"supported": True, "fingerprint": "NS6575/8349N", "hashes": {"a": "1"}}
        old_a = {"supported": True, "fingerprint": "NS6568/1111N", "hashes": {"a": "0"}}
        echo_a = {"supported": False, "fingerprint": None, "error": "unsupported"}

        t, sw, _ = root_adb.select_target_slot("b", {"a": same_a, "b": same_b})
        self.assertEqual((t, sw), ("a", True))

        t, sw, _ = root_adb.select_target_slot("b", {"a": echo_a, "b": same_b})
        self.assertEqual((t, sw), ("b", False))

        t, sw, _ = root_adb.select_target_slot("b", {"a": old_a, "b": same_b})
        self.assertEqual((t, sw), ("b", False))

        # Conflicting fingerprints MUST NOT be overridden by identical component hashes
        diff_fp_same_hashes = {"supported": True, "fingerprint": "NS6573/7000N", "hashes": {"a": "1"}}
        t, sw, _ = root_adb.select_target_slot("b", {"a": diff_fp_same_hashes, "b": same_b}, ota_only=True)
        self.assertEqual((t, sw), ("b", False))
        t, sw, _ = root_adb.select_target_slot("b", {"a": diff_fp_same_hashes, "b": same_b}, ota_only=False)
        self.assertEqual((t, sw), ("b", False))

        # In ota_only mode with missing fingerprints, do not switch to inactive based on sparse config hashes
        no_fp_a = {"supported": True, "fingerprint": None, "hashes": {"init.rc": "1"}}
        no_fp_b = {"supported": True, "fingerprint": None, "hashes": {"init.rc": "1"}}
        t, sw, _ = root_adb.select_target_slot("b", {"a": no_fp_a, "b": no_fp_b}, ota_only=True)
        self.assertEqual((t, sw), ("b", False))

        t, sw, _ = root_adb.select_target_slot("a", {"a": echo_a, "b": same_b})
        self.assertEqual((t, sw), ("b", True))

        # In ota_only mode, NEVER auto-switch away from an unsupported/non-Stock active slot (e.g. EchoMuse) to inactive Stock
        with self.assertRaisesRegex(ValueError, "refusing to automatically switch to inactive slot"):
            root_adb.select_target_slot("a", {"a": echo_a, "b": same_b}, ota_only=True)
        # Explicit --slot b still works when requested
        t, sw, _ = root_adb.select_target_slot("a", {"a": echo_a, "b": same_b}, requested="b", ota_only=True)
        self.assertEqual((t, sw), ("b", True))

        with self.assertRaises(ValueError):
            root_adb.select_target_slot("a", {"a": echo_a, "b": echo_a})

    def test_rejects_private_key(self):
        with self.assertRaisesRegex(ValueError, "private key"):
            root_adb.validate_adb_public_key(b"-----BEGIN PRIVATE KEY-----")


    def test_shares_device_lock_with_install_transaction(self):
        import install_transaction
        self.assertEqual(root_adb.LOCK, install_transaction.LOCK)

    def test_best_effort_event_survives_disk_full_oserror(self):
        with tempfile.TemporaryDirectory() as td:
            root_adb._best_effort_event(Path(td), "write-failed", error="simulated")

    def test_preflight_bootchain_rejection_triggers_zero_rollback_writes(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch
        import doebrite_bootchain

        for board in ("crumpet", "doebrite"):
            with self.subTest(board=board), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                work = root / "work"
                pub_path = root / "adbkey.pub"
                pub_path.write_bytes(self.fake_pub)
                fake_boot = _make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 256)
                fake_adbd = bytearray(2048)
                fake_adbd[0x596:0x59A] = bytes.fromhex("19f02dfb")
                patched_adbd = bytearray(fake_adbd)
                patched_adbd[0x596:0x59A] = bytes.fromhex("012000bf")
                fake_shim = (ROOT / "assets/root-adb/slot-entry.bin").read_bytes()
                fake_bb = b"\x7fELF\x01\x01\x01\x00" + b"busybox".ljust(56, b"\0")
                manifest = {
                    "slot_entry_sha256": root_adb.sha(fake_shim),
                    "busybox_sha256": root_adb.sha(fake_bb),
                    "adbd_patches": [{
                        "name": "test",
                        "source_sha256": root_adb.sha(bytes(fake_adbd)),
                        "offset": 0x596,
                        "expected_hex": "19f02dfb",
                        "replacement_hex": "012000bf",
                        "patched_sha256": root_adb.sha(bytes(patched_adbd)),
                    }],
                }
                sys_files = {
                    "sbin/adbd": bytes(fake_adbd),
                    "init.rc": b"import /init.aosp.rc\n",
                    "sepolicy": _make_synthetic_sepolicy(),
                    "init.usb.rc": b"on boot\n",
                    "init.mt8167.usb.rc": b"on boot\n",
                }
                inventory = [
                    {"index": 0, "name": "brhgptpl_0", "size": root_adb.BLOCK, "erase_size": root_adb.BLOCK},
                    {"index": 2, "name": "lk_a", "size": 0x180000, "erase_size": root_adb.BLOCK},
                    {"index": 6, "name": "idme_nand", "size": 0x200000, "erase_size": root_adb.BLOCK},
                    {"index": 9, "name": "misc", "size": 0x200000, "erase_size": root_adb.BLOCK},
                    {"index": 12, "name": "tee1", "size": 0x500000, "erase_size": root_adb.BLOCK},
                    {"index": 13, "name": "boot_a", "size": root_adb.BOOT_MAX_SIZE, "erase_size": root_adb.BLOCK},
                    {"index": 14, "name": "tee2", "size": 0x500000, "erase_size": root_adb.BLOCK},
                    {"index": 15, "name": "boot_b", "size": root_adb.BOOT_MAX_SIZE, "erase_size": root_adb.BLOCK},
                    {"index": 16, "name": "persist", "size": 0x800000, "erase_size": root_adb.BLOCK},
                    {"index": 17, "name": "userdata", "size": 0x1C180000, "erase_size": root_adb.BLOCK},
                ]
                rollback_dir = root / "rollback"
                rollback_dir.mkdir()
                helper_bytes = b"\x7fELFhelper"
                (rollback_dir / "crumpet-rollback-mtd").write_bytes(helper_bytes)
                (rollback_dir / "tools.json").write_text(json.dumps({
                    "crumpet-rollback-mtd": root_adb.sha(helper_bytes),
                }))

                fake_sess = MagicMock()
                fake_sess.adb = ["adb", "-s", "test"]
                fake_sess.board = board
                fake_sess.identity.return_value = (inventory, "a" * 64)
                dev_blocks = {f"/dev/mtd/mtd{p['index']}": p["size"] // root_adb.BLOCK for p in inventory}
                fake_sess.shell.side_effect = lambda cmd, **_kw: (
                    "a" if cmd == "/sbin/crumpet-active-slot.sh"
                    else f"blocks={dev_blocks[cmd.split()[-1]]} bad=0 offsets=none" if " badblocks " in cmd
                    else ""
                )
                fake_sess.read_system_slot.side_effect = lambda sl, _m, fetch_bytes=False: {
                    "supported": True,
                    "fingerprint": "NS6575/8349N",
                    "hashes": {"sbin/adbd": root_adb.sha(bytes(fake_adbd))},
                    **({"files": sys_files} if fetch_bytes else {}),
                }
                fake_sess.exec_out.side_effect = lambda cmd, **_kw: (
                    b"B" * root_adb.BLOCK if "mtd0" in cmd else
                    b"T" * root_adb.BLOCK if "mtd12" in cmd else
                    b"L" * 0x180000 if "mtd2" in cmd else
                    b""
                )

                copied_devs = []

                def fake_copy_part(_adb, dev, size, dest):
                    copied_devs.append((dev, size))
                    if dev.endswith("mtd0"):
                        raw = b"B" * size
                    elif dev.endswith("mtd12"):
                        raw = b"T" * size
                    else:
                        raw = fake_boot.ljust(size, b"\xff")
                    dest.write_bytes(raw)
                    return root_adb.sha(raw)

                def reject_preflight(bc_args):
                    if board == "doebrite":
                        self.assertTrue(callable(bc_args.on_before_bcb_write))
                        self.assertTrue(callable(bc_args.on_before_gpt_write))
                    else:
                        self.assertTrue(callable(bc_args.on_before_write))
                    raise ValueError("preflight rejected")

                args = SimpleNamespace(
                    adb="adb", serial="test", adb_public_key=pub_path,
                    slot="auto", expect_active_slot="a", expect_target_slot="b",
                    work=work, execute=True, yes=True, usb_only=False,
                    skip_bootchain=False, no_poweroff=True,
                    donor_dir=None, donor_ota=None, download_donor=False,
                )

                with patch.object(root_adb, "ROLLBACK_DIR", rollback_dir), \
                        patch.object(root_adb, "_RecoverySession", return_value=fake_sess), \
                        patch.object(root_adb, "load_assets", return_value=(manifest, fake_shim, fake_bb)), \
                        patch.object(root_adb, "copy_partition", side_effect=fake_copy_part), \
                        patch.object(root_adb, "_upload_verified"), \
                        patch.object(root_adb, "_check_doebrite_boot_header"), \
                        patch.object(doebrite_bootchain, "classify_boot_slot_safety", return_value="independent"), \
                        patch.object(doebrite_bootchain, "validate_boot0", return_value={}), \
                        patch.object(doebrite_bootchain, "wrap_boot_image",
                                     return_value=(fake_boot, {"image_sha256": root_adb.sha(fake_boot), "payload_end": len(fake_boot)})), \
                        patch.object(root_adb.install_bootchain, "install", side_effect=reject_preflight), \
                        patch.object(doebrite_bootchain, "install", side_effect=reject_preflight), \
                        patch.object(root_adb, "_write_mtd_blocks") as write_mock:
                    with self.assertRaisesRegex(RuntimeError, "preflight rejected"):
                        root_adb.install_live(args)
                    write_mock.assert_not_called()
                    # H3: verify bootchain snapshots were captured via copy_partition (verified length+sha256)
                    copied_names = [d for d, _ in copied_devs]
                    self.assertIn("/dev/mtd/mtd0", copied_names)
                    if board == "crumpet":
                        self.assertIn("/dev/mtd/mtd12", copied_names)
                    shell_cmds = [c.args[0] for c in fake_sess.shell.call_args_list]
                    self.assertFalse(any(" write " in cmd for cmd in shell_cmds), shell_cmds)
                    events_text = (work / "events.jsonl").read_text(encoding="utf-8")
                    self.assertIn("bootchain-snapshot-verified", events_text)
                    self.assertNotIn("rollback-gpt-verified", events_text)
                    self.assertNotIn("rollback-bootchain-verified", events_text)

    def test_inspect_device_ota_only_soft_status_states(self):
        from unittest.mock import MagicMock, patch
        import doebrite_bootchain

        manifest = {"slot_entry_sha256": "0" * 64, "busybox_sha256": "0" * 64, "adbd_patches": []}
        inventory = [
            {"index": 0, "name": "brhgptpl_0", "size": root_adb.BLOCK, "erase_size": root_adb.BLOCK},
            {"index": 13, "name": "boot_a", "size": root_adb.BOOT_MAX_SIZE, "erase_size": root_adb.BLOCK},
            {"index": 15, "name": "boot_b", "size": root_adb.BOOT_MAX_SIZE, "erase_size": root_adb.BLOCK},
        ]

        # 1. Doebrite legacy shared-slot GPT -> status == "needs_gpt_upgrade"
        sess_shared = MagicMock()
        sess_shared.board = "doebrite"
        sess_shared.identity.return_value = (inventory, "a" * 64)
        sess_shared.exec_out.return_value = b"G" * root_adb.BLOCK
        with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                patch.object(root_adb, "_RecoverySession", return_value=sess_shared), \
                patch.object(doebrite_bootchain, "classify_boot_slot_safety", return_value="shared_gpt"):
            res = root_adb.inspect_device("adb", "ser", ota_only=True, soft_status=True)
        self.assertEqual(res["status"], "needs_gpt_upgrade")
        self.assertEqual(res["board"], "doebrite")

        # 1b. Doebrite upgraded shared GPT in same recovery session -> status == "needs_reboot"
        sess_stale = MagicMock()
        sess_stale.board = "doebrite"
        sess_stale.identity.return_value = (inventory, "a" * 64)
        sess_stale.exec_out.return_value = b"G" * root_adb.BLOCK
        with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                patch.object(root_adb, "_RecoverySession", return_value=sess_stale), \
                patch.object(doebrite_bootchain, "classify_boot_slot_safety", return_value="stale_session"):
            res_stale = root_adb.inspect_device("adb", "ser", ota_only=True, soft_status=True)
        self.assertEqual(res_stale["status"], "needs_reboot")

        # 1c. Doebrite corrupt/empty GPT read MUST raise ValueError (fail closed, never fall through)
        sess_bad_gpt = MagicMock()
        sess_bad_gpt.board = "doebrite"
        sess_bad_gpt.identity.return_value = (inventory, "a" * 64)
        sess_bad_gpt.exec_out.return_value = b""
        with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                patch.object(root_adb, "_RecoverySession", return_value=sess_bad_gpt):
            with self.assertRaises(ValueError):
                root_adb.inspect_device("adb", "ser", ota_only=True, soft_status=True)

        # 2. Confirmed non-stock (no OTA files) -> status == "no_stock_ota"
        sess_no_ota = MagicMock()
        sess_no_ota.board = "crumpet"
        sess_no_ota.identity.return_value = (inventory, "a" * 64)
        sess_no_ota.shell.return_value = "a"
        sess_no_ota.read_system_slot.side_effect = lambda sl, _m, fetch_bytes=False, ota_only=False: {
            "slot": sl, "supported": False, "fingerprint": None, "hashes": {}, "ota_files": [],
            "error_kind": "no_ota_files",
            "error": f"no Stock FireOS OTA service files found in system_{sl}",
        }
        with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                patch.object(root_adb, "_RecoverySession", return_value=sess_no_ota):
            res2 = root_adb.inspect_device("adb", "ser", ota_only=True, soft_status=True)
        self.assertEqual(res2["status"], "no_stock_ota")

        # 2b. Mount / inspection failure MUST raise instead of silently returning no_stock_ota
        sess_err = MagicMock()
        sess_err.board = "crumpet"
        sess_err.identity.return_value = (inventory, "a" * 64)
        sess_err.shell.return_value = "a"
        sess_err.read_system_slot.side_effect = lambda sl, _m, fetch_bytes=False, ota_only=False: {
            "slot": sl, "supported": False, "fingerprint": None, "hashes": {}, "ota_files": [],
            "error_kind": "inspection_error",
            "error": f"could not mount system_{sl}",
        }
        with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                patch.object(root_adb, "_RecoverySession", return_value=sess_err):
            with self.assertRaisesRegex(ValueError, "System slot inspection failed"):
                root_adb.inspect_device("adb", "ser", ota_only=True, soft_status=True)

        # 3. Stock FireOS OTA files present -> status == "ok"
        sess_ok = MagicMock()
        sess_ok.board = "crumpet"
        sess_ok.identity.return_value = (inventory, "a" * 64)
        sess_ok.shell.return_value = "a"
        sess_ok.read_system_slot.side_effect = lambda sl, _m, fetch_bytes=False, ota_only=False: {
            "slot": sl, "supported": True, "fingerprint": "NS6575/8349N", "hashes": {"init.rc": "1"},
            "ota_files": ["system/etc/init/init.ace.otad.rc", "init.mt8516.rc"],
        }
        with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                patch.object(root_adb, "_RecoverySession", return_value=sess_ok):
            res3 = root_adb.inspect_device("adb", "ser", ota_only=True, soft_status=True)
        self.assertEqual(res3["status"], "ok")
        self.assertEqual(res3["target_slot"], "b")
        self.assertEqual(res3["blocked_ota_files"], ["system/etc/init/init.ace.otad.rc", "init.mt8516.rc"])

    def test_read_system_slot_detects_truncated_and_probe_errors(self):
        from unittest.mock import patch

        sess = root_adb._RecoverySession("adb", "ser")
        manifest = {"adbd_patches": []}
        stock_init_rc = b"import /init.aosp.rc\n"
        good_sha = "a" * 64

        def fake_shell_base(cmd, *, ota_probe_override=None, init_rc=stock_init_rc, adbd=b""):
            if "readlink -f" in cmd:
                return "/dev/ubi1_0"
            if "ubiblock1_0" in cmd:
                return "/dev/block/ubiblock1_0"
            if "mount -t squashfs" in cmd or "umount " in cmd:
                return ""
            if "ro\\.build\\.fingerprint" in cmd:
                return "ro.build.fingerprint=NS6575/8349N"
            if "echo present;" in cmd:
                if "init.ace.otad.rc" in cmd or "on_demand_update_engine.rc" in cmd:
                    return ota_probe_override if ota_probe_override is not None else "missing"
                return "present"
            if "sha256sum " in cmd:
                if "/init.rc" in cmd:
                    return f"{root_adb.sha(init_rc)}  init.rc"
                if "/sbin/adbd" in cmd and adbd:
                    return f"{root_adb.sha(adbd)}  sbin/adbd"
                return f"{good_sha}  file"
            return ""

        def make_exec_out(init_rc=stock_init_rc, adbd=b""):
            return lambda cmd: init_rc if "/init.rc" in cmd else (adbd if "/sbin/adbd" in cmd else b"")

        # 1. Truncated exec_out read on init.mt8516.rc -> inspection_error
        with patch.object(sess, "shell", side_effect=fake_shell_base), \
                patch.object(sess, "exec_out", side_effect=make_exec_out()):
            info = sess.read_system_slot("a", manifest, fetch_bytes=False, ota_only=True)
        self.assertFalse(info["supported"])
        self.assertEqual(info["error_kind"], "inspection_error")
        self.assertIn("read verification mismatch", info["error"])

        # 2. Empty probe response on optional OTA file -> inspection_error (NEVER no_ota_files)
        with patch.object(sess, "shell", side_effect=lambda c: fake_shell_base(c, ota_probe_override="")), \
                patch.object(sess, "exec_out", side_effect=make_exec_out()):
            info_empty = sess.read_system_slot("a", manifest, fetch_bytes=False, ota_only=True)
        self.assertFalse(info_empty["supported"])
        self.assertEqual(info_empty["error_kind"], "inspection_error")
        self.assertIn("could not probe", info_empty["error"])

        # 3. Filesystem I/O error on optional OTA file -> inspection_error (NEVER no_ota_files)
        with patch.object(
            sess, "shell",
            side_effect=lambda c: fake_shell_base(c, ota_probe_override="error:ls: I/O error"),
        ), patch.object(sess, "exec_out", side_effect=make_exec_out()):
            info_io = sess.read_system_slot("a", manifest, fetch_bytes=False, ota_only=True)
        self.assertFalse(info_io["supported"])
        self.assertEqual(info_io["error_kind"], "inspection_error")
        self.assertIn("could not probe", info_io["error"])

        # 4. EchoMuse / non-Stock init.rc -> not_stock even when fingerprint & sbin/adbd match Stock FireOS
        fake_adbd = b"A" * 64
        adbd_manifest = {
            "adbd_patches": [{
                "name": "test-adbd",
                "source_sha256": root_adb.sha(fake_adbd),
                "offset": 0,
                "expected_hex": "41414141",
                "replacement_hex": "42424242",
                "patched_sha256": root_adb.sha(b"BBBB" + b"A" * 60),
            }],
        }
        for bad_init in (
            b"# EchoMuse\nimport /init.environ.rc\non early-init\n    setprop echomuse.recovery_request 0\n",
            b"# import /init.aosp.rc\nimport /init.environ.rc\n",
            b"import /init.aosp.rc\n# EchoMuse overlay\n",
        ):
            for ota_only in (False, True):
                with self.subTest(ota_only=ota_only, init_rc=bad_init[:24]), \
                        patch.object(sess, "shell", side_effect=lambda c, b=bad_init: fake_shell_base(c, init_rc=b, adbd=fake_adbd)), \
                        patch.object(sess, "exec_out", side_effect=make_exec_out(bad_init, fake_adbd)):
                    info_em = sess.read_system_slot("a", adbd_manifest, fetch_bytes=False, ota_only=ota_only)
                self.assertFalse(info_em["supported"])
                self.assertEqual(info_em["error_kind"], "not_stock")
                self.assertIn("not Stock FireOS", info_em["error"])

    def test_recovery_session_surfaces_stderr_on_command_error(self):
        from unittest.mock import patch

        sess = root_adb._RecoverySession("adb", "ser")
        err = root_adb.subprocess.CalledProcessError(
            1, ["adb", "shell", "-T", "/sbin/crumpet-active-slot.sh"],
            output=b"SECRET_IDME_BYTES", stderr=b"mtdtool: busy",
        )
        with patch.object(root_adb, "capture", side_effect=err):
            with self.assertRaisesRegex(root_adb.subprocess.CalledProcessError, "mtdtool: busy"):
                sess.shell("/sbin/crumpet-active-slot.sh")
            with self.assertRaises(root_adb.subprocess.CalledProcessError) as ctx:
                sess.exec_out("cat /dev/mtd/mtd1")
            self.assertIn("mtdtool: busy", str(ctx.exception))
            self.assertNotIn("SECRET_IDME_BYTES", str(ctx.exception))

    def test_inspect_device_saves_unknown_stock_adbd_on_failure(self):
        from unittest.mock import MagicMock, patch

        def make_arm_elf(payload: bytes = b"ADBD_2019" * 16) -> bytes:
            hdr = bytearray(52)
            hdr[0:7] = b"\x7fELF\x01\x01\x01"
            struct.pack_into("<HHIIIIIHHHHHH", hdr, 16, 3, 40, 1, 0, 52, 0, 0, 52, 32, 1, 0, 0, 0)
            return bytes(hdr) + b"\x00" * 32 + payload

        manifest = {"slot_entry_sha256": "0" * 64, "busybox_sha256": "0" * 64, "adbd_patches": []}
        inventory = [{"index": 0, "name": "brhgptpl_0", "size": root_adb.BLOCK, "erase_size": root_adb.BLOCK}]
        unknown_elf = make_arm_elf()
        elf_sha = root_adb.sha(unknown_elf)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            # 1. Both slots share the same unknown Stock FireOS ARM ELF sbin/adbd -> saved once, scrubbed fingerprint.
            sess = MagicMock(board="crumpet")
            sess.identity.return_value = (inventory, "a" * 64)
            sess.shell.return_value = "a"
            sess.read_system_slot.side_effect = lambda sl, _m, **_kw: {
                "slot": sl, "supported": False,
                "fingerprint": "Amazon/crumpet/crumpet:6.0/NS6520/G091470502050A0H:user/amz-p",
                "hashes": {"sbin/adbd": elf_sha}, "ota_files": [], "error_kind": "not_stock",
                "error": f"Unsupported sbin/adbd binary (sha256={elf_sha})", "_unknown_adbd": unknown_elf,
            }
            with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                    patch.object(root_adb, "_RecoverySession", return_value=sess):
                with self.assertRaises(ValueError) as ctx:
                    root_adb.inspect_device("adb", "ser", unknown_adbd_dir=out_dir)
            msg = str(ctx.exception)
            saved = out_dir / f"unknown-adbd-crumpet-{elf_sha[:12]}.bin"
            self.assertEqual(list(out_dir.iterdir()), [saved])
            self.assertEqual(saved.read_bytes(), unknown_elf)
            for token in (str(saved), "NS6520", "<REDACTED_DSN>", elf_sha, "echomt8167installer@gmail.com", "issues"):
                self.assertIn(token, msg)
            self.assertNotIn("G091470502050A0H", msg)
            self.assertNotIn("no private/device data", msg)

            # 1b. Re-running against an identical existing regular file reuses it cleanly; differing file is NOT overwritten.
            saved_ok, errs_ok = root_adb._save_unknown_adbds(out_dir, "crumpet", {"a": {}, "b": {}}, {"a": unknown_elf})
            self.assertEqual(len(saved_ok), 1)
            self.assertEqual(errs_ok, [])
            saved.write_bytes(b"DIFFERENT_EXISTING_CONTENT")
            saved_bad, errs_bad = root_adb._save_unknown_adbds(out_dir, "crumpet", {"a": {}, "b": {}}, {"a": unknown_elf})
            self.assertEqual(saved_bad, [])
            self.assertEqual(len(errs_bad), 1)
            self.assertEqual(saved.read_bytes(), b"DIFFERENT_EXISTING_CONTENT")
            saved.unlink()
            saved.mkdir()
            saved_dir, errs_dir = root_adb._save_unknown_adbds(out_dir, "crumpet", {"a": {}, "b": {}}, {"a": unknown_elf})
            self.assertEqual(saved_dir, [])
            self.assertEqual(len(errs_dir), 1)
            self.assertTrue(saved.is_dir())

            # 2. Auto mode with another supported slot -> nothing saved and JSON-serializable.
            out_dir2 = Path(td) / "supported"
            other_elf = make_arm_elf(b"OTHER_2019" * 16)
            sess.read_system_slot.side_effect = lambda sl, _m, **_kw: (
                {"slot": "a", "supported": False, "fingerprint": "NS6520/1234N", "hashes": {}, "ota_files": [],
                 "error_kind": "not_stock", "error": "Unsupported sbin/adbd", "_unknown_adbd": unknown_elf}
                if sl == "a" else
                {"slot": "b", "supported": True, "fingerprint": "NS6575/8349N", "hashes": {"init.rc": "1"},
                 "ota_files": [], "adbd_profile": "fireos-ns6575-8349n"}
            )
            with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                    patch.object(root_adb, "_RecoverySession", return_value=sess):
                res = root_adb.inspect_device("adb", "ser", unknown_adbd_dir=out_dir2)
            self.assertEqual(res["target_slot"], "b")
            json.dumps(res)
            self.assertFalse(out_dir2.exists())

            # 2b. Explicit --slot a when slot A is unknown saves ONLY slot A (even if slot B is supported or also unknown).
            out_dir2b = Path(td) / "explicit"
            sess.read_system_slot.side_effect = lambda sl, _m, **_kw: {
                "slot": sl, "supported": False, "fingerprint": f"NS6520/{sl}", "hashes": {}, "ota_files": [],
                "error_kind": "not_stock", "error": "Unsupported sbin/adbd",
                "_unknown_adbd": unknown_elf if sl == "a" else other_elf,
            }
            with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                    patch.object(root_adb, "_RecoverySession", return_value=sess):
                with self.assertRaises(ValueError):
                    root_adb.inspect_device("adb", "ser", slot_choice="a", unknown_adbd_dir=out_dir2b)
            self.assertEqual(list(out_dir2b.iterdir()), [out_dir2b / f"unknown-adbd-crumpet-{elf_sha[:12]}.bin"])

            # 3. Non-ARM-ELF, malformed ELF, DSN, MAC (colon/compact), or pubkey payloads are refused.
            out_dir3 = Path(td) / "bad"
            bad_ver = bytearray(make_arm_elf())
            struct.pack_into("<I", bad_ver, 20, 0)
            bad_phoff = bytearray(52)
            bad_phoff[0:7] = b"\x7fELF\x01\x01\x01"
            struct.pack_into("<HHIIIIIHHHHHH", bad_phoff, 16, 3, 40, 1, 0, 0, 0, 0, 52, 32, 1, 0, 0, 0)
            for label, payload in (
                ("non-elf", b"NOT_AN_ELF"),
                ("bare-magic", b"\x7fELF" + b"\x00" * 64),
                ("bad-e-version", bytes(bad_ver)),
                ("bad-e-phoff", bytes(bad_phoff)),
                ("dsn", make_arm_elf(b"\x00G091470502050A0H\x00")),
                ("mac", make_arm_elf(b"\x00aa:bb:cc:dd:ee:ff\x00")),
                ("compact-mac", make_arm_elf(b"\x00wifi_mac=AABBCCDDEEFF\x00")),
                ("pubkey", make_arm_elf(b"\x00ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\x00")),
            ):
                got, errs = root_adb._save_unknown_adbds(out_dir3, "crumpet", {"a": {}, "b": {}}, {"a": payload})
                self.assertEqual((label, got, errs), (label, [], []))
            self.assertFalse(out_dir3.exists())

            # 3b. Hard-link fallback cleans up partial destination file on write error.
            out_dir3b = Path(td) / "fallback"
            out_dir3b.mkdir()
            dest3b = out_dir3b / f"unknown-adbd-crumpet-{elf_sha[:12]}.bin"
            real_open = Path.open
            def failing_dest_open(self_path, mode="r", *args, **kwargs):
                fh = real_open(self_path, mode, *args, **kwargs)
                if self_path == dest3b and "x" in mode:
                    class _PartialFail:
                        def __enter__(self): return self
                        def __exit__(self, *a): fh.close()
                        def write(self, b):
                            fh.write(b[:10])
                            raise OSError("disk full")
                    return _PartialFail()
                return fh
            with patch.object(root_adb.os, "link", side_effect=OSError("no hardlinks")), \
                    patch.object(Path, "open", failing_dest_open):
                got_fb, errs_fb = root_adb._save_unknown_adbds(out_dir3b, "crumpet", {"a": {}, "b": {}}, {"a": unknown_elf})
            self.assertEqual(got_fb, [])
            self.assertEqual(len(errs_fb), 1)
            self.assertEqual(list(out_dir3b.iterdir()), [])

            # 4. Write failure surfaces secondary warning instead of failing silently.
            out_dir4 = Path(td) / "perm"
            with patch.object(root_adb, "load_assets", return_value=(manifest, b"", b"")), \
                    patch.object(root_adb, "_RecoverySession", return_value=sess), \
                    patch.object(root_adb, "_write_new_or_verify_existing", side_effect=PermissionError("denied")):
                with self.assertRaises(ValueError) as ctx:
                    root_adb.inspect_device("adb", "ser", slot_choice="a", unknown_adbd_dir=out_dir4)
            self.assertIn("Warning: could not save unknown sbin/adbd", str(ctx.exception))

            # 5. Known profile in manifest whose bytes fail patch_adbd() is NOT captured; truly unknown SHA IS captured.
            real_sess = root_adb._RecoverySession("adb", "ser")
            real_sess.board = "crumpet"
            stock_init = b"import /init.aosp.rc\n"
            broken_manifest = {
                "adbd_patches": [{
                    "name": "broken-known", "source_sha256": elf_sha,
                    "offset": 0, "expected_hex": "deadbeef", "replacement_hex": "012000bf",
                    "patched_sha256": "0" * 64,
                }]
            }
            files_map = {
                "sbin/adbd": unknown_elf,
                "init.rc": stock_init,
                "sepolicy": b"SEPOL",
                "init.usb.rc": b"USB",
                "init.mt8167.usb.rc": b"MTUSB",
            }
            def fake_shell(cmd: str) -> str:
                if "readlink -f" in cmd:
                    return "/dev/ubi1_0"
                if "ubiblock1_0" in cmd:
                    return "/dev/block/ubiblock1_0"
                if "mount -t squashfs" in cmd or "umount " in cmd:
                    return ""
                if "ro\\.build\\.fingerprint" in cmd:
                    return "ro.build.fingerprint=Amazon/crumpet/crumpet:6.0/NS6575/8349N:user/amz-p"
                if "echo present;" in cmd:
                    if any(f"/{rel}" in cmd for rel in files_map):
                        return "present"
                    return "missing"
                if "sha256sum " in cmd:
                    for rel, raw in files_map.items():
                        if f"/{rel}" in cmd:
                            return f"{root_adb.sha(raw)}  {rel}"
                return ""
            def fake_exec_out(cmd: str) -> bytes:
                for rel, raw in files_map.items():
                    if f"/{rel}" in cmd:
                        return raw
                return b""
            with patch.object(real_sess, "shell", side_effect=fake_shell), \
                    patch.object(real_sess, "exec_out", side_effect=fake_exec_out):
                known_info = real_sess.read_system_slot("a", broken_manifest, fetch_bytes=False, capture_unknown_adbd=True)
                unknown_info = real_sess.read_system_slot("a", {"adbd_patches": []}, fetch_bytes=False, capture_unknown_adbd=True)
            self.assertFalse(known_info["supported"])
            self.assertIn("do not match expected profile", known_info["error"])
            self.assertNotIn("_unknown_adbd", known_info)
            self.assertFalse(unknown_info["supported"])
            self.assertIn("Unsupported sbin/adbd binary", unknown_info["error"])
            self.assertEqual(unknown_info.get("_unknown_adbd"), unknown_elf)

if __name__ == "__main__":
    unittest.main()
