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


def _make_synthetic_boot(kernel_body: bytes) -> bytes:
    page = 2048
    mtk = bytearray(512)
    struct.pack_into("<2I", mtk, 0, 0x58881688, len(kernel_body))
    mtk[8:14] = b"KERNEL"
    ksec = bytes(mtk) + kernel_body
    ramdisk = gzip.compress(boot_util.newc_record("TRAILER!!!", b"", 0), mtime=0)
    align = lambda n: ((n + page - 1) // page) * page
    hdr = bytearray(page)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into("<10I", hdr, 8, len(ksec), 0x40008000, len(ramdisk), 0x44000000, 0, 0, 0x4E000000, page, 0, 0)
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

            src_boot = _make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 64)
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

        t, sw, _ = root_adb.select_target_slot("a", {"a": echo_a, "b": same_b})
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
                fake_boot = _make_synthetic_boot(b"FAKE_ZIMAGE_AND_DTB" * 64)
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
                fake_sess.shell.side_effect = lambda cmd, **_kw: "a" if cmd == "/sbin/crumpet-active-slot.sh" else ""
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

                def fake_copy_part(_adb, _dev, size, dest):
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
                        patch.object(doebrite_bootchain, "is_shared_gpt", return_value=False), \
                        patch.object(doebrite_bootchain, "wrap_boot_image",
                                     return_value=(fake_boot, {"image_sha256": root_adb.sha(fake_boot), "payload_end": len(fake_boot)})), \
                        patch.object(root_adb.install_bootchain, "install", side_effect=reject_preflight), \
                        patch.object(doebrite_bootchain, "install", side_effect=reject_preflight), \
                        patch.object(root_adb, "_write_mtd_blocks") as write_mock:
                    with self.assertRaisesRegex(RuntimeError, "preflight rejected"):
                        root_adb.install_live(args)
                    write_mock.assert_not_called()
                    shell_cmds = [c.args[0] for c in fake_sess.shell.call_args_list]
                    self.assertFalse(any(" write " in cmd for cmd in shell_cmds), shell_cmds)
                    events_text = (work / "events.jsonl").read_text(encoding="utf-8")
                    self.assertNotIn("rollback-gpt-verified", events_text)
                    self.assertNotIn("rollback-bootchain-verified", events_text)

if __name__ == "__main__":
    unittest.main()
