"""Offline unit tests for Mode 0 diagnostics, Fastboot getvar:all, and privacy backup."""
from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))

import backup_device as backup
import build_echo_fastboot as fb
import device_report as dr
from firmware_formats import idme_records
import install_slot
import install_transaction
import lk_fastboot as lk
import run_echo_fastboot as runner


def _make_synthetic_fdt(nodes: dict[str, dict[str, bytes]]) -> bytes:
    names, body = bytearray(), bytearray()
    offsets: dict[str, int] = {}

    def emit(path: str) -> None:
        name = b"" if path == "/" else path.rsplit("/", 1)[1].encode("ascii")
        body.extend(struct.pack(">I", 1) + (name + b"\0").ljust((len(name) + 4) & ~3, b"\0"))
        for key, value in nodes[path].items():
            if key not in offsets:
                offsets[key] = len(names)
                names.extend(key.encode("ascii") + b"\0")
            body.extend(struct.pack(">III", 3, len(value), offsets[key]))
            body.extend(value + bytes((-len(value)) % 4))
        for child in nodes:
            if child != "/" and (child.rsplit("/", 1)[0] or "/") == path:
                emit(child)
        body.extend(struct.pack(">I", 2))

    emit("/")
    body.extend(struct.pack(">I", 9))
    hdr_size = 40
    off_struct = hdr_size
    off_strings = off_struct + len(body)
    total = off_strings + len(names)
    hdr = struct.pack(">IIIIIIIIII", 0xD00DFEED, total, off_struct, off_strings, hdr_size, 17, 16, 0, len(names), len(body))
    return bytes(hdr + body + names)


def _make_android_boot(ramdisk_entries: dict[str, bytes], cmdline: bytes = b"") -> bytes:
    page = 2048
    ksec = b"\x00" * 512 + b"FAKEKERNEL"
    cpio = bytearray()
    for name, data in ramdisk_entries.items():
        cpio.extend(fb.newc_record(name, data, 0o100644))
    cpio.extend(fb.newc_record("TRAILER!!!", b"", 0))
    rd = gzip.compress(bytes(cpio), compresslevel=9, mtime=0)
    align = lambda n: ((n + page - 1) // page) * page
    hdr = bytearray(page)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into("<10I", hdr, 8, len(ksec), 0x40008000, len(rd), 0x44000000, 0, 0, 0x4E000000, page, 0, 0)
    hdr[64:64 + len(cmdline)] = cmdline
    return bytes(hdr + ksec.ljust(align(len(ksec)), b"\0") + rd.ljust(align(len(rd)), b"\0"))


def _make_idme_block(entries: list[tuple[str, bytes]]) -> bytes:
    buf = bytearray()
    buf += b"beefdeed2.1\0"
    buf += struct.pack("<I", len(entries))
    for name, val in entries:
        buf += name.encode("ascii").ljust(16, b"\0")
        buf += struct.pack("<III", len(val), 1, 0o444)
        buf += val
        pad = (-len(buf)) % 4
        buf += bytes(pad)
    return bytes(buf).ljust(0x40000, b"\xff")


def _make_idme_partition(entries: list[tuple[str, bytes]], block_index: int = 4) -> bytes:
    out = bytearray(b"\xff" * 0x200000)
    out[block_index * 0x40000:(block_index + 1) * 0x40000] = _make_idme_block(entries)
    return bytes(out)


def _make_lk_partition(build_str: bytes) -> bytes:
    body = b"\x00" * 64 + build_str + b"\x00" * 64
    hdr = struct.pack("<II", 0x58881688, len(body)) + b"LK\0".ljust(0x1F8, b"\xff")
    return (hdr + body).ljust(0x40000, b"\xff")


def _make_gpt_boot0(boot_a_size_lbas: int, boot_b_size_lbas: int) -> bytes:
    img = bytearray(0x40000)
    entries = bytearray(32 * 128)
    parts = [
        ("brhgptpl_0", 0x0, 0x3F),
        ("boot_a", 0x1300, 0x1300 + boot_a_size_lbas - 1),
        ("boot_b", 0x2740, 0x2740 + boot_b_size_lbas - 1),
    ]
    for idx, (name, first, last) in enumerate(parts):
        off = idx * 128
        entries[off:off + 16] = bytes([idx + 1]) * 16
        entries[off + 16:off + 32] = bytes([idx + 0x20]) * 16
        struct.pack_into("<QQ", entries, off + 32, first, last)
        enc = name.encode("utf-16le")
        entries[off + 56:off + 56 + len(enc)] = enc
    img[0x4000:0x4000 + len(entries)] = entries
    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x10000)
    struct.pack_into("<I", hdr, 12, 92)
    struct.pack_into("<QIII", hdr, 72, 2, 32, 128, zlib.crc32(entries) & 0xFFFFFFFF)
    struct.pack_into("<I", hdr, 16, zlib.crc32(hdr) & 0xFFFFFFFF)
    img[0x3000:0x3000 + 92] = hdr
    return bytes(img)


class FakeFastbootDevice:
    def __init__(self, all_frames: list[bytes], var_map: dict[str, bytes]) -> None:
        self.all_frames = list(all_frames)
        self.var_map = dict(var_map)
        self.pending: list[bytes] = []

    def write(self, _ep, payload: bytes, timeout=5000) -> int:
        cmd = payload.decode("ascii")
        if cmd == "getvar:all":
            self.pending = list(self.all_frames)
        elif cmd.startswith("getvar:"):
            key = cmd[len("getvar:"):]
            self.pending = [self.var_map.get(key, b"FAILunknown var")]
        else:
            self.pending = [b"FAILunsupported"]
        return len(payload)

    def read(self, _ep, _size: int, timeout=2500) -> bytes:
        if not self.pending:
            raise RuntimeError("No response queued")
        return self.pending.pop(0)


class DeviceReportTests(unittest.TestCase):
    def test_fastboot_getvar_all_handles_supported_and_unsupported_lk(self):
        supported_dev = FakeFastbootDevice(
            all_frames=[
                b"INFO(bootloader) product: DOEBRITE",
                b"INFO(bootloader) SerialNo: G091470502050ABC",
                b"INFO(bootloader) serialno: G091470502050ABC",
                b"INFO(bootloader) partition-size:boot_a: 0xf40000",
                b"INFO(bootloader) version-bootloader: 0.5",
                b"OKAY",
            ],
            var_map={
                "product": b"OKAYDOEBRITE",
                "lk_build_desc": ("OKAY" + lk.EXPECTED_DOEBRITE_LK_BUILD).encode("ascii"),
                "unlock_status": b"OKAYfalse",
                "max-download-size": b"OKAY0x8000000",
                "serialno": b"OKAYG091470502050ABC",
            },
        )
        info = lk.getvar_all(device=supported_dev)
        self.assertEqual(info["board"], "doebrite")
        self.assertFalse(info["desynced"])
        self.assertTrue(info["ram_recovery_supported"])
        self.assertIsNone(info["unsupported_reason"])
        self.assertEqual(info["vars"]["version-bootloader"], "0.5")
        self.assertEqual(info["vars"]["partition-size:boot_a"], "0xf40000")
        self.assertNotIn("SerialNo", info["vars"])
        self.assertIn("serialno", info["vars"])

        # Missing unlock_status must fail the locked-device gate (matching lk.gates()).
        no_unlock_dev = FakeFastbootDevice(
            all_frames=[b"INFOproduct: DOEBRITE", b"OKAY"],
            var_map={
                "product": b"OKAYDOEBRITE",
                "lk_build_desc": ("OKAY" + lk.EXPECTED_DOEBRITE_LK_BUILD).encode("ascii"),
            },
        )
        info_no_unlock = lk.getvar_all(device=no_unlock_dev)
        self.assertFalse(info_no_unlock["ram_recovery_supported"])
        self.assertIn("unlock_status", info_no_unlock["unsupported_reason"])

        # 512+ INFO frames without terminal OKAY/FAIL must stop probing (no shifted replies).
        desync_dev = FakeFastbootDevice(
            all_frames=[b"INFOx: 1"] * 513 + [b"INFOserialno: G091470502050LEAK"],
            var_map={"product": b"OKAYDOEBRITE"},
        )
        info_desync = lk.getvar_all(device=desync_dev)
        self.assertTrue(info_desync["desynced"])
        self.assertEqual(info_desync["probed"], {})
        self.assertFalse(info_desync["ram_recovery_supported"])

        unsupported_dev = FakeFastbootDevice(
            all_frames=[
                b"INFOproduct: CRUMPET",
                b"INFOserialno: G091470502050XYZ",
                b"OKAY",
            ],
            var_map={
                "product": b"OKAYCRUMPET",
                "lk_build_desc": b"OKAYabc1234-20240101_000000",
                "unlock_status": b"OKAYfalse",
            },
        )
        info2 = lk.getvar_all(device=unsupported_dev)
        self.assertEqual(info2["board"], "crumpet")
        self.assertFalse(info2["ram_recovery_supported"])
        self.assertIn("abc1234-20240101_000000", info2["unsupported_reason"])

        with patch.object(lk, "getvar_all", return_value=info2):
            self.assertEqual(runner.main(["--getvar-all"]), 0)

    def test_build_report_redacts_secrets_and_extracts_technical_info(self):
        secret_dsn = "G091470502050A0H"
        secret_mac = "AA:BB:CC:DD:EE:FF"
        secret_mac_sec = "SUPERSECRETKEY1234"
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "backup"
            out.mkdir()
            idme_raw = _make_idme_partition([
                ("board_id", b"0004000000000000"),
                ("product_name", b"doebrite"),
                ("fos_flags", b"0"),
                ("serial", secret_dsn.encode("ascii")),
                ("mac_addr", b"AABBCCDDEEFF"),
                ("mac_sec", secret_mac_sec.encode("ascii")),
                ("device_type_id", b"A3RMGO6APIAGO6"),
            ], block_index=4)
            (out / "mtd6-idme_nand.bin").write_bytes(idme_raw)
            (out / "mtd2-lk_a.bin").write_bytes(_make_lk_partition(b"6f7225e-20230406_233331"))
            (out / "mtd3-lk_b.bin").write_bytes(_make_lk_partition(b"6f7225e-20230406_233331"))
            (out / "mtd0-brhgptpl_0.bin").write_bytes(_make_gpt_boot0(0xF40, 0xF40))
            (out / "proc-mtd.txt").write_text('dev: size erasesize name\nmtd0: 00040000 00040000 "brhgptpl_0"\n')

            fb_data = {
                "fastboot": {
                    "getvar_all_status": "OKAY",
                    "product": "DOEBRITE",
                    "lk_build_desc": "6f7225e-20230406_233331",
                    "unlock_status": "false",
                    "board": "doebrite",
                    "expected_lk_build": "6f7225e-20230406_233331",
                    "ram_recovery_supported": True,
                    "unsupported_reason": f"debug ref {secret_dsn} / AABBCCDDEEFF",
                    "vars": {
                        "hardware": "unit AABBCCDDEEFF",
                        "product": "DOEBRITE",
                        "serialno": secret_dsn,
                        "wifi_mac": secret_mac,
                    },
                    "probed": {"product": "DOEBRITE", "serialno": secret_dsn},
                    "getvar_all_lines": [
                        f"(bootloader) hardware: unit AABBCCDDEEFF",
                        f"(bootloader) serialno: {secret_dsn}",
                        f"(bootloader) product: DOEBRITE",
                        f"(bootloader) note: mac={secret_mac} sec={secret_mac_sec}",
                    ],
                }
            }

            report = dr.build_report(out, fastboot_data=fb_data, privacy=False)
            txt = (out / "device-report.txt").read_text(encoding="utf-8")
            js_raw = (out / "device-report.json").read_text(encoding="utf-8")

            for secret in (secret_dsn, secret_mac, "AABBCCDDEEFF", secret_mac_sec, "A3RMGO6APIAGO6"):
                self.assertNotIn(secret, txt)
                self.assertNotIn(secret, js_raw)

            self.assertEqual(report["idme"]["active_block_offsets"], ["0x100000"])
            self.assertEqual(report["idme"]["safe_fields"]["board_id"], "0004000000000000")
            self.assertEqual(report["lk"]["lk_a"]["detected_build_strings"], ["6f7225e-20230406_233331"])
            self.assertTrue(report["lk"]["lk_a_equals_lk_b"])
            self.assertEqual(report["gpt"]["boot_slot_layout"], "stock-15.25MiB")
            self.assertTrue(report["gpt"]["header_crc_ok"])
            self.assertTrue(report["gpt"]["entries_crc_ok"])

    def test_privacy_backup_sanitizes_all_retained_partitions_and_logs(self):
        names = ("idme_nand", "brhgptpl_0", "tee1", "tee2", "boot_a", "boot_b", "persist", "userdata", "misc")
        secret_dsn = "G091470502050A0H"
        secret_mac = "11:22:33:44:55:66"
        secret_mac_compact = "112233445566"
        secret_key = "MYPRIVATEKEY999"
        secret_adb_comment = "alice@workstation-priv"

        idme_bytes = _make_idme_block([
            ("board_id", b"0004000000000000"),
            ("product_name", b"doebrite"),
            ("serial", secret_dsn.encode("ascii")),
            ("mac_addr", secret_mac_compact.encode("ascii")),
            ("mac_sec", secret_key.encode("ascii")),
        ])
        fdt_bytes = _make_synthetic_fdt({
            "/": {"compatible": b"amzn,crumpet-pvt\0", "model": b"Amazon Crumpet\0"},
            "/chosen": {"bootargs": f"console=ttyMT0 androidboot.serialno={secret_dsn}\0".encode("ascii")},
            "/idme": {
                "board_id": b"0004000000000000\0",
                "serial": secret_dsn.encode("ascii") + b"\0",
                "mac_addr": secret_mac_compact.encode("ascii") + b"\0",
            },
        })
        patched_tee1 = (b"\xAA" * 64 + fdt_bytes).ljust(4096, b"\xff")
        root_adb_boot = _make_android_boot(
            {"root-adb/host-adb.pub": f"QAAA{'A' * 64} {secret_adb_comment}\n".encode("ascii")},
            cmdline=f"androidboot.serialno={secret_dsn}".encode("ascii"),
        )
        stock_boot = _make_android_boot({"init": b"#!/sbin/sh\n"})
        part_payloads = {
            "idme_nand": idme_bytes,
            "brhgptpl_0": b"GPT0" * 1024,
            "tee1": patched_tee1,
            "tee2": b"TEE2" * 1024,
            "boot_a": root_adb_boot,
            "boot_b": stock_boot,
            "persist": b"PERSIST_PRIVATE!",
            "userdata": b"USERDATA_PRIVATE",
            "misc": b"MISC" * 1024,
        }
        table = "dev: size erasesize name\n" + "\n".join(
            f'mtd{i}: {len(part_payloads[name]):08x} 00000004 "{name}"' for i, name in enumerate(names)
        )

        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "privacy-backup"

            def fake_capture(adb, *parts):
                cmd = parts[-1]
                if parts == ("get-state",):
                    return b"recovery"
                if cmd == "getprop ro.product.device":
                    return b"doebrite"
                if cmd == "getprop ro.echo.recovery":
                    return b"mini-1"
                if cmd == "id -u":
                    return b"0"
                if cmd == "cat /proc/mtd":
                    return table.encode()
                if cmd == "cat /dev/mtd/mtd0":
                    return idme_bytes
                if cmd == "cat /sys/firmware/fdt":
                    return fdt_bytes
                if cmd == "cat /proc/mounts":
                    return b"rootfs / rootfs rw 0 0\n"
                if cmd == "getprop":
                    return f"[ro.serialno]: [{secret_dsn}]\n[ro.product.device]: [doebrite]\n".encode()
                if cmd == "dmesg":
                    return f"androidboot.serialno={secret_dsn} mac={secret_mac} bt_mac={secret_mac_compact} key={secret_key}\n".encode()
                if cmd.startswith("for n in size erasesize"):
                    return b"bad_blocks=0\n"
                return b"DATA"

            def fake_copy(adb, device, size, destination):
                idx = int(device.rsplit("mtd", 1)[1])
                raw = part_payloads[names[idx]]
                destination.write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()

            with patch.object(backup, "capture", side_effect=fake_capture), \
                    patch.object(backup, "copy_partition", side_effect=fake_copy):
                args = SimpleNamespace(adb="adb", serial=secret_dsn, output=output, privacy=True)
                backup.backup(args)

            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["state"], "complete")
            self.assertEqual(manifest["backup_type"], "privacy")
            self.assertFalse(manifest["restorable"])
            self.assertTrue(manifest["sanitized"])
            self.assertIsNone(manifest["idme_sha256"])
            self.assertEqual(manifest["adb_serial"], "<REDACTED>")
            self.assertEqual(set(manifest["excluded_partitions"]), {"persist", "userdata"})
            self.assertEqual(set(manifest["sanitized_partitions"]), {"idme_nand", "tee1", "boot_a"})
            self.assertTrue((output / backup.PRIVACY_SENTINEL_NAME).is_file())
            self.assertTrue((output / "mtd0-idme_nand.sanitized.bin").is_file())
            self.assertTrue((output / "mtd2-tee1.sanitized.bin").is_file())
            self.assertTrue((output / "mtd4-boot_a.sanitized.bin").is_file())
            self.assertTrue((output / "mtd5-boot_b.bin").is_file())
            self.assertTrue((output / "recovery.sanitized.dtb").is_file())
            self.assertFalse((output / "recovery.dtb").exists())

            # Sanitized idme_nand remains parseable and preserves board_id/product_name while zeroing secrets.
            san_idme = idme_records((output / "mtd0-idme_nand.sanitized.bin").read_bytes())
            self.assertEqual(san_idme["board_id"]["value"], b"0004000000000000")
            self.assertEqual(san_idme["product_name"]["value"], b"doebrite")
            self.assertEqual(san_idme["serial"]["value"], b"\x00" * len(secret_dsn))
            self.assertEqual(san_idme["mac_sec"]["value"], b"\x00" * len(secret_key))

            # Sanitized boot_a has host-adb.pub scrubbed inside its gzip ramdisk.
            san_boot_a = (output / "mtd4-boot_a.sanitized.bin").read_bytes()
            ks, _, rs, _, _, _, _, pg = struct.unpack_from("<8I", san_boot_a, 8)
            rd_off = pg + ((ks + pg - 1) // pg) * pg
            rd_cpio = gzip.decompress(san_boot_a[rd_off:rd_off + rs])
            self.assertIn(b"<REDACTED_HOST_ADB_PUB>", rd_cpio)
            self.assertNotIn(secret_adb_comment.encode(), rd_cpio)

            # Untouched stock boot_b stays byte-identical.
            self.assertEqual((output / "mtd5-boot_b.bin").read_bytes(), stock_boot)

            # Zero-secret sweep across EVERY file in the privacy backup directory (binary and text).
            for fpath in output.rglob("*"):
                if not fpath.is_file():
                    continue
                blob = fpath.read_bytes()
                for secret in (secret_dsn, secret_mac, secret_mac_compact, secret_key, secret_adb_comment):
                    self.assertNotIn(secret.encode("ascii"), blob, f"Secret {secret!r} leaked in {fpath.name}")

    def test_privacy_backup_cannot_be_restored_or_flashed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Normal full backup directory is allowed.
            full_dir = root / "full-backup"
            full_dir.mkdir()
            (full_dir / "manifest.json").write_text(json.dumps({
                "state": "complete", "backup_type": "full", "restorable": True, "sanitized": False,
            }))
            (full_dir / "mtd13-boot_a.bin").write_bytes(b"BOOT")
            backup.assert_restorable_backup(full_dir)
            backup.assert_restorable_backup(full_dir / "mtd13-boot_a.bin")

            # 2. Privacy backup directory is rejected by sentinel, manifest, and .sanitized. filename.
            priv_dir = root / "privacy-backup"
            priv_dir.mkdir()
            (priv_dir / backup.PRIVACY_SENTINEL_NAME).write_text(backup.PRIVACY_SENTINEL_TEXT)
            (priv_dir / "manifest.json").write_text(json.dumps({
                "state": "complete", "backup_type": "privacy", "restorable": False, "sanitized": True,
            }))
            (priv_dir / "boot.img").write_bytes(b"FAKE")
            (priv_dir / "system.img").write_bytes(b"FAKE")
            (priv_dir / "transaction.json").write_text(json.dumps({"state": "rollback-required", "dirty": ["bootchain"]}))
            (priv_dir / "mtd0-idme_nand.sanitized.bin").write_bytes(b"SAN")

            with self.assertRaisesRegex(ValueError, "privacy backup"):
                backup.assert_restorable_backup(priv_dir)
            with self.assertRaisesRegex(ValueError, "sanitized"):
                backup.assert_restorable_backup(priv_dir / "mtd0-idme_nand.sanitized.bin")

            # Even if someone deletes the sentinel file, manifest.json still blocks restore.
            (priv_dir / backup.PRIVACY_SENTINEL_NAME).unlink()
            with self.assertRaisesRegex(ValueError, "non-restorable privacy backup"):
                backup.assert_restorable_backup(priv_dir)

            # Even if someone also deletes manifest.json, the .sanitized.bin filename still blocks restore.
            (priv_dir / "manifest.json").unlink()
            with self.assertRaisesRegex(ValueError, "sanitized"):
                backup.assert_restorable_backup(priv_dir)

            # Re-add manifest & sentinel and verify install_transaction and install_slot refuse to use it.
            (priv_dir / backup.PRIVACY_SENTINEL_NAME).write_text(backup.PRIVACY_SENTINEL_TEXT)
            (priv_dir / "manifest.json").write_text(json.dumps({
                "state": "complete", "backup_type": "privacy", "restorable": False, "sanitized": True,
            }))
            with self.assertRaisesRegex(ValueError, "privacy backup"):
                install_transaction.Transaction(
                    SimpleNamespace(adb="adb", serial="test", work=priv_dir), resume=True
                )
            with self.assertRaisesRegex(ValueError, "privacy backup"):
                install_transaction.run(
                    SimpleNamespace(adb="adb", serial="test", images=priv_dir, config=None, work=root / "tx")
                )
            with self.assertRaisesRegex(ValueError, "privacy backup"):
                install_slot.install(
                    SimpleNamespace(adb="adb", serial="test", images=priv_dir), {}
                )

    def test_readonly_backup_requires_readonly_recovery_and_zero_mounts(self):
        names = ("idme_nand", "brhgptpl_0", "tee1", "tee2", "boot_a", "boot_b", "persist", "userdata", "misc")
        idme_bytes = _make_idme_block([("board_id", b"0004000000000000")])
        table = "dev: size erasesize name\n" + "\n".join(
            f'mtd{i}: {(len(idme_bytes) if name == "idme_nand" else 4):08x} 00000004 "{name}"' for i, name in enumerate(names)
        )
        for ro_val, mounted, expect_ok in (("0", False, False), ("1", True, False), ("1", False, True)):
            with self.subTest(ro_val=ro_val, mounted=mounted), tempfile.TemporaryDirectory() as folder:
                output = Path(folder) / "ro-backup"
                shell_cmds = []

                def fake_capture(adb, *parts):
                    cmd = parts[-1]
                    if parts[0] == "shell":
                        shell_cmds.append(cmd)
                    if parts == ("get-state",):
                        return b"recovery"
                    if cmd == "getprop ro.product.device":
                        return b"crumpet"
                    if cmd == "getprop ro.echo.recovery":
                        return b"mini-1"
                    if cmd == "getprop ro.echo.readonly":
                        return ro_val.encode()
                    if cmd == "id -u":
                        return b"0"
                    if cmd == "cat /proc/mtd":
                        return table.encode()
                    if cmd == "cat /dev/mtd/mtd0":
                        return idme_bytes
                    if cmd == "cat /proc/mounts":
                        return b"/dev/ubi1_3 /data ubifs rw 0 0\n" if mounted else b"rootfs / rootfs rw 0 0\n"
                    if cmd.startswith("for n in size erasesize"):
                        return b"bad_blocks=0\n"
                    return b"DATA"

                def fake_copy(adb, device, size, destination):
                    destination.write_bytes(b"DATA")
                    return hashlib.sha256(b"DATA").hexdigest()

                with patch.object(backup, "capture", side_effect=fake_capture), \
                        patch.object(backup, "copy_partition", side_effect=fake_copy):
                    args = SimpleNamespace(adb="adb", serial="0123456789ABCDEF", output=output, privacy=True, readonly=True)
                    if expect_ok:
                        backup.backup(args)
                        self.assertFalse(any("sync" in c or "mount" in c for c in shell_cmds), shell_cmds)
                    else:
                        with self.assertRaises(ValueError):
                            backup.backup(args)

    def test_production_fdt_idme_subtree_and_devinfo_sanitized_everywhere(self):
        secret_dsn = "G091470502050A0H"
        secret_mac = "AABBCCDDEEFF"
        secret_short = "1234"  # < 6 chars: fallback sweep cannot catch this, subtree allowlist must!
        devinfo_blob = b"DEVINFO_FACTORY_HW_404_SECRET" + bytes(404 - 29)
        prod_fdt = _make_synthetic_fdt({
            "/": {"compatible": b"amzn,crumpet-pvt\0", "model": b"Amazon Crumpet\0"},
            "/chosen": {
                "bootargs": f"console=ttyMT0 androidboot.serialno={secret_dsn}\0".encode("ascii"),
                "atag,devinfo": devinfo_blob,
            },
            "/idme": {},
            "/idme/board_id": {"value": b"0004000000000000", "permission": struct.pack(">I", 0o444)},
            "/idme/serial": {"value": secret_dsn.encode("ascii"), "permission": struct.pack(">I", 0o444)},
            "/idme/mac_addr": {"value": secret_mac.encode("ascii"), "permission": struct.pack(">I", 0o444)},
            "/idme/pin": {"value": secret_short.encode("ascii"), "permission": struct.pack(">I", 0o400)},
        })

        # 1. Standalone FDT sanitizer (recovery.sanitized.dtb)
        san_fdt, ok = dr.sanitize_fdt_bytes(prod_fdt, {secret_dsn, secret_mac})
        self.assertTrue(ok)
        props = fb.fdt_properties(san_fdt)
        self.assertEqual(props["/idme/board_id"]["value"], b"0004000000000000")
        self.assertEqual(props["/idme/serial"]["value"], b"\x00" * len(secret_dsn))
        self.assertEqual(props["/idme/mac_addr"]["value"], b"\x00" * len(secret_mac))
        self.assertEqual(props["/idme/pin"]["value"], b"\x00" * len(secret_short))
        self.assertEqual(props["/chosen"]["atag,devinfo"], b"\x00" * len(devinfo_blob))
        self.assertNotIn(b"DEVINFO_FACTORY", san_fdt)
        self.assertNotIn(secret_short.encode("ascii"), san_fdt)

        # 2. Embedded FDT inside tee1 (in-place sanitizer)
        tee1_raw = (b"\xAA" * 64 + prod_fdt).ljust(4096, b"\xff")
        san_tee1, ok2, mod2 = dr.sanitize_tee1_bytes(tee1_raw, {secret_dsn, secret_mac})
        self.assertTrue(ok2)
        self.assertTrue(mod2)
        self.assertNotIn(secret_dsn.encode(), san_tee1)
        self.assertNotIn(secret_mac.encode(), san_tee1)
        self.assertNotIn(secret_short.encode(), san_tee1)
        self.assertNotIn(b"DEVINFO_FACTORY", san_tee1)
        self.assertIn(dr.PRIVACY_SANITIZED_MARKER, san_tee1)

        # 3. analyze_fdt extracts /idme/board_id/value
        fdt_info = dr.analyze_fdt(san_fdt, set())
        self.assertEqual(fdt_info["idme_board_id"], "0004000000000000")

    def test_doebrite_wrapped_root_adb_boot_image_is_sanitized_and_verified(self):
        import doebrite_bootchain as dbc
        secret_dsn = "G091470502050A0H"
        secret_comment = "bob@private-laptop"
        pub_key = f"QAAA{'B' * 64} {secret_comment}\n".encode("ascii")

        # Build a real Doebrite Stage-2 wrapped boot image via doebrite_bootchain.wrap_boot_image().
        inner_dtb = _make_synthetic_fdt({
            "/": {"compatible": b"amzn,doebrite\0", "model": b"Doebrite\0"},
            "/chosen": {
                "bootargs": f"console=ttyMT0 androidboot.serialno={secret_dsn}\0".encode("ascii"),
                "atag,devinfo": b"DOEBRITE_DEVINFO_SECRET" + bytes(40),
            },
            "/idme": {},
            "/idme/board_id": {"value": b"0004000000000000", "permission": struct.pack(">I", 0o444)},
            "/idme/serial": {"value": secret_dsn.encode("ascii"), "permission": struct.pack(">I", 0o444)},
        })
        kernel_hdr = bytearray(0x40)
        kernel_hdr[0x24:0x28] = bytes.fromhex("18286f01")
        kernel_with_dtb = bytes(kernel_hdr) + inner_dtb
        mtk_hdr = struct.pack("<II", 0x58881688, len(kernel_with_dtb)) + b"KERNEL\0".ljust(0x1F8, b"\x00")
        cpio = bytearray()
        cpio.extend(fb.newc_record("root-adb/host-adb.pub", pub_key, 0o100600))
        cpio.extend(fb.newc_record("init", b"#!/sbin/sh\n", 0o100755))
        cpio.extend(fb.newc_record("TRAILER!!!", b"", 0))
        rd = gzip.compress(bytes(cpio), compresslevel=9, mtime=0)
        page = 2048
        align = lambda n: ((n + page - 1) // page) * page
        ksec = mtk_hdr + kernel_with_dtb
        hdr = bytearray(page)
        hdr[0:8] = b"ANDROID!"
        struct.pack_into("<10I", hdr, 8, len(ksec), 0x40008000, len(rd), 0x44000000, 0, 0, 0x4E000000, page, 0, 0)
        hdr[64:64 + 32] = f"androidboot.serialno={secret_dsn}".encode("ascii")[:32]
        inner_android = bytes(hdr + ksec.ljust(align(len(ksec)), b"\0") + rd.ljust(align(len(rd)), b"\0"))

        lk_img = bytearray(0x180000)
        struct.pack_into("<II8s", lk_img, 0, dbc.LK_MAGIC, dbc.LK_DSIZE, b"lk\0\0\0\0\0\0")
        lk_img[0x200:0x200 + dbc.LK_DSIZE] = bytes((i * 11 + 3) & 0xFF for i in range(dbc.LK_DSIZE))
        lk_sha = hashlib.sha256(lk_img[0x200:0x200 + dbc.LK_DSIZE]).hexdigest()

        with patch.object(dbc, "LK_BODY_SHA256", lk_sha), \
                patch.object(dbc, "_select_doebrite_dtb", return_value=inner_dtb):
            wrapped, manifest = dbc.wrap_boot_image(inner_android, bytes(lk_img), "b")

        san, ok, mod = dr.sanitize_boot_image_bytes(wrapped, {secret_dsn})
        self.assertTrue(ok)
        self.assertTrue(mod)
        self.assertTrue(san.startswith(dr.SANBOOT_MAGIC))
        self.assertIn(dr.PRIVACY_SANITIZED_MARKER, san[:4096])
        self.assertNotIn(secret_dsn.encode(), san)
        self.assertNotIn(b"DOEBRITE_DEVINFO_SECRET", san)

        # Decompress the ramdisk inside the sanitized Doebrite container and verify host-adb.pub was scrubbed.
        cmd = san[64:576].split(b"\0", 1)[0].decode("ascii")
        m_initrd = dr.INITRD_RE.search(cmd)
        self.assertIsNotNone(m_initrd)
        ram_abs = dr.DOEBRITE_PAYLOAD_OFFSET + (int(m_initrd.group(1), 0) - dr.DOEBRITE_STAGING_ADDR)
        rd_len = int(m_initrd.group(2), 0)
        decompressed = gzip.decompress(san[ram_abs:ram_abs + rd_len])
        self.assertIn(b"<REDACTED_HOST_ADB_PUB>\n", decompressed)
        self.assertNotIn(secret_comment.encode(), decompressed)
        self.assertNotIn(b"QAAA", decompressed)

        # Renamed copy of sanitized boot image in a clean folder is STILL rejected by assert_restorable_backup!
        with tempfile.TemporaryDirectory() as td:
            clean_boot = Path(td) / "boot.img"
            clean_boot.write_bytes(san)
            with self.assertRaisesRegex(ValueError, "sanitized"):
                backup.assert_restorable_backup(clean_boot)
            with self.assertRaisesRegex(ValueError, "sanitized"):
                backup.assert_restorable_backup(Path(td))

    def test_sanitizer_fails_closed_on_corrupt_gzip_and_malformed_fdt_and_wipes_idme_slack(self):
        # 1. Corrupt gzip ramdisk in Android boot image must fail closed (ok=False).
        bad_boot = bytearray(_make_android_boot({"init": b"#!/sbin/sh\n"}))
        ks, _, rs, _, _, _, _, pg = struct.unpack_from("<8I", bad_boot, 8)
        rd_off = pg + ((ks + pg - 1) // pg) * pg
        bad_boot[rd_off + 2:rd_off + rs] = b"\xDE\xAD" * ((rs - 2) // 2)
        san, ok, _ = dr.sanitize_boot_image_bytes(bytes(bad_boot), set())
        self.assertFalse(ok)
        self.assertEqual(san, b"")

        # 2. Malformed FDT header in tee1 must fail closed (ok=False).
        bad_fdt = struct.pack(">IIIIIIIIII", 0xD00DFEED, 256, 40, 200, 40, 17, 16, 0, 16, 9999) + b"\x00" * 216
        san_t, ok_t, _ = dr.sanitize_tee1_bytes(b"\x00" * 64 + bad_fdt, set())
        self.assertFalse(ok_t)
        self.assertEqual(san_t, b"")

        # 3. Stale secrets in inactive IDME erase blocks and trailing slack space must be wiped.
        stale_secret = b"STALE_OLD_BLOCK_SECRET_999"
        slack_secret = b"SLACK_AFTER_RECORDS_888"
        raw_idme = bytearray(_make_idme_partition([
            ("board_id", b"0004000000000000"),
            ("serial", b"G091470502050A0H"),
        ], block_index=4))
        raw_idme[0x100:0x100 + len(stale_secret)] = stale_secret
        raw_idme[4 * 0x40000 + 0x2000:4 * 0x40000 + 0x2000 + len(slack_secret)] = slack_secret
        san_idme, ok_i = dr.sanitize_idme_bytes(bytes(raw_idme))
        self.assertTrue(ok_i)
        self.assertNotIn(stale_secret, san_idme)
        self.assertNotIn(slack_secret, san_idme)
        self.assertNotIn(b"G091470502050A0H", san_idme)
        self.assertEqual(idme_records(san_idme)["board_id"]["value"], b"0004000000000000")

    def test_privacy_backup_atomic_staging_and_idme_fail_closed_and_report_retains_adb_secrets(self):
        names = ("idme_nand", "brhgptpl_0", "tee1", "tee2", "boot_a", "boot_b", "persist", "userdata", "misc")
        secret_dsn = "G091470502050A0H"
        secret_mac_sec = "UNIQUE_MAC_SEC_TOKEN_777"
        raw_idme = _make_idme_block([
            ("board_id", b"0004000000000000"),
            ("serial", secret_dsn.encode("ascii")),
            ("mac_sec", secret_mac_sec.encode("ascii")),
        ])
        table = "dev: size erasesize name\n" + "\n".join(
            f'mtd{i}: {(len(raw_idme) if name == "idme_nand" else 4):08x} 00000004 "{name}"' for i, name in enumerate(names)
        )

        # 1. Mid-backup failure leaves ZERO files in destination directory.
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "priv-fail"

            def fake_cap(adb, *parts):
                cmd = parts[-1]
                if parts == ("get-state",): return b"recovery"
                if cmd == "getprop ro.product.device": return b"doebrite"
                if cmd == "getprop ro.echo.recovery": return b"mini-1"
                if cmd == "id -u": return b"0"
                if cmd == "cat /proc/mtd": return table.encode()
                if cmd == "cat /dev/mtd/mtd0": return raw_idme
                if cmd == "cat /proc/mounts": return b"rootfs / rootfs rw 0 0\n"
                if cmd.startswith("for n in size erasesize"): return b"bad_blocks=0\n"
                return b"DATA"

            def fail_on_tee1(adb, device, size, dest):
                if device.endswith("mtd2"):
                    dest.with_suffix(dest.suffix + ".partial").write_bytes(b"RAW_SENSITIVE_PARTIAL")
                    raise ValueError("simulated short read")
                dest.write_bytes(b"DATA")
                return hashlib.sha256(b"DATA").hexdigest()

            with patch.object(backup, "capture", side_effect=fake_cap), \
                    patch.object(backup, "copy_partition", side_effect=fail_on_tee1):
                with self.assertRaises(ValueError):
                    backup.backup(SimpleNamespace(adb="adb", serial=secret_dsn, output=out, privacy=True))
            self.assertFalse(out.exists())
            self.assertEqual(list(Path(td).iterdir()), [])

        # 2. Corrupt idme_nand in privacy mode excludes tee1/boot_a/boot_b (fail closed).
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "priv-corrupt-idme"
            bad_idme = b"\x00" * 64
            bad_table = "dev: size erasesize name\n" + "\n".join(
                f'mtd{i}: {(len(bad_idme) if name == "idme_nand" else 4):08x} 00000004 "{name}"' for i, name in enumerate(names)
            )

            def fake_cap_bad(adb, *parts):
                cmd = parts[-1]
                if parts == ("get-state",): return b"recovery"
                if cmd == "getprop ro.product.device": return b"doebrite"
                if cmd == "getprop ro.echo.recovery": return b"mini-1"
                if cmd == "id -u": return b"0"
                if cmd == "cat /proc/mtd": return bad_table.encode()
                if cmd == "cat /dev/mtd/mtd0": return bad_idme
                if cmd == "cat /proc/mounts": return b"rootfs / rootfs rw 0 0\n"
                return b"DATA"

            def fake_copy_ok(adb, device, size, dest):
                dest.write_bytes(b"DATA")
                return hashlib.sha256(b"DATA").hexdigest()

            with patch.object(backup, "capture", side_effect=fake_cap_bad), \
                    patch.object(backup, "copy_partition", side_effect=fake_copy_ok):
                backup.backup(SimpleNamespace(adb="adb", serial="0123456789ABCDEF", output=out, privacy=True))
            manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertTrue({"idme_nand", "tee1", "boot_a", "boot_b", "persist", "userdata"} <= set(manifest["excluded_partitions"]))

        # 3. build_report(privacy=True) with only .sanitized.bin IDME on disk still reads raw IDME via ADB
        #    so secrets in recovery cmdline are redacted before writing device-report.txt/json.
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "priv-report"
            out.mkdir()
            san_idme, ok = dr.sanitize_idme_bytes(raw_idme)
            self.assertTrue(ok)
            (out / "mtd0-idme_nand.sanitized.bin").write_bytes(san_idme)

            def fake_adb(adb_prefix, *parts, timeout=30):
                cmd = parts[-1]
                if cmd == "cat /proc/mtd":
                    return table.encode()
                if cmd == "cat /dev/mtd/mtd0":
                    return raw_idme
                if cmd == "cat /proc/cmdline":
                    return f"console=ttyMT0 custom_tok={secret_mac_sec} androidboot.serialno={secret_dsn}".encode()
                if cmd == "getprop ro.echo.readonly":
                    return b"1"
                if cmd == "getprop ro.product.device":
                    return b"doebrite"
                return b""

            with patch.object(dr, "_adb_capture", side_effect=fake_adb):
                dr.build_report(out, adb_path="adb", serial="0123456789ABCDEF", privacy=True)
            txt = (out / "device-report.txt").read_text(encoding="utf-8")
            js = (out / "device-report.json").read_text(encoding="utf-8")
            self.assertNotIn(secret_mac_sec, txt)
            self.assertNotIn(secret_mac_sec, js)
            self.assertNotIn(secret_dsn, txt)

            # Without ADB (no raw IDME available), free-form cmdline/bootargs fail closed.
            rep_no_adb = dr.build_report(out, privacy=True)
            self.assertEqual(rep_no_adb["backup_type"], "privacy")

    def test_fastboot_desync_timeout_colon_values_and_readonly_finish_and_malformed_manifest(self):
        # 1. Desynced Fastboot session MUST NEVER report ram_recovery_supported=True even with all 3 vars in INFO.
        desync_dev = FakeFastbootDevice(
            all_frames=[
                b"INFOproduct: DOEBRITE",
                ("INFOlk_build_desc: " + lk.EXPECTED_DOEBRITE_LK_BUILD).encode("ascii"),
                b"INFOunlock_status: false",
            ] + [b"INFOx: 1"] * 512,
            var_map={},
        )
        info = lk.getvar_all(device=desync_dev)
        self.assertTrue(info["desynced"])
        self.assertFalse(info["ram_recovery_supported"])

        # 2. try_getvar timeout raises RuntimeError and stops later probes.
        class TimeoutProbeDevice(FakeFastbootDevice):
            def write(self, _ep, payload: bytes, timeout=5000) -> int:
                self.pending = []
                return len(payload)

            def read(self, _ep, _size: int, timeout=2500) -> bytes:
                return b"INFOstill-busy"

        tdev = TimeoutProbeDevice(all_frames=[b"OKAY"], var_map={"product": b"OKAYDOEBRITE"})
        with self.assertRaises(RuntimeError):
            lk.try_getvar(tdev, "unknown_hang", timeout_ms=20)

        # 3. Colon-containing secret value splits at FIRST colon (key=serialno, val=PRIVATE12345:suffix).
        fb_colon = {
            "fastboot": {
                "getvar_all_status": "OKAY",
                "vars": {},
                "probed": {},
                "getvar_all_lines": [
                    "(bootloader) serialno:PRIVATE12345:suffix",
                    "(bootloader) note: leaked PRIVATE12345:suffix here",
                    "(bootloader) partition-size:boot_a: 0xf40000",
                ],
            }
        }
        cleaned = dr.sanitize_fastboot(fb_colon, set())
        self.assertNotIn("PRIVATE12345", json.dumps(cleaned))
        self.assertNotIn(":suffix", json.dumps(cleaned))
        self.assertEqual(lk._parse_getvar_info_line("(bootloader) serialno:PRIVATE12345:suffix"),
                         ("serialno", "PRIVATE12345:suffix"))
        self.assertEqual(lk._parse_getvar_info_line("(bootloader) partition-size:boot_a: 0xf40000"),
                         ("partition-size:boot_a", "0xf40000"))

        # 4. Malformed manifest.json fails closed in assert_restorable_backup.
        with tempfile.TemporaryDirectory() as td:
            bad_dir = Path(td) / "bad-manifest"
            bad_dir.mkdir()
            (bad_dir / "manifest.json").write_text("{not-json", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "malformed manifest.json"):
                backup.assert_restorable_backup(bad_dir)

        # 5. finish_install.finish(..., readonly=True) skips sync/umount and refuses mounted NAND.
        import finish_install
        cmds = []

        def fake_fin_cap(adb, *parts):
            cmd = parts[-1]
            cmds.append(cmd)
            if parts == ("get-state",): return b"recovery"
            if cmd == "getprop ro.product.device": return b"doebrite"
            if cmd == "getprop ro.echo.recovery": return b"mini-1"
            if cmd == "getprop ro.echo.readonly": return b"1"
            if cmd == "id -u": return b"0"
            if cmd == "cat /proc/mounts": return b"rootfs / rootfs rw 0 0\n"
            if cmd == "devices": return b"List of devices attached\n"
            return b""

        run_cmds = []

        def fake_fin_run(cmd, **_kw):
            run_cmds.append(cmd)
            if cmd[-1] == "poweroff -f || reboot -p":
                return SimpleNamespace(returncode=255, stderr=b"")
            return SimpleNamespace(returncode=1, stderr=b"")

        with patch.object(finish_install, "capture", side_effect=fake_fin_cap), \
                patch.object(finish_install.subprocess, "run", side_effect=fake_fin_run):
            finish_install.finish(["adb", "-s", "TEST"], readonly=True)
        self.assertFalse(any(c == "sync" or c.startswith("umount ") for c in cmds), cmds)
        self.assertTrue(any(c[-1] == "poweroff -f || reboot -p" for c in run_cmds), run_cmds)

        # 6. --fastboot-summary-stdin CLI scrubs secrets and emits valid JSON.
        import io
        raw_payload = json.dumps({
            "fastboot": {
                "product": "DOEBRITE",
                "lk_build_desc": "abc",
                "board": "doebrite",
                "ram_recovery_supported": False,
                "unsupported_reason": "bad G091470502050A0H",
                "vars": {"SerialNo": "G091470502050A0H", "serialno": "G091470502050A0H"},
            }
        })
        buf = io.StringIO()
        with patch.object(sys, "stdin", io.StringIO(raw_payload)), \
                patch.object(sys, "stdout", buf):
            self.assertEqual(dr.main(["--fastboot-summary-stdin"]), 0)
        summary = json.loads(buf.getvalue())
        self.assertEqual(summary["product"], "DOEBRITE")
        self.assertNotIn("G091470502050A0H", summary["unsupported_reason"])

    def test_mode0_unknown_firmware_notice(self):
        import contextlib
        import io
        import firmware_profile as fp
        import lk_profiles
        sha = lambda b: hashlib.sha256(b).hexdigest()

        def mtk(name, body, size=0):
            return (struct.pack("<II32s", 0x58881688, len(body), name).ljust(0x200, b"\xff") + body).ljust(size, b"\xff")

        def boot0(gfh, mark):
            img = bytearray(b"\x11" * 0x2000 + bytes(0x3E000))
            img[0x8000:0x8004] = b"MMM\x01"
            struct.pack_into("<I", img, 0x8020, gfh)
            img[0x8000 + gfh - 32:0x8000 + gfh] = mark * 32
            return bytes(img)

        lk_ok, lk_bad = (mtk(b"lk", bytes(600) + b, lk_profiles.LK_PARTITION_SIZE)
                         for b in (b"6f7225e-20230407_002912", b"df24712-20210312_072713"))
        erased = b"\xff" * lk_profiles.LK_PARTITION_SIZE
        donor, stock, unseen = boot0(0x24890, b"d"), boot0(0x24A84, b"s"), boot0(0x24A84, b"u")
        end = 0x8000 + 0x24890
        patched = donor[:end] + stock[end:]
        tee71, tee48, tee_bad = (mtk(b"atf", a * 64) + mtk(b"tee", a * 64) for a in (b"a", b"b", b"c"))
        size = fp.STOCK_REF["tee2_size"]

        def profile(name, b0, gfh, tee):
            return {"name": name, "boot0_gfh_end": 0x8000 + gfh, "boot0_tail_sha256": sha(b0[0x8000:]),
                    "boot0_after_donor_sha256": sha(b0[end:]), "tee2_atf_offset": 0, "tee2_atf_size": 64,
                    "tee2_atf_sha256": sha(tee[:0x240]), "tee2_tee_offset": 0x240, "tee2_tee_size": 64,
                    "tee2_tee_sha256": sha(tee[0x240:])}

        profiles = [profile("ns6571", stock, 0x24A84, tee71), profile("ns6548", donor, 0x24890, tee48)]
        body = lk_ok[0x200:0x200 + 623]
        known = lk_profiles.LKProfile("crumpet", "6f7225e-20230407_002912", "s", len(body), sha(body), {})
        cases = (
            ("stock", erased, lk_ok, stock, tee71, []),
            ("patched", erased, lk_ok, patched, tee71, []),
            ("unknown", lk_bad, lk_ok, unseen, tee_bad, ["lk_a", "brhgptpl_0", "tee2"]),
            ("combination", lk_ok, lk_ok, donor, tee71, ["brhgptpl_0+tee2"]),
        )
        with patch.dict(lk_profiles.BOARD_PROFILES, crumpet=(known,)), \
                patch.object(fp, "get_stock_profiles", return_value=profiles), \
                patch.dict(fp.STOCK_REF, boot0_brlyt_sha256=sha(b"\x11" * 0x2000)), \
                patch.object(dr, "_probe_adb_raw_idme", return_value=None), \
                patch.object(dr, "probe_recovery_readonly", return_value=({"device": "crumpet", "active_slot": "b"}, None, None)):
            for name, lk_a, lk_b, b0, tee2, expected in cases:
                for kind, hint in (("full", "creating a sanitized privacy backup"), ("privacy", "already sanitized")):
                    with self.subTest(case=name, kind=kind), tempfile.TemporaryDirectory() as td:
                        out = Path(td)
                        for fn, data in (("mtd2-lk_a.bin", lk_a), ("mtd3-lk_b.bin", lk_b), ("mtd0-brhgptpl_0.bin", b0),
                                         ("mtd14-tee2.bin", tee2.ljust(size, b"\xff"))):
                            (out / fn).write_bytes(data)
                        (out / "manifest.json").write_text(json.dumps({"state": "complete", "backup_type": kind}), encoding="utf-8")
                        stdout = io.StringIO()
                        with contextlib.redirect_stdout(stdout):
                            self.assertEqual(dr.main(["--output", td, "--adb", "adb", "--serial", "x"] + ["--privacy"] * (kind == "privacy")), 0)
                        report = json.loads((out / "device-report.json").read_text(encoding="utf-8"))
                        self.assertEqual([f["component"] for f in report["unknown_firmware"]], expected)
                        for text in (stdout.getvalue(), (out / "device-report.txt").read_text(encoding="utf-8")):
                            self.assertEqual(hint in text, bool(expected))
                            self.assertEqual("echomt8167installer@gmail.com" in text, bool(expected))
                            self.assertEqual("df24712-20210312_072713" in text, name == "unknown")

    def test_stock_idme_defaults_and_echomuse_captures(self):
        default, other = b"0123456789abcdef" * 8, b"0123456789abcdee" * 8
        with patch.dict(dr.STOCK_IDME_DEFAULT_SHA256, bt_mfg=hashlib.sha256(default).hexdigest()):
            for value, secrets in ((default, set()), (other, {other.decode()})):
                idme = _make_idme_block([("board_id", b"0180001400020018"), ("bt_mfg", value), ("charger_det", b"00000000")])
                self.assertEqual(dr.collect_idme_secrets(idme), secrets)
                self.assertNotIn(value, dr.sanitize_idme_bytes(idme)[0])
        fdt = _make_synthetic_fdt({"/": {"compatible": b"amzn,crumpet-pvt\0"}, "/chosen": {
            "echomuse,lk-device-data": b"PRIVATE_DEVINFO", "echomuse,preloader-atags": b"PRIVATE_ATAGS"}})
        clean, ok = dr.sanitize_fdt_bytes(fdt)
        self.assertTrue(ok)
        self.assertNotIn(b"PRIVATE_", clean)

    def test_probe_recovery_scrubs_ubi_and_verifies_diag_mount_cleanup(self):
        secret = "SECRETVAL99"
        dsn = "G091470502050ABC"

        def make_capture(mounts_out, *, probe_timeout=False):
            seen = []
            def fake_capture(_adb, *parts, timeout=30):
                cmd = " ".join(parts)
                seen.append(cmd)
                if "ro.product.device" in cmd:
                    return b"crumpet\n"
                if "ro.echo.readonly" in cmd:
                    return b"0\n"
                if "/sys/class/ubi" in cmd:
                    return f"ubi1_0: name=vol-{dsn}-{secret} type=dynamic data_bytes=1024\n".encode()
                if "mktemp -d /tmp/diag-sys" in cmd:
                    return None if probe_timeout else b"ro.build.fingerprint=NS6575/8349N\n"
                if "for mp in /tmp/diag-sys.*" in cmd:
                    return b""
                if "cat /proc/mounts" in cmd:
                    return mounts_out
                return b""
            return fake_capture, seen

        # 1. Clean unmount + UBI secret/DSN scrubbing
        cap_ok, seen_ok = make_capture(b"tmpfs /tmp tmpfs rw 0 0\n")
        with patch.object(dr, "_adb_capture", side_effect=cap_ok):
            info, _, _ = dr.probe_recovery_readonly("adb", "ser", {secret})
        self.assertEqual(info["ubi_volumes"], ["ubi1_0: name=vol-<REDACTED_DSN>-<REDACTED> type=dynamic data_bytes=1024"])
        self.assertTrue(any("for mp in /tmp/diag-sys.*" in c for c in seen_ok))

        # 2. Timeout during slot probe + leftover mount in /proc/mounts -> fails closed
        cap_stuck, seen_stuck = make_capture(b"/dev/block/ubiblock1_0 /tmp/diag-sys.abc123 squashfs ro 0 0\n", probe_timeout=True)
        with patch.object(dr, "_adb_capture", side_effect=cap_stuck):
            with self.assertRaisesRegex(RuntimeError, "remained mounted"):
                dr.probe_recovery_readonly("adb", "ser", set())
        self.assertTrue(any("for mp in /tmp/diag-sys.*" in c for c in seen_stuck))

        # 3. Unreadable, empty, or malformed /proc/mounts after slot probe -> fails closed
        for bad_mounts in (None, b"", b"   \n", b"cat: /proc/mounts: Input/output error\n"):
            cap_bad, _ = make_capture(bad_mounts)
            with patch.object(dr, "_adb_capture", side_effect=cap_bad):
                with self.assertRaisesRegex(RuntimeError, "/proc/mounts cleanup"):
                    dr.probe_recovery_readonly("adb", "ser", set())


if __name__ == "__main__":
    unittest.main()
