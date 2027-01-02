"""Offline unit tests for test_fastboot."""
import gzip
import hashlib
import json
from pathlib import Path
from unittest.mock import patch
import struct
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_echo_fastboot as bundle
import lk_fastboot as lk
import run_echo_fastboot as runner

REPO = Path(__file__).resolve().parents[1]


def _old_mtd_ramdisk():
    body = bytearray(0x46550)
    body[0x2F88:0x2F90] = bytes.fromhex("07c0a0e17670a0e3")
    archive = bundle.newc_record("sbin/crumpet-mtd", bytes(body), 0o100755)
    archive += bundle.newc_record("TRAILER!!!", b"", 0)
    return gzip.compress(archive, 9, mtime=0)


class IndependentPayloadChecks(unittest.TestCase):
    def test_dummy_is_a_valid_tiny_newc_archive(self):
        dummy = bundle.minimal_ramdisk()
        raw = __import__("gzip").decompress(dummy)
        entries = list(bundle.cpio_entries(raw))
        self.assertEqual([name for name, _, _ in entries], ["default.prop", "init"])
        self.assertIn(b"TRAILER!!!", raw)
        self.assertLess(len(dummy), 200)
        self.assertIn(b"ro.secure=1", raw)
        self.assertNotIn(b"service.adb.root", raw)

    def test_project_owned_stage_assembles(self):
        import lk_stage_minimal
        code = lk_stage_minimal.assemble_stage()
        self.assertEqual(len(code), 4096)
        self.assertEqual(code[:4], bytes.fromhex("73b6eff3"))
        code_length = len(code.rstrip(b"\0"))
        self.assertLess(code_length, 0x200)
        self.assertEqual(code[code_length - 2:code_length], bytes.fromhex("7047"))
        self.assertIn(bytes.fromhex("2847"), code[:code_length])
        self.assertIn(bytes.fromhex("41f20004c4f2975442f20005c4f29755"), code[:0x80])
        self.assertEqual(code.count(bytes.fromhex("46f23f17c0f25e07")), 3)
        self.assertTrue(all(byte == 0 for byte in code[code_length:]))
        self.assertEqual(lk_stage_minimal.STAGE_ENTRY_THUMB, 0x45971001)

    def test_deferred_dpc_stage_assembles(self):
        import lk_stage_minimal
        direct = lk_stage_minimal.assemble_stage()
        deferred = lk_stage_minimal.assemble_stage(dpc=True)
        self.assertEqual(len(deferred), 4096)
        self.assertNotEqual(direct, deferred)
        self.assertLess(len(deferred.rstrip(b"\0")), 0x400)
        self.assertIn(bytes.fromhex("4bf23513"), deferred[:0x200])
        mmu_off = lk_stage_minimal.assemble_stage(dpc=True, mmu_off=True)
        self.assertNotEqual(deferred, mmu_off)
        self.assertLess(len(mmu_off.rstrip(b"\0")), 0x400)
        lk_loader = lk_stage_minimal.assemble_stage(dpc=True, lk_loader=True)
        self.assertNotEqual(deferred, lk_loader)
        self.assertLess(len(lk_loader.rstrip(b"\0")), 0xB00)
        self.assertEqual(lk_loader[:4], bytes.fromhex("f0b545f6"))
        self.assertEqual(lk_loader[0x6C0:0x6CA], bytes.fromhex("41f20153c4f297531847"))
        self.assertEqual(lk_loader[0x6E0:0x6EA], bytes.fromhex("41f26153c4f297531847"))
        self.assertEqual(lk_loader[0x5EA:0x5EC], bytes.fromhex("1fb5"))
        self.assertEqual(lk_loader[0x608:0x60A], bytes.fromhex("1fb5"))
        self.assertEqual(lk_loader[0x720:0x722], bytes.fromhex("1fb5"))
        self.assertEqual(lk_loader[0xB00:0xC00], bytes(0x100))
        self.assertEqual(lk_loader[0xD00:0xE00], bytes(0x100))
        for immediate in (
            bytes.fromhex("4df28454c4f2e114"),
            bytes.fromhex("4ff22705cff66c55"),
            bytes.fromhex("4df29a64c4f2e114"),
            bytes.fromhex("4cf2d234c4f2e114"),
            bytes.fromhex("4cf27834c4f2e114"),
            bytes.fromhex("4df2f644c4f2e114"),
            bytes.fromhex("4df27824c4f2e114"),
        ):
            self.assertIn(immediate, lk_loader)
        for patch in ("4ff22705", "4ff6f145", "4ff22805", "4ff66565", "cff6b665", "4ff6e855", "cff6c275"):
            self.assertIn(bytes.fromhex(patch), lk_loader)

    def test_reset_canaries_assemble_at_each_milestone(self):
        import lk_stage_minimal
        stages = {name: lk_stage_minimal.assemble_stage(name) for name in lk_stage_minimal.CANARIES}
        self.assertEqual(set(stages), {"entry", "copy", "cache", "mmu", "verify", "cleanup"})
        self.assertEqual(len({hashlib.sha256(code).digest() for code in stages.values()}), 6)
        for code in stages.values():
            self.assertEqual(len(code), 4096)
            self.assertIn(bytes.fromhex("41f20921"), code[:0x300])
        with self.assertRaisesRegex(ValueError, "Unknown stage canary"):
            lk_stage_minimal.assemble_stage("invalid")

    def test_fsync_patch_updates_the_ramdisk_only(self):
        patched = bundle.patch_fsync(_old_mtd_ramdisk())
        raw = bytearray(gzip.decompress(patched))
        (offset, size), = [(o, s) for name, o, s in bundle.cpio_entries(raw) if name == "sbin/crumpet-mtd"]
        self.assertEqual(size, 0x46550)
        self.assertEqual(raw[offset + 0x2F88:offset + 0x2F90], bytes.fromhex("0000a0e31eff2fe1"))
        body = bytearray(0x46550)
        body[0x2F88:0x2F90] = bytes.fromhex("07c0a0e17670a0e3")
        expected = bytearray(body)
        expected[0x2F88:0x2F90] = bytes.fromhex("0000a0e31eff2fe1")
        self.assertEqual(raw[offset:offset + size], expected)


class ProtocolChecks(unittest.TestCase):
    def test_lk_version_gate_remains_before_ram_handoff(self):
        responses = {b"getvar:product": "OKAYCRUMPET", b"getvar:unlock_status": "OKAYfalse",
                     b"getvar:lk_build_desc": "OKAY" + lk.EXPECTED_LK_BUILD,
                     b"getvar:max-download-size": "OKAY0x8000000"}
        with patch.object(lk, "read_only_exchange", side_effect=lambda _d, command: responses[command]):
            lk.gates(None, 0x1400000)
            responses[b"getvar:lk_build_desc"] = "OKAYunsupported"
            with self.assertRaisesRegex(RuntimeError, "Unexpected LK build"):
                lk.gates(None, 0x1400000)

    def test_direct_loader_packets(self):
        packets = lk.loader_packets()
        self.assertEqual(len(packets), 12)
        self.assertTrue(all(len(packet) == 512 for packet in packets))
        self.assertEqual(struct.unpack_from("<I", packets[0], lk.FAKE_REQUEST - lk.COMMAND_BUFFER + 8)[0], lk.LOADER_ENTRY_THUMB)
        transfers = lk.exploit_transfers()
        self.assertEqual([len(packet) for packet in transfers], [512] * 8 + [2048])
        self.assertEqual(transfers[:8], packets[:8])
        self.assertEqual(transfers[8], b"".join(packets[8:]))

    def test_bundle_manifest_gate(self):
        payload = bytes(0x2000)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.bundle.bin"
            path.write_bytes(payload)
            metadata = {
                "bundle_size": len(payload), "bundle_sha256": hashlib.sha256(payload).hexdigest(),
                "entry_thumb": "0x41e1d585", "persistent_operations": [],
            }
            path.with_suffix(".json").write_text(json.dumps(metadata))
            loaded, selected = runner.load_bundle(path)
            self.assertEqual(loaded, payload)
            self.assertEqual(selected["entry_thumb"], "0x41e1d585")
            metadata["persistent_operations"] = ["flash"]
            path.with_suffix(".json").write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, "persistent"):
                runner.load_bundle(path)

    def test_recovery_identity_and_version(self):
        for device, product in (("crumpet", "crumpet-recovery"), ("doebrite", "doebrite-recovery")):
            with self.subTest(device=device):
                row = {"serial": "0123456789ABCDEF", "state": "recovery", "device": device, "product": product}
                devices, read = runner.adb_devices, runner.adb_read
                runner.adb_devices = lambda adb: [row]
                runner.adb_read = lambda *args: {"returncode": 0, "stdout": "mini-1", "stderr": ""}
                try:
                    result = runner.wait_for_recovery("adb", "0123456789ABCDEF", "mini-1", 1)
                    self.assertTrue(result["success"], result)
                    self.assertEqual(result["recovery_version"], "mini-1")
                finally:
                    runner.adb_devices, runner.adb_read = devices, read

    def test_missing_recovery_property_is_rejected(self):
        row = {"serial": "0123456789ABCDEF", "state": "recovery", "device": "crumpet", "product": "crumpet"}
        devices, read = runner.adb_devices, runner.adb_read
        runner.adb_devices = lambda adb: [row]
        runner.adb_read = lambda *args: {"returncode": 1, "stdout": "", "stderr": "not found"}
        try:
            result = runner.wait_for_recovery("adb", "0123456789ABCDEF", "mini-1", 1)
            self.assertFalse(result["success"])
            self.assertIn("ro.echo.recovery", result["error"])
        finally:
            runner.adb_devices, runner.adb_read = devices, read

    def test_doebrite_fastboot_gate_and_board_detection(self):
        responses = {b"getvar:product": "OKAYDOEBRITE", b"getvar:unlock_status": "OKAYfalse",
                     b"getvar:lk_build_desc": "OKAY" + lk.EXPECTED_DOEBRITE_LK_BUILD,
                     b"getvar:max-download-size": "OKAY0x8000000"}
        with patch.object(lk, "read_only_exchange", side_effect=lambda _d, command: responses[command]):
            lk.gates(None, 0x1000)
            lk.gates(None, 0x1000, expected_product="doebrite")
            with self.assertRaisesRegex(RuntimeError, "bundle expects"):
                lk.gates(None, 0x1000, expected_product="crumpet")
            with patch.object(lk, "open_fastboot", return_value=None), patch.object(lk, "close_fastboot"):
                board, info = lk.detect_board()
                self.assertEqual(board, "doebrite")
                self.assertEqual(info["lk_build_desc"], "OKAY" + lk.EXPECTED_DOEBRITE_LK_BUILD)

    def test_runner_accepts_uppercase_and_rejects_missing_target_product(self):
        payload = bytes(0x2000)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.bundle.bin"
            path.write_bytes(payload)
            base_meta = {
                "bundle_size": len(payload),
                "bundle_sha256": hashlib.sha256(payload).hexdigest(),
                "entry_thumb": "0x41e1d585",
                "persistent_operations": [],
            }
            per_board_lk = {"crumpet": lk.EXPECTED_LK_BUILD, "doebrite": lk.EXPECTED_DOEBRITE_LK_BUILD}
            for product, expected in (("CRUMPET", "crumpet"), ("DOEBRITE", "doebrite"), ("crumpet", "crumpet")):
                with self.subTest(product=product):
                    meta = dict(base_meta, target_product=product, lk_build=per_board_lk[expected])
                    path.with_suffix(".json").write_text(json.dumps(meta))
                    captured = {}
                    def fake_gates(_dev, size, expected_product=None, expected_lk_build=None):
                        captured["size"] = size
                        captured["expected_product"] = expected_product
                        captured["expected_lk_build"] = expected_lk_build
                        return {"product": "OKAY" + expected.upper(), "board": expected}
                    with patch.object(lk, "open_fastboot", return_value=object()), \
                         patch.object(lk, "close_fastboot"), \
                         patch.object(lk, "gates", side_effect=fake_gates):
                        rc = runner.main(["--bundle", str(path), "--check"])
                    self.assertEqual(rc, 0)
                    self.assertEqual(captured["expected_product"], expected)
                    self.assertEqual(captured["expected_lk_build"], per_board_lk[expected])
            for bad_product in (None, "", "UNKNOWN", 123):
                with self.subTest(bad_product=bad_product):
                    meta = dict(base_meta, lk_build=lk.EXPECTED_LK_BUILD)
                    if bad_product is not None:
                        meta["target_product"] = bad_product
                    path.with_suffix(".json").write_text(json.dumps(meta))
                    with patch.object(lk, "open_fastboot") as mock_open:
                        rc = runner.main(["--bundle", str(path), "--check"])
                    self.assertEqual(rc, 1)
                    mock_open.assert_not_called()

    def test_ensure_recovery_bundle_accepts_uppercase_target_product(self):
        import install_echo
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "assets/recovery").mkdir(parents=True)
            (root / "assets/bootchain").mkdir(parents=True)
            initramfs = root / "assets/recovery/crumpet-initramfs.cpio.gz"
            initramfs.write_bytes(b"fake-initramfs")
            (root / "assets/bootchain/profile.json").write_text(
                json.dumps({"recovery_kernel_ota": {"boot_kernel_sha256": "kernhash"}}),
                encoding="utf-8",
            )
            bundle_path = root / "doebrite-recovery.bin"
            bundle_bytes = b"fake-bundle"
            bundle_path.write_bytes(bundle_bytes)
            bundle_path.with_suffix(".json").write_text(
                json.dumps({
                    "target_product": "DOEBRITE",
                    "readonly": False,
                    "kernel_sha256": "kernhash",
                    "ramdisk_sha256": hashlib.sha256(b"fake-initramfs").hexdigest(),
                    "bundle_size": len(bundle_bytes),
                    "bundle_sha256": hashlib.sha256(bundle_bytes).hexdigest(),
                }),
                encoding="utf-8",
            )
            args = types.SimpleNamespace(donor_dir=None, recovery_ota=None)
            found = install_echo.ensure_recovery_bundle("python", args, board="doebrite", bundle=root)
            self.assertEqual(found, bundle_path)

    def test_macos_libusb_backend_discovery_and_errors(self):
        import usb.core
        fake_backend = object()

        with tempfile.TemporaryDirectory() as folder:
            hb = Path(folder) / "homebrew"
            dylib = hb / "lib" / "libusb-1.0.dylib"
            dylib.parent.mkdir(parents=True)
            dylib.write_bytes(b"fake-dylib")

            seen_paths = []
            def fake_get_backend(find_library=None):
                if find_library is None:
                    return None
                resolved = find_library("usb-1.0")
                seen_paths.append(resolved)
                return fake_backend if resolved == str(dylib) else None

            # 1. macOS falls back to HOMEBREW_PREFIX / standard dylib paths when default get_backend() is None.
            with patch.object(lk.sys, "platform", "darwin"), \
                    patch.dict(lk.os.environ, {"HOMEBREW_PREFIX": str(hb)}, clear=False), \
                    patch.object(lk, "_DARWIN_LIBUSB_PATHS", ()), \
                    patch.object(lk.usb.backend.libusb1, "get_backend", side_effect=fake_get_backend), \
                    patch.object(lk.usb.core, "find", return_value="DEV") as find_mock:
                self.assertEqual(lk.find_fastboot_device(), "DEV")
            self.assertEqual(seen_paths, [str(dylib)])
            find_mock.assert_called_once_with(idVendor=lk.VID, idProduct=lk.PID, backend=fake_backend)

            # 2. macOS with no dylib raises actionable NoBackendError mentioning brew install libusb.
            with patch.object(lk.sys, "platform", "darwin"), \
                    patch.dict(lk.os.environ, {"HOMEBREW_PREFIX": str(Path(folder) / "missing")}, clear=False), \
                    patch.object(lk, "_DARWIN_LIBUSB_PATHS", ()), \
                    patch.object(lk.usb.backend.libusb1, "get_backend", return_value=None):
                with self.assertRaisesRegex(usb.core.NoBackendError, "brew install libusb"):
                    lk.get_usb_backend()

            # 3. Explicit libusb_dir loads platform library on macOS and fails closed if unloadable.
            with patch.object(lk.sys, "platform", "darwin"), \
                    patch.object(lk.usb.backend.libusb1, "get_backend", side_effect=fake_get_backend):
                self.assertIs(lk.get_usb_backend(dylib.parent), fake_backend)
                with self.assertRaisesRegex(RuntimeError, "Cannot load libusb"):
                    lk.get_usb_backend(Path(folder) / "empty")


class PausedReplyTests(unittest.TestCase):
    class Device:
        """Times out ``pauses`` times before each reply."""
        def __init__(self, replies, pauses):
            self.replies, self.pauses, self.left = list(replies), pauses, pauses

        def write(self, _endpoint, data, timeout=None):
            return len(data)

        def read(self, _endpoint, _size, timeout=None):
            if self.left or not self.replies:
                self.left -= 1
                raise lk.usb.core.USBTimeoutError("paused")
            self.left = self.pauses
            return self.replies.pop(0)

    def test_a_paused_reply_is_read_again(self):
        self.assertEqual(lk.response(self.Device([b"OKAYfalse"], 3))["ascii"], "OKAYfalse")
        self.assertEqual(lk.try_getvar(self.Device([b"INFOx", b"OKAYPASCAL"], 2), "product"), "PASCAL")

    def test_a_missing_reply_still_times_out(self):
        with self.assertRaises(lk.usb.core.USBTimeoutError):
            lk.response(self.Device([], 0), timeout_ms=20)


if __name__ == "__main__":
    unittest.main()
