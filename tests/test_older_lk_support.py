"""Offline tests for older Crumpet LK builds and their RAM recovery / bootchain support."""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import build_echo_fastboot as fastboot
import device_data
import firmware_formats
import firmware_profile
import install_bootchain as bootchain
import install_echo
import lk_fastboot as lk
import lk_profiles
import lk_stage_loader as loader_stage
import lk_stage_minimal as minimal_stage
import run_echo_fastboot as runner
import slot_loader


CRUMPET_LK1 = "8f885ae-20210414_064357"
CRUMPET_LK2 = "24eb7bc-20220827_065252"
CRUMPET_LK3 = "0db8914-20221005_064411"
CRUMPET_STOCK = "6f7225e-20230407_002912"
DOEBRITE_STOCK = "6f7225e-20230406_233331"
EXPECTED_SHA = {
    CRUMPET_LK1: "01d3eb98502b483953bda99cef04ff0a81dd7c47442f60d3e66aa3a6c29d664a",
    CRUMPET_LK2: "a1c958ad856a44afa61c604862c6c1bd0032eac73c98cef3501c79e2c0b27dd3",
    CRUMPET_LK3: "9c92a5e25f0199cfb793bf89949986eeccb83cf1ba918c4ef660ae34bf7a318a",
    CRUMPET_STOCK: "088639251451affc04b21b8491fe46b0e315c307d1fb4f14033aeee812be5b41",
    DOEBRITE_STOCK: "0a78a3b4cdf525bdd7cf9b3cd0bb73a9a594d32ce89e8938702969c43e04142c",
}
EXPECTED_SIZE = {CRUMPET_LK1: 232680, CRUMPET_LK2: 233508, CRUMPET_LK3: 233532,
                 CRUMPET_STOCK: 233532, DOEBRITE_STOCK: 233532}
STAGE_SHA256 = {
    CRUMPET_STOCK: "8f4fdc3833f40fa327b815506ae0d9c440df917bec1dda9ab8a0afe3ddd04b4c",
    CRUMPET_LK3: "8f4fdc3833f40fa327b815506ae0d9c440df917bec1dda9ab8a0afe3ddd04b4c",
    CRUMPET_LK2: "fa32935a5cd290e58e7d8593f6cfcc55cdf8332aff659722852798651abe2595",
    CRUMPET_LK1: "b677aba94a13fac6134d85a5365610afe27834533358ff392fc1cc46a5af6fb2",
}
MINIMAL_STAGE_SHA256 = "23182fa115d50c42236199c3964662d6a283b50e118c3dab999cd3d5674b87b7"
FULL_BLOCK11_SHA = hashlib.sha256(b"\xff" * 0x40000).hexdigest()


def _fdt_header():
    return struct.pack(">10I", 0xD00DFEED, 56, 40, 56, 40, 17, 16, 0, 0, 16) + struct.pack(">4I", 1, 0, 2, 9)


def _minimal_bundle_fdt():
    return firmware_formats.serialize_fdt(_fdt_header(), {
        "/": {},
        "/chosen": {"bootargs": b"console=ttyMT0\0"},
    })


def _synthetic_kernel():
    kernel = bytearray(0x110000)
    kernel[0x24:0x28] = bytes.fromhex("18286f01")
    return bytes(kernel)


def _sd_card_fdt(serial="G091470502050TEST", initrd_start=0x44000000, initrd_end=0x44000000):
    tree = {
        "/": {"compatible": b"amzn,crumpet-pvt\0amzn,crumpet\0"},
        "/chosen": {
            "bootargs": (
                f"androidboot.slot_suffix=_a ubi.block=1,0 root=/dev/ubiblock1_0 "
                f"androidboot.serialno={serial}\0"
            ).encode("ascii"),
            "linux,initrd-start": struct.pack(">I", initrd_start),
            "linux,initrd-end": struct.pack(">I", initrd_end),
        },
        "/idme": {},
        "/idme/serial": {"value": (serial + "\0").encode("ascii")},
        "/psci": {"compatible": b"arm,psci-0.2\0", "method": b"smc\0"},
        "/soc": {},
        "/soc/mtee": {"compatible": b"mediatek,mtee\0"},
    }
    dtb = bytearray(firmware_formats.serialize_fdt(_fdt_header(), tree))
    _, total, off_struct, off_strings, off_rsv, *_ = struct.unpack_from(">10I", dtb)
    rsv = bootchain._EXPECTED_DTB_RESERVATIONS
    delta = len(rsv) - (off_struct - off_rsv)
    dtb[off_rsv:off_struct] = rsv
    struct.pack_into(">III", dtb, 4, total + delta, off_struct + delta, off_strings + delta)
    return bytes(dtb)


def _prepared_atags():
    import lk_bootargs
    mem_tag = bytearray(60 * 4)
    struct.pack_into("<2I", mem_tag, 0, 60, 0x88610005)
    struct.pack_into("<2I", mem_tag, 8, 1, 0xF9C0000)
    struct.pack_into("<I", mem_tag, 0x20, 1)
    struct.pack_into("<2Q", mem_tag, 0x28, 0x40000000, 0xF9C0000)
    struct.pack_into("<2Q", mem_tag, 0xE0, 0x4F9C0000, 0x40000)
    stock_atags = (
        struct.pack("<3I", 3, 0x88610001, 0)
        + struct.pack("<3I", 3, 0x88610002, 0)
        + struct.pack("<2I", 2, 0x88610004)
        + bytes(mem_tag)
        + struct.pack("<2I", 0, 0)
    ).ljust(lk_bootargs.SIZE, b"\0")
    return lk_bootargs.prepare(stock_atags)


class LKProfileTests(unittest.TestCase):
    def test_profile_table_pins_all_supported_builds(self):
        self.assertEqual(set(lk_profiles.supported_builds("crumpet")),
                         {CRUMPET_STOCK, CRUMPET_LK3, CRUMPET_LK2, CRUMPET_LK1})
        self.assertEqual(lk_profiles.supported_builds("doebrite"), (DOEBRITE_STOCK,))
        for build, sha in EXPECTED_SHA.items():
            with self.subTest(build=build):
                profile = lk_profiles.get_profile("OKAY" + build.upper())
                self.assertEqual(profile.body_sha256, sha)
                self.assertEqual(profile.body_size, EXPECTED_SIZE[build])

    def test_symbol_parities_and_shared_globals(self):
        odd_symbols = (
            "loader_entry_thumb", "loader_resume_thumb", "initializer_thumb", "after_initializer_thumb",
            "core_boot_thumb", "secondary_boot_thumb", "dpc_queue_thumb", "cleanup_1_thumb",
            "cleanup_2_thumb", "cleanup_3_thumb", "cleanup_4_thumb", "get_devinfo_thumb",
            "fdt_path_offset_thumb", "fdt_setprop_thumb", "mmu_tail_thumb",
        )
        even_symbols = (
            "patch_loader_entry", "patch_return_true", "patch_kernel_call", "patch_delay_loop",
            "patch_initializer_call", "patch_dtb_call", "patch_secondary_call",
            "patch_boot_linux_call", "patch_slot_guard", "patch_init_branch", "memcpy_even",
            "mmu_entry_arm", "data_base",
        )
        for profile in lk_profiles.PROFILES.values():
            with self.subTest(build=profile.build):
                self.assertEqual(profile.symbol("loader_entry_thumb") & 1, 1)
                self.assertEqual(profile.symbol("loader_entry_thumb") & ~1,
                                 profile.symbol("patch_loader_entry"))
                for name in odd_symbols:
                    self.assertTrue(profile.symbol(name) & 1, name)
                for name in even_symbols:
                    self.assertFalse(profile.symbol(name) & 1, name)
                for name, value in profile.symbols.items():
                    self.assertGreaterEqual(value, 0x41E00000, name)
                    self.assertLess(value, 0x41E60000, name)
                for name, value in {
                    "command_buffer": 0x41E44700, "bulk_out_ep": 0x41E45EC8,
                    "dpc_list": 0x41E45B28, "endpoint_clear": 0x41E45EA4,
                    "boot_mode_flag": 0x41E3F2B4, "hook_runtime": 0x41E45200,
                }.items():
                    self.assertEqual(profile.symbol(name), value, name)
                self.assertEqual(profile.symbol("bulk_out_ep") - profile.symbol("command_buffer"), 0x17C8)

    def test_older_lk_symbol_overrides_are_pinned(self):
        lk1 = lk_profiles.get_profile(CRUMPET_LK1, "crumpet")
        self.assertEqual(lk1.symbol("loader_entry_thumb"), 0x41E1D4D5)
        self.assertEqual(lk1.symbol("memcpy_even"), 0x41E207A8)
        self.assertEqual(lk1.symbol("get_devinfo_thumb"), 0x41E23575)
        self.assertEqual(lk1.symbol("data_base"), 0x41E38944)
        self.assertEqual(lk1.symbol("str_bootargs"), 0x41E33FF3)
        self.assertEqual(lk1.symbol("mmu_entry_arm"), 0x41E1A234)
        lk2 = lk_profiles.get_profile(CRUMPET_LK2, "crumpet")
        self.assertEqual(lk2.symbol("loader_entry_thumb"), 0x41E1D585)
        self.assertEqual(lk2.symbol("get_devinfo_thumb"), 0x41E23625)
        self.assertEqual(lk2.symbol("str_memory"), 0x41E30187)
        self.assertEqual(lk2.symbol("data_base"), 0x41E38C80)
        lk3 = lk_profiles.get_profile(CRUMPET_LK3, "crumpet")
        self.assertEqual(lk3.symbols, lk_profiles.get_profile(CRUMPET_STOCK, "crumpet").symbols)

    def test_profile_lookup_rejects_wrong_board_and_unknown_build(self):
        with self.assertRaisesRegex(ValueError, "Unsupported LK build"):
            lk_profiles.get_profile("deadbee-20250101_010203", "crumpet")
        with self.assertRaisesRegex(ValueError, "belongs to crumpet"):
            lk_profiles.get_profile(CRUMPET_LK1, "doebrite")
        with self.assertRaisesRegex(ValueError, "belongs to doebrite"):
            lk_profiles.get_profile(DOEBRITE_STOCK, "crumpet")


class StageAssemblyTests(unittest.TestCase):
    def test_loader_stage_profiles_assemble_and_pin_stock(self):
        for build, expected_sha in STAGE_SHA256.items():
            with self.subTest(build=build):
                code = loader_stage.assemble_loader_stage(lk_build=build)
                self.assertEqual(len(code), loader_stage.STAGE_SIZE)
                self.assertEqual(hashlib.sha256(code).hexdigest(), expected_sha)
        self.assertEqual(loader_stage.assemble_loader_stage(), loader_stage.assemble_loader_stage(lk_build=CRUMPET_STOCK))
        self.assertEqual(minimal_stage.assemble_stage(lk_loader=True, lk_build=CRUMPET_LK1),
                         loader_stage.assemble_loader_stage(lk_build=CRUMPET_LK1))

    def test_minimal_stage_profiles_assemble(self):
        self.assertEqual(hashlib.sha256(minimal_stage.assemble_stage()).hexdigest(), MINIMAL_STAGE_SHA256)
        stock_variants = {}
        for label, kwargs in (
            ("default", {}),
            ("dpc", {"dpc": True}),
            ("dpc_mmu", {"dpc": True, "mmu_off": True}),
            ("canary_cleanup", {"canary": "cleanup"}),
            ("canary_verify", {"canary": "verify"}),
        ):
            stock_variants[label] = minimal_stage.assemble_stage(**kwargs)
            for build in (CRUMPET_LK3, CRUMPET_LK2, CRUMPET_LK1):
                with self.subTest(label=label, build=build):
                    code = minimal_stage.assemble_stage(lk_build=build, **kwargs)
                    self.assertEqual(len(code), 4096)
        # Only the 2021 LK shifts the cleanup/MMU/DPC call sites used by this stage.
        for label in ("dpc", "dpc_mmu", "canary_cleanup", "canary_verify"):
            self.assertNotEqual(minimal_stage.assemble_stage(lk_build=CRUMPET_LK1,
                              **({"canary": "cleanup"} if label == "canary_cleanup" else
                                 {"canary": "verify"} if label == "canary_verify" else
                                 {"dpc": True, "mmu_off": label == "dpc_mmu"})),
                                stock_variants[label])
        self.assertEqual(minimal_stage.assemble_stage(lk_build=CRUMPET_LK2, dpc=True, mmu_off=True),
                         stock_variants["dpc_mmu"])

    def test_thumb_bl_encodings_match_verified_stock_patches(self):
        cases = {
            (0x41E1D278, 0x41E45200): 0xFFC2F027,
            (0x41E1D584, 0x41E45060): 0xFD6CF027,
            (0x41E1D69A, 0x41E45080): 0xFCF1F027,
            (0x41E1C3D2, 0x41E450A0): 0xFE65F028,
            (0x41E1C378, 0x41E450E8): 0xFEB6F028,
            (0x41E1D4F6, 0x41E450CA): 0xFDE8F027,
        }
        for (origin, target), word in cases.items():
            self.assertEqual(loader_stage.thumb_bl(origin, target), word)
        with self.assertRaises(ValueError):
            loader_stage.thumb_bl(0x41E1D278, 0x41E45203)
        with self.assertRaises(KeyError):
            loader_stage.resolve_source("    LKBL r5, missing_site, missing_target\n")
        with self.assertRaisesRegex(ValueError, "Unresolved LK symbol marker"):
            loader_stage.resolve_source("    LKMOV r4\n")
        self.assertEqual(loader_stage.resolve_source("    LKMOV r4, command_buffer\n"),
                         "    movw r4, #0x4700\n    movt r4, #0x41e4\n")


class FakeFastboot:
    def __init__(self, responses):
        self.responses = responses

    def read(self, *_args, **_kwargs):
        raise AssertionError("unexpected read")


class FastbootProfileTests(unittest.TestCase):
    def _responses(self, build, product="CRUMPET", unlock="false"):
        return {
            b"getvar:product": "OKAY" + product,
            b"getvar:unlock_status": "OKAY" + unlock,
            b"getvar:lk_build_desc": "OKAY" + build,
            b"getvar:max-download-size": "OKAY0x8000000",
        }

    def test_gates_accepts_each_older_crumpet_lk_and_rejects_mismatch(self):
        for build in (CRUMPET_LK1, CRUMPET_LK2, CRUMPET_LK3, CRUMPET_STOCK):
            with self.subTest(build=build):
                responses = self._responses(build)
                with patch.object(lk, "read_only_exchange",
                                  side_effect=lambda _d, command: responses[command]):
                    result = lk.gates(None, 0x1400000, expected_product="crumpet",
                                      expected_lk_build=build)
                    self.assertEqual(result["board"], "crumpet")
                    self.assertEqual(result["lk_build"], build)
                    lk.gates(None, 0x1400000)
                wrong = CRUMPET_STOCK if build == CRUMPET_LK1 else CRUMPET_LK1
                with patch.object(lk, "read_only_exchange",
                                  side_effect=lambda _d, command: responses[command]):
                    with self.assertRaisesRegex(RuntimeError, "Unexpected LK build"):
                        lk.gates(None, 0x1400000, expected_product="crumpet", expected_lk_build=wrong)
                with patch.object(lk, "read_only_exchange",
                                  side_effect=lambda _d, command: responses[command]):
                    with self.assertRaisesRegex(RuntimeError, "bundle expects"):
                        lk.gates(None, 0x1400000, expected_product="doebrite")
        responses = self._responses(DOEBRITE_STOCK, product="DOEBRITE")
        with patch.object(lk, "read_only_exchange", side_effect=lambda _d, command: responses[command]):
            with self.assertRaisesRegex(RuntimeError, "Unexpected LK build"):
                lk.gates(None, 0x1000, expected_lk_build=CRUMPET_LK1)

    def test_detect_board_reports_older_lk_build(self):
        responses = self._responses(CRUMPET_LK2)
        with patch.object(lk, "read_only_exchange", side_effect=lambda _d, command: responses[command]), \
                patch.object(lk, "open_fastboot", return_value=None), patch.object(lk, "close_fastboot"):
            board, info = lk.detect_board()
        self.assertEqual(board, "crumpet")
        self.assertEqual(info["lk_build_desc"], "OKAY" + CRUMPET_LK2)
        self.assertEqual(info["lk_build"], CRUMPET_LK2)

    def test_getvar_all_accepts_older_lk_and_lists_support(self):
        class FakeDevice:
            def __init__(self, build):
                self.var_map = {
                    "product": b"OKAYCRUMPET",
                    "lk_build_desc": ("OKAY" + build).encode("ascii"),
                    "unlock_status": b"OKAYfalse",
                    "max-download-size": b"OKAY0x8000000",
                }
                self.pending = []

            def write(self, _ep, payload, timeout=5000):
                key = payload.decode("ascii")[len("getvar:"):]
                if key == "all":
                    self.pending = [b"INFOproduct: CRUMPET", b"OKAY"]
                else:
                    self.pending = [self.var_map.get(key, b"FAILunknown var")]
                return len(payload)

            def read(self, _ep, _size, timeout=2500):
                return self.pending.pop(0)

        for build in (CRUMPET_LK1, CRUMPET_LK2, CRUMPET_LK3):
            with self.subTest(build=build):
                info = lk.getvar_all(device=FakeDevice(build))
                self.assertTrue(info["ram_recovery_supported"], info)
                self.assertEqual(info["board"], "crumpet")
                self.assertEqual(info["expected_lk_build"], build)
                self.assertIn(CRUMPET_LK1, info["supported_lk_builds"])
                self.assertIsNone(info["unsupported_reason"])

    def test_loader_packets_support_all_profiles_and_dynamic_layout(self):
        for build in (CRUMPET_LK1, CRUMPET_LK2, CRUMPET_LK3, CRUMPET_STOCK):
            with self.subTest(build=build):
                profile = lk_profiles.get_profile(build, "crumpet")
                packets = lk.loader_packets(profile=profile)
                self.assertEqual(len(packets), 12)
                self.assertTrue(all(len(p) == 512 for p in packets))
                self.assertEqual(struct.unpack_from("<I", packets[0], 0x114)[0], lk.FAKE_COUNT)
                self.assertEqual(struct.unpack_from("<I", packets[0], 0x144)[0], lk.FAKE_COUNT)
                self.assertEqual(struct.unpack_from("<I", packets[0], 0x148)[0],
                                 profile.symbol("loader_entry_thumb"))
                self.assertEqual(struct.unpack_from("<I", packets[-1], 0x1C8)[0], 0x41E44800)
                self.assertEqual(struct.unpack_from("<I", packets[-1], 0x1D0)[0], 0x41E44840)
                self.assertEqual(struct.unpack_from("<I", packets[-1], 0x1DC)[0], 0)
                transfers = lk.exploit_transfers(profile=profile)
                self.assertEqual([len(p) for p in transfers], [512] * 8 + [2048])

        class SyntheticProfile:
            def __init__(self):
                self.values = {"command_buffer": 0x41E10000, "bulk_out_ep": 0x41E10000 + 13 * 512 + 0x20,
                               "loader_entry_thumb": 0x41E12345}
            def symbol(self, name):
                return self.values[name]

        packets = lk.loader_packets(profile=SyntheticProfile())
        self.assertEqual(len(packets), 14)
        self.assertEqual(struct.unpack_from("<I", packets[13], 0x20)[0], 0x41E10100)
        self.assertEqual(struct.unpack_from("<I", packets[0], 0x148)[0], 0x41E12345)

    def test_runner_fail_closed_on_lk_mismatch_and_missing_lk_build(self):
        payload = bytes(0x2000)
        with patch.object(lk, "read_only_exchange", side_effect=lambda _d, command: self._responses(CRUMPET_LK2)[command]):
            with self.assertRaisesRegex(RuntimeError, "Unexpected LK build"):
                lk.gates(None, len(payload), expected_product="crumpet", expected_lk_build=CRUMPET_LK1)

        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bundle.bin"
            path.write_bytes(payload)
            base = {
                "bundle_size": len(payload),
                "bundle_sha256": hashlib.sha256(payload).hexdigest(),
                "entry_thumb": "0x45971001",
                "persistent_operations": [],
                "target_product": "CRUMPET",
            }
            for build in (CRUMPET_LK1, CRUMPET_LK2, CRUMPET_LK3):
                meta = dict(base, lk_build=build)
                path.with_suffix(".json").write_text(json.dumps(meta))
                loaded, selected = runner.load_bundle(path)
                self.assertEqual(selected["lk_build"], build)
            # Missing lk_build and mismatched handoff entries are rejected before USB access.
            path.with_suffix(".json").write_text(json.dumps(base))
            with patch.object(lk, "open_fastboot") as mock_open:
                self.assertEqual(runner.main(["--bundle", str(path), "--check"]), 1)
            mock_open.assert_not_called()
            path.with_suffix(".json").write_text(json.dumps(dict(base, lk_build=CRUMPET_LK1,
                                                                 entry_thumb="0x41e1d585")))
            with patch.object(lk, "open_fastboot") as mock_open:
                self.assertEqual(runner.main(["--bundle", str(path), "--check"]), 1)
            mock_open.assert_not_called()
            # Direct-stage entry for the matching older LK is accepted.
            meta = dict(base, lk_build=CRUMPET_LK1, entry_thumb="0x41e1d4d5")
            path.with_suffix(".json").write_text(json.dumps(meta))
            captured = {}
            def fake_gates(_dev, size, expected_product=None, expected_lk_build=None):
                captured["size"] = size
                captured["expected_lk_build"] = expected_lk_build
                return {"board": "crumpet"}
            with patch.object(lk, "open_fastboot", return_value=object()), \
                    patch.object(lk, "close_fastboot"), patch.object(lk, "gates", side_effect=fake_gates):
                self.assertEqual(runner.main(["--bundle", str(path), "--check"]), 0)
            self.assertEqual(captured["expected_lk_build"], CRUMPET_LK1)


class BundleAndCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kernel = _synthetic_kernel()
        cls.fdt = _minimal_bundle_fdt()
        cls.ramdisk = fastboot.minimal_ramdisk()

    def test_build_manifest_and_stage_follow_lk_build(self):
        stock, stock_man = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b", lk_loader=True)
        self.assertEqual(stock_man["lk_build"], CRUMPET_STOCK)
        default_loader = stock_man["stock_loader"]
        self.assertEqual(default_loader["entry_thumb"], "0x41e1d585")
        self.assertEqual(default_loader["boot_image_initializer_thumb"], "0x41e11a79")
        self.assertEqual(default_loader["core_boot_thumb"], "0x41e1c241")
        self.assertEqual(stock_man["entry_thumb"], "0x45971001")

        for build in (CRUMPET_LK1, CRUMPET_LK2, CRUMPET_LK3):
            with self.subTest(build=build):
                profile = lk_profiles.get_profile(build, "crumpet")
                out, manifest = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b",
                                               lk_loader=True, lk_build=build)
                self.assertEqual(manifest["lk_build"], build)
                self.assertEqual(manifest["entry_thumb"], "0x45971001")
                self.assertEqual(manifest["stock_loader"]["entry_thumb"],
                                 hex(profile.symbol("loader_entry_thumb")))
                self.assertEqual(manifest["stock_loader"]["boot_image_initializer_thumb"],
                                 hex(profile.symbol("initializer_thumb")))
                self.assertEqual(manifest["stage_sha256"], STAGE_SHA256[build])
                if build != CRUMPET_LK3:
                    self.assertNotEqual(out, stock)
        with self.assertRaisesRegex(ValueError, "belongs to crumpet"):
            fastboot.build(self.kernel, self.fdt, self.ramdisk, "b", board="doebrite", lk_build=CRUMPET_LK1)
        direct, manifest = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b", stage="direct",
                                          lk_build=CRUMPET_LK1)
        self.assertEqual(manifest["entry_thumb"], "0x41e1d4d5")
        with self.assertRaisesRegex(ValueError, "Unsupported LK build"):
            fastboot.build(self.kernel, self.fdt, self.ramdisk, "b", lk_build="deadbee-20250101_010203")

    def test_device_data_instrumentation_uses_profile_symbols(self):
        kernel_sha = hashlib.sha256(self.kernel).hexdigest()
        for build in (CRUMPET_STOCK, CRUMPET_LK3, CRUMPET_LK2, CRUMPET_LK1):
            with self.subTest(build=build):
                profile = lk_profiles.get_profile(build, "crumpet")
                baseline, manifest = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b",
                                                    lk_loader=True, lk_build=build)
                with patch.dict(device_data.PROFILE, {"supported_recovery_kernels": {kernel_sha: "synthetic"}}):
                    image, report = device_data.build_capture_bundle(baseline, manifest, lk_build=build)
                self.assertEqual(report["lk_build"], build)
                self.assertEqual(report["helper_bytes"], 200)
                self.assertEqual(report["preloader_atags_bytes"], 1024)
                self.assertNotEqual(image, baseline)
                stage = image[fastboot.STAGE_OFF:fastboot.STAGE_OFF + 0x1000]
                self.assertEqual(stage[2:6], loader_stage._assemble(
                    f"b.w {loader_stage.STAGE_ADDR + 0xD00:#x}", loader_stage.STAGE_ADDR + 2))
                helper = stage[0xC00:0xD00]
                for register, symbol in (("r3", "memcpy_even"), ("r3", "get_devinfo_thumb")):
                    value = profile.symbol(symbol)
                    encoded = loader_stage._assemble(
                        f"movw {register}, #{value & 0xFFFF:#06x}\n"
                        f"movt {register}, #{value >> 16:#06x}\n",
                        fastboot.STAGE_OFF + 0xC00,
                    )
                    self.assertIn(encoded, helper)
                if build not in (CRUMPET_STOCK, CRUMPET_LK3):
                    with patch.dict(device_data.PROFILE, {"supported_recovery_kernels": {kernel_sha: "synthetic"}}):
                        stock_base, stock_manifest = fastboot.build(
                            self.kernel, self.fdt, self.ramdisk, "b", lk_loader=True)
                        stock_image, _ = device_data.build_capture_bundle(stock_base, stock_manifest)
                    self.assertNotEqual(stage, stock_image[fastboot.STAGE_OFF:fastboot.STAGE_OFF + 0x1000])
        with patch.dict(device_data.PROFILE, {"supported_recovery_kernels": {kernel_sha: "synthetic"}}):
            baseline, manifest = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b", lk_loader=True)
            with self.assertRaisesRegex(ValueError, "differs from the bundle manifest"):
                device_data.build_capture_bundle(baseline, manifest, lk_build=CRUMPET_LK1)

    def test_install_echo_bundle_cache_and_build_uses_lk_build(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "assets/recovery").mkdir(parents=True)
            (root / "assets/bootchain").mkdir(parents=True)
            initramfs = root / "assets/recovery/crumpet-initramfs.cpio.gz"
            initramfs.write_bytes(b"fake-initramfs")
            (root / "assets/bootchain/profile.json").write_text(
                json.dumps({"recovery_kernel_ota": {"boot_kernel_sha256": "kh"}}))
            bundle = root / "crumpet-recovery.bin"
            raw = b"fake-bundle"
            bundle.write_bytes(raw)
            meta = {
                "target_product": "CRUMPET", "readonly": False, "kernel_sha256": "kh", "lk_build": CRUMPET_STOCK,
                "ramdisk_sha256": hashlib.sha256(b"fake-initramfs").hexdigest(),
                "bundle_size": len(raw), "bundle_sha256": hashlib.sha256(raw).hexdigest(),
                "capture_address": "0x45981000", "preloader_atags_address": "0x45982000",
                "ramdisk_offset": "0x9a0000",
            }
            bundle.with_suffix(".json").write_text(json.dumps(meta))
            donor_dir = root / "donor"
            donor_dir.mkdir()
            (donor_dir / "zImage-dtb").write_bytes(b"kernel")
            args = SimpleNamespace(donor_dir=donor_dir, donor_ota=None, recovery_ota=None)
            # Matching instrumented cached bundle with valid digest is reused.
            self.assertEqual(install_echo.ensure_recovery_bundle(
                "python", args, board="crumpet", bundle=root, lk_build=CRUMPET_STOCK), bundle)

            def make_selective(fail_device_data=False):
                commands = []
                def selective(cmd, desc, input_text=None):
                    commands.append(cmd)
                    if "donor_ota.py" in str(cmd[1]) and "--check" in cmd:
                        return "ok"
                    if "device_data.py" in str(cmd[1]):
                        if fail_device_data:
                            raise RuntimeError("simulated device_data failure")
                        target = Path(cmd[cmd.index("--bundle") + 1])
                        m = json.loads(target.with_suffix(".json").read_text())
                        m.update(capture_address="0x45981000", preloader_atags_address="0x45982000",
                                 ramdisk_offset="0x9a0000")
                        target.with_suffix(".json").write_text(json.dumps(m))
                        return "ok"
                    out = Path(cmd[cmd.index("--output") + 1])
                    new_raw = b"new-bundle"
                    out.write_bytes(new_raw)
                    out.with_suffix(".json").write_text(json.dumps({
                        "target_product": "CRUMPET", "kernel_sha256": "kh",
                        "lk_build": cmd[cmd.index("--lk-build") + 1],
                        "ramdisk_sha256": hashlib.sha256(b"fake-initramfs").hexdigest(),
                        "bundle_size": len(new_raw),
                        "bundle_sha256": hashlib.sha256(new_raw).hexdigest(),
                        "ramdisk_offset": "0x990000",
                    }))
                    return "ok"
                return commands, selective

            # Uninstrumented writable Crumpet baseline (missing capture_address) must NOT be reused!
            uninst = dict(meta)
            del uninst["capture_address"]
            uninst["ramdisk_offset"] = "0x990000"
            bundle.with_suffix(".json").write_text(json.dumps(uninst))
            cmds, sel = make_selective()
            with patch.object(install_echo, "ensure_python_packages", side_effect=lambda py, *a, **kw: py), \
                    patch.object(install_echo, "run_checked", side_effect=sel):
                install_echo.ensure_recovery_bundle("python", args, board="crumpet", bundle=root, lk_build=CRUMPET_STOCK)
            self.assertTrue(any("device_data.py" in str(c[1]) for c in cmds))

            # Corrupted cached payload digest must NOT be reused!
            bundle.write_bytes(b"corrupted!")
            cmds, sel = make_selective()
            with patch.object(install_echo, "ensure_python_packages", side_effect=lambda py, *a, **kw: py), \
                    patch.object(install_echo, "run_checked", side_effect=sel):
                install_echo.ensure_recovery_bundle("python", args, board="crumpet", bundle=root, lk_build=CRUMPET_STOCK)
            self.assertTrue(any("build_echo_fastboot.py" in str(c[1]) for c in cmds))

            # Interrupted instrumentation must NOT publish an incomplete cache and must clean up staging files!
            bundle.unlink()
            bundle.with_suffix(".json").unlink()
            cmds, sel = make_selective(fail_device_data=True)
            with patch.object(install_echo, "ensure_python_packages", side_effect=lambda py, *a, **kw: py), \
                    patch.object(install_echo, "run_checked", side_effect=sel):
                with self.assertRaisesRegex(RuntimeError, "simulated device_data failure"):
                    install_echo.ensure_recovery_bundle("python", args, board="crumpet", bundle=root, lk_build=CRUMPET_LK1)
            self.assertFalse(bundle.exists())
            self.assertFalse(bundle.with_suffix(".json").exists())
            self.assertEqual(list(root.glob("*.staging-*")), [])

            # H4: Non-boolean readonly ({}) or case-variant ReadOnly cached manifest must NOT be reused for readonly=True
            ro_bundle = root / "crumpet-recovery-ro.bin"
            ro_bundle.write_bytes(raw)
            for bad_ro in ({"readonly": {}}, {"ReadOnly": True}, {"readonly": False}):
                bad_meta = {k: v for k, v in meta.items() if k != "readonly"}
                bad_meta.update(bad_ro)
                ro_bundle.with_suffix(".json").write_text(json.dumps(bad_meta))
                cmds, sel = make_selective()
                with patch.object(install_echo, "ensure_python_packages", side_effect=lambda py, *a, **kw: py), \
                        patch.object(install_echo, "run_checked", side_effect=sel):
                    install_echo.ensure_recovery_bundle(
                        "python", args, board="crumpet", bundle=root, readonly=True, lk_build=CRUMPET_STOCK)
                self.assertTrue(any("build_echo_fastboot.py" in str(c[1]) and "--readonly" in c for c in cmds), bad_ro)

            # Different LK build rebuilds with --lk-build and passes it to device_data.
            cmds, sel = make_selective()
            with patch.object(install_echo, "ensure_python_packages", side_effect=lambda py, *a, **kw: py), \
                    patch.object(install_echo, "run_checked", side_effect=sel):
                found = install_echo.ensure_recovery_bundle(
                    "python", args, board="crumpet", bundle=root, lk_build=CRUMPET_LK1)
            self.assertEqual(found, bundle)
            build_cmd = next(c for c in cmds if "build_echo_fastboot.py" in str(c[1]))
            self.assertIn(CRUMPET_LK1, build_cmd)
            data_cmd = next(c for c in cmds if "device_data.py" in str(c[1]))
            self.assertIn(CRUMPET_LK1, data_cmd)

    def test_device_data_rejects_readonly_and_runner_rejects_contradictory_manifests(self):
        import tempfile
        kernel_sha = hashlib.sha256(self.kernel).hexdigest()
        with patch.dict(device_data.PROFILE, {"supported_recovery_kernels": {kernel_sha: "synthetic"}}):
            ro_base, ro_manifest = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b",
                                                  lk_loader=True, readonly=True)
            with self.assertRaisesRegex(ValueError, "read-only recovery bundle"):
                device_data.build_capture_bundle(ro_base, ro_manifest)
            # Even if manifest readonly flag is stripped, boot header / FDT echo.readonly=1 must still be rejected!
            forged = dict(ro_manifest, readonly=False)
            with self.assertRaisesRegex(ValueError, "readonly metadata disagrees"):
                device_data.build_capture_bundle(ro_base, forged)

            # H6 on device_data: header missing NUL, header containing \r, and readonly header with writable FDT must all be rejected!
            rw_base, rw_manifest = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b",
                                                  lk_loader=True, readonly=False)
            def mutate_header(new_hdr_field):
                buf = bytearray(rw_base)
                buf[64:576] = new_hdr_field
                raw_mut = bytes(buf)
                return raw_mut, dict(rw_manifest, bundle_size=len(raw_mut),
                                     bundle_sha256=hashlib.sha256(raw_mut).hexdigest())

            no_nul_bin, no_nul_meta = mutate_header(b"a" * 512)
            with self.assertRaisesRegex(ValueError, "not NUL-terminated"):
                device_data.build_capture_bundle(no_nul_bin, no_nul_meta)

            cr_hdr = fastboot.boot_cmdline("b", len(self.ramdisk), readonly=False)[:-1] + b"\r\0"
            cr_bin, cr_meta = mutate_header(cr_hdr.ljust(512, b"\0"))
            with self.assertRaisesRegex(ValueError, "non-printable or control characters"):
                device_data.build_capture_bundle(cr_bin, cr_meta)

            ro_hdr = fastboot.boot_cmdline("b", len(self.ramdisk), readonly=True)
            ro_hdr_bin, ro_hdr_meta = mutate_header(ro_hdr.ljust(512, b"\0"))
            with self.assertRaisesRegex(ValueError, "readonly metadata disagrees"):
                device_data.build_capture_bundle(ro_hdr_bin, ro_hdr_meta)

        # H3: Full ANDROID! bundle validation rejects missing/oversized/wrong FDT geometry
        # and any cmdline/FDT bootargs disagreement (including non-readonly args like initrd).
        base_bin, base_manifest = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b",
                                                 lk_loader=True, readonly=True)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "real-ro.bin"
            path.write_bytes(base_bin)
            path.with_suffix(".json").write_text(json.dumps(base_manifest))
            loaded, loaded_meta = runner.load_bundle(path)
            self.assertEqual(len(loaded), len(base_bin))
            self.assertTrue(loaded_meta["readonly"])

            # Missing fdt_size or fdt_offset must be rejected (H3 + L5)
            missing_fdt = dict(base_manifest)
            missing_fdt.pop("fdt_size")
            path.with_suffix(".json").write_text(json.dumps(missing_fdt))
            with self.assertRaisesRegex(ValueError, "missing fdt_offset or fdt_size"):
                runner.load_bundle(path)
            missing_off = dict(base_manifest)
            missing_off.pop("fdt_offset")
            path.with_suffix(".json").write_text(json.dumps(missing_off))
            with self.assertRaisesRegex(ValueError, "missing fdt_offset or fdt_size"):
                runner.load_bundle(path)

            # H4: Non-boolean readonly ({}) and case-variant ReadOnly keys must be rejected,
            # and --readonly must reject writable bundles before USB access.
            path.with_suffix(".json").write_text(json.dumps(dict(base_manifest, readonly={})))
            with self.assertRaisesRegex(ValueError, "readonly must be a boolean"):
                runner.load_bundle(path)
            case_variant = {k: v for k, v in base_manifest.items() if k != "readonly"}
            case_variant["ReadOnly"] = True
            path.with_suffix(".json").write_text(json.dumps(case_variant))
            with self.assertRaisesRegex(ValueError, "Ambiguous readonly key"):
                runner.load_bundle(path)

            def make_fdt(node_props):
                strings_blob = b"bootargs\0"
                body = bytearray(struct.pack(">I", 1) + b"\0\0\0\0")
                for node_name, vals in node_props:
                    raw_name = node_name.encode("ascii") + b"\0"
                    body += struct.pack(">I", 1) + raw_name + bytes((-len(raw_name)) % 4)
                    for val in vals:
                        body += struct.pack(">III", 3, len(val), 0)
                        body += val + bytes((-len(val)) % 4)
                    body += struct.pack(">I", 2)
                body += struct.pack(">II", 2, 9)
                hdr_len = 40
                fdt_hdr = struct.pack(
                    ">10I", 0xD00DFEED, hdr_len + len(body) + len(strings_blob),
                    hdr_len, hdr_len + len(body), 40, 17, 16, 0,
                    len(strings_blob), len(body),
                )
                return fdt_hdr + bytes(body) + strings_blob

            def write_custom_fdt(fdt_bytes, cmdline_bytes=None):
                buf = bytearray(base_bin)
                if cmdline_bytes is not None:
                    buf[64:576] = cmdline_bytes.ljust(512, b"\0")
                buf[0x980000:0x980000 + len(fdt_bytes)] = fdt_bytes
                raw_out = bytes(buf)
                path.write_bytes(raw_out)
                meta_out = dict(
                    base_manifest,
                    fdt_size=hex(len(fdt_bytes)),
                    fdt_sha256=hashlib.sha256(fdt_bytes).hexdigest(),
                    bundle_size=len(raw_out),
                    bundle_sha256=hashlib.sha256(raw_out).hexdigest(),
                )
                if cmdline_bytes is not None:
                    meta_out["cmdline"] = cmdline_bytes.split(b"\0", 1)[0].decode("ascii")
                path.with_suffix(".json").write_text(json.dumps(meta_out))

            rw_val = fastboot.boot_cmdline("b", len(self.ramdisk), readonly=False)
            ro_val = fastboot.boot_cmdline("b", len(self.ramdisk), readonly=True)

            # M9: Duplicate /chosen/bootargs property in FDT must be rejected even if the last one matches header
            dup_fdt = make_fdt([("chosen", [rw_val, ro_val])])
            with self.assertRaisesRegex(ValueError, "Duplicate FDT property"):
                fastboot.fdt_properties(dup_fdt)
            write_custom_fdt(dup_fdt)
            with self.assertRaisesRegex(ValueError, "Duplicate FDT property"):
                runner.load_bundle(path, require_readonly=True)

            # H5: Conflicting /chosen@0 + /chosen nodes must be rejected before handoff
            chosen0_fdt = make_fdt([("chosen@0", [rw_val]), ("chosen", [ro_val])])
            write_custom_fdt(chosen0_fdt)
            with self.assertRaisesRegex(ValueError, "must contain only /chosen"):
                runner.load_bundle(path, require_readonly=True)

            # H6: Unterminated FDT bootargs and CR-suffixed echo.readonly=1\r must be rejected
            unterminated_fdt = make_fdt([("chosen", [ro_val[:-1]])])
            write_custom_fdt(unterminated_fdt)
            with self.assertRaisesRegex(ValueError, "canonically NUL-terminated"):
                runner.load_bundle(path, require_readonly=True)

            cr_cmd = ro_val[:-1] + b"\r\0"
            cr_fdt = make_fdt([("chosen", [cr_cmd])])
            write_custom_fdt(cr_fdt, cmdline_bytes=cr_cmd)
            with self.assertRaisesRegex(ValueError, "non-printable or control characters"):
                runner.load_bundle(path, require_readonly=True)

            # Restore valid ro bundle for remaining checks
            path.write_bytes(base_bin)
            path.with_suffix(".json").write_text(json.dumps(base_manifest))

            # Oversized fdt_size must be rejected
            oversized = dict(base_manifest, fdt_size=hex(len(base_bin)))
            path.with_suffix(".json").write_text(json.dumps(oversized))
            with self.assertRaisesRegex(ValueError, "Invalid bundle FDT geometry"):
                runner.load_bundle(path)

            # Contradictory initrd argument between boot header and FDT (with matching readonly=True) must be rejected
            alt_cmd = fastboot.boot_cmdline("b", len(self.ramdisk), readonly=True).replace(b"0x45990000", b"0x459a0000")
            mismatched = bytearray(base_bin)
            mismatched[64:576] = alt_cmd.ljust(512, b"\0")
            mismatched_bytes = bytes(mismatched)
            path.write_bytes(mismatched_bytes)
            mismatched_meta = dict(
                base_manifest,
                cmdline=alt_cmd.rstrip(b"\0").decode(),
                bundle_size=len(mismatched_bytes),
                bundle_sha256=hashlib.sha256(mismatched_bytes).hexdigest(),
            )
            path.with_suffix(".json").write_text(json.dumps(mismatched_meta))
            with self.assertRaisesRegex(ValueError, "header cmdline disagrees with embedded FDT bootargs"):
                runner.load_bundle(path)

            # Contradictory readonly flag in FDT with missing or oversized fdt_size must also be rejected
            rw_bin, rw_manifest = fastboot.build(self.kernel, self.fdt, self.ramdisk, "b",
                                                 lk_loader=True, readonly=False)
            # H4: --readonly rejects a valid writable bundle before touching USB
            rw_path = Path(folder) / "real-rw.bin"
            rw_path.write_bytes(rw_bin)
            rw_path.with_suffix(".json").write_text(json.dumps(rw_manifest))
            with patch.object(lk, "open_fastboot") as mock_open:
                self.assertEqual(runner.main(["--bundle", str(rw_path), "--check", "--readonly"]), 1)
            mock_open.assert_not_called()
            # And non-boolean/case-variant readonly on writable payload rejected too
            rw_path.with_suffix(".json").write_text(json.dumps(dict(rw_manifest, readonly={})))
            with patch.object(lk, "open_fastboot") as mock_open:
                self.assertEqual(runner.main(["--bundle", str(rw_path), "--check", "--readonly"]), 1)
            mock_open.assert_not_called()
            rw_case = {k: v for k, v in rw_manifest.items() if k != "readonly"}
            rw_case["ReadOnly"] = True
            rw_path.with_suffix(".json").write_text(json.dumps(rw_case))
            with patch.object(lk, "open_fastboot") as mock_open:
                self.assertEqual(runner.main(["--bundle", str(rw_path), "--check", "--readonly"]), 1)
            mock_open.assert_not_called()

            forged_hdr = bytearray(rw_bin)
            ro_cmd = fastboot.boot_cmdline("b", len(self.ramdisk), readonly=True)
            forged_hdr[64:576] = ro_cmd.ljust(512, b"\0")
            forged_bytes = bytes(forged_hdr)
            path.write_bytes(forged_bytes)
            forged_meta = dict(
                rw_manifest,
                readonly=True,
                cmdline=ro_cmd.rstrip(b"\0").decode(),
                bundle_size=len(forged_bytes),
                bundle_sha256=hashlib.sha256(forged_bytes).hexdigest(),
            )
            path.with_suffix(".json").write_text(json.dumps(forged_meta))
            with self.assertRaisesRegex(ValueError, "disagrees with embedded FDT bootargs"):
                runner.load_bundle(path)
            forged_no_fdt = dict(forged_meta)
            forged_no_fdt.pop("fdt_size")
            path.with_suffix(".json").write_text(json.dumps(forged_no_fdt))
            with self.assertRaisesRegex(ValueError, "missing fdt_offset or fdt_size"):
                runner.load_bundle(path)

        # run_echo_fastboot.load_bundle rejects readonly/cmdline disagreements and contradictory metadata
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.bin"
            hdr = bytearray(0x2000)
            hdr[64:64 + len(b"console=tty0")] = b"console=tty0"
            path.write_bytes(bytes(hdr))
            base_meta = {
                "bundle_size": len(hdr),
                "bundle_sha256": hashlib.sha256(hdr).hexdigest(),
                "entry_thumb": "0x41e1d585",
                "persistent_operations": [],
                "target_product": "CRUMPET",
                "lk_build": CRUMPET_STOCK,
            }
            # readonly=True without echo.readonly=1 in boot header cmdline
            path.with_suffix(".json").write_text(json.dumps(dict(base_meta, readonly=True)))
            with self.assertRaisesRegex(ValueError, "readonly metadata disagrees"):
                runner.load_bundle(path)
            # manifest cmdline disagrees with embedded boot header cmdline
            path.with_suffix(".json").write_text(json.dumps(dict(base_meta, cmdline="console=ttyS0")))
            with self.assertRaisesRegex(ValueError, "cmdline disagrees"):
                runner.load_bundle(path)
            # Contradictory lk_build vs lk_build_desc rejected before opening device
            path.with_suffix(".json").write_text(json.dumps(dict(base_meta, lk_build_desc=CRUMPET_LK1)))
            with patch.object(lk, "open_fastboot") as mock_open:
                rc = runner.main(["--bundle", str(path), "--check"])
            self.assertEqual(rc, 1)
            mock_open.assert_not_called()
            # Contradictory board vs target_product rejected before opening device
            path.with_suffix(".json").write_text(json.dumps(dict(base_meta, board="doebrite")))
            with patch.object(lk, "open_fastboot") as mock_open:
                rc = runner.main(["--bundle", str(path), "--check"])
            self.assertEqual(rc, 1)
            mock_open.assert_not_called()


class BootchainProfileTests(unittest.TestCase):
    def test_profile_json_contains_older_crumpet_bootchains(self):
        profiles = {p["name"]: p for p in firmware_profile.get_stock_profiles()}
        self.assertIn("ns6548", profiles)
        self.assertIn("ns6555", profiles)
        ns6548, ns6555 = profiles["ns6548"], profiles["ns6555"]
        self.assertEqual(ns6548["boot0_tail_sha256"],
                         "2cf5e9dc630ca4ac218be3de4025be3847f05b67b09af92a07874283445c9d4b")
        self.assertEqual(ns6548["boot0_after_donor_sha256"],
                         "c16e9ba4bf899767325e69fe19a1ba67a7c1ca88a0fe08a1806b7a24482e2f3e")
        self.assertEqual(ns6548["oem_code_sha256"],
                         "6a79c5a7ac2022b35f51d5fb4fc5f012209d4375b2f405d56bfbef6281c533fe")
        self.assertEqual(ns6548["tee1_blocks_sha256"]["0"],
                         "05d0cf149f4cdecbf837750c775d19bd04d88f36448e10a9c16e146515b58477")
        self.assertEqual(ns6548["tee1_blocks_sha256"]["11"], FULL_BLOCK11_SHA)
        self.assertEqual(ns6548["tee2_atf_size"], 0xE600)
        self.assertEqual(ns6548["tee2_tee_offset"], 0xE800)
        self.assertEqual(ns6548["tee2_tee_size"], 0x232E00)
        self.assertEqual(ns6548["tee2_tee_sha256"],
                         "0b8551de24dd9dc4c9cbfad73316ef9fbe12fe50ce003e01fd9c30a6590fcd96")
        self.assertEqual(ns6555["boot0_tail_sha256"],
                         "af61364a82a0ffa32d2db068885d39750e00694083320722f2b506e7a4b09a87")
        self.assertEqual(ns6555["boot0_after_donor_sha256"],
                         "29751a5a977da32bdfb9d897b9374ef5787e98e69615f5299fb13937358e6dad")
        self.assertEqual(ns6555["oem_code_sha256"],
                         "7dc50818068a01fb022e363166d64c2a299ff3d9e20437db271deb359f34ae1e")
        self.assertEqual(ns6555["tee1_blocks_sha256"]["0"],
                         "c447047cf717217dfb6d0025c428bf46218553f02ece95121dc477c248522ab6")
        self.assertEqual(ns6555["tee2_tee_size"], 0x232C00)
        self.assertEqual(ns6555["tee2_atf_sha256"],
                         "830798ba8fe05562c2a69f704334ce7bb14fd8e10e68576ce2dd3087de512816")

    def test_firmware_bridge_patches_tee_size_for_ns6548(self):
        base = firmware_profile.select_firmware_bridge(0xD600, 0x232C00)
        e600 = firmware_profile.select_firmware_bridge(0xE600, 0x232C00)
        ns6548 = firmware_profile.select_firmware_bridge(0xE600, 0x232E00)
        self.assertEqual(struct.unpack_from("<I", e600, 0x02D0)[0], 0xE3022C00)
        self.assertEqual(struct.unpack_from("<I", ns6548, 0x02D0)[0], 0xE3022E00)
        self.assertEqual(struct.unpack_from("<I", ns6548, 0x02C4)[0], 0xE3A02CE6)
        self.assertEqual(struct.unpack_from("<I", ns6548, 0x02D4)[0], 0xE2861B3A)
        self.assertEqual(struct.unpack_from("<I", ns6548, 0x0500)[0], 0xE320F000)
        self.assertEqual(len(ns6548), len(base))
        diffs = {i for i in range(len(base)) if base[i] != ns6548[i]}
        self.assertTrue(all(0x02C4 <= i < 0x02C8 or 0x02D0 <= i < 0x02D4 or 0x02D4 <= i < 0x02D8
                            or 0x0500 <= i < 0x0504 for i in diffs))
        with self.assertRaisesRegex(ValueError, "unsupported TEE container size"):
            firmware_profile.select_firmware_bridge(0xE600, 0x232D00)
        with self.assertRaisesRegex(ValueError, "unsupported ATF container size"):
            firmware_profile.select_firmware_bridge(0xF600, 0x232C00)

    def test_firmware_bridge_relocates_preloader_symbols_for_ns6548_and_ns6555(self):
        profiles = {p["name"]: p for p in firmware_profile.get_stock_profiles()}
        base_e600 = firmware_profile.select_firmware_bridge(0xE600, 0x232C00)
        # NS6571 and NS6561 share identical preloader symbol and SRAM BSS addresses
        self.assertEqual(
            firmware_profile.select_firmware_bridge(
                0xE600, 0x232C00, oem_code_sha256=profiles["ns6571"]["oem_code_sha256"]),
            base_e600,
        )
        self.assertEqual(
            firmware_profile.select_firmware_bridge(
                0xE600, 0x232C00, oem_code_sha256=profiles["ns6561"]["oem_code_sha256"]),
            base_e600,
        )
        # NS6555 relocates preloader code/data/BSS symbols and keeps tee_size=0x232C00
        b55 = firmware_profile.select_firmware_bridge(
            0xE600, 0x232C00, oem_code_sha256=profiles["ns6555"]["oem_code_sha256"])
        self.assertEqual(struct.unpack_from("<I", b55, 0x0074)[0], 0xE3094744)
        self.assertEqual(struct.unpack_from("<I", b55, 0x0094)[0], 0xE3059B99)
        self.assertEqual(struct.unpack_from("<I", b55, 0x0288)[0], 0xE5951068)
        self.assertEqual(struct.unpack_from("<I", b55, 0x0298)[0], 0x05950070)
        self.assertEqual(struct.unpack_from("<I", b55, 0x0514)[0], 0xE28610B0)
        self.assertEqual(struct.unpack_from("<I", b55, 0x0534)[0], 0xE2862044)
        self.assertEqual(struct.unpack_from("<I", b55, 0x0680)[0], 0x00216291)
        self.assertEqual(struct.unpack_from("<I", b55, 0x0690)[0], 0x002162A1)
        self.assertEqual(struct.unpack_from("<I", b55, 0x0594)[0], 0xE30E3315)
        self.assertEqual(struct.unpack_from("<I", b55, 0x02D0)[0], 0xE3022C00)
        # NS6548 relocates preloader code/data/BSS symbols AND patches tee_size=0x232E00
        b48 = firmware_profile.select_firmware_bridge(
            0xE600, 0x232E00, oem_code_sha256=profiles["ns6548"]["oem_code_sha256"])
        self.assertEqual(struct.unpack_from("<I", b48, 0x0074)[0], 0xE3094744)
        self.assertEqual(struct.unpack_from("<I", b48, 0x0094)[0], 0xE3059B71)
        self.assertEqual(struct.unpack_from("<I", b48, 0x0680)[0], 0x00216251)
        self.assertEqual(struct.unpack_from("<I", b48, 0x0690)[0], 0x00216261)
        self.assertEqual(struct.unpack_from("<I", b48, 0x0594)[0], 0xE30E32ED)
        self.assertEqual(struct.unpack_from("<I", b48, 0x02D0)[0], 0xE3022E00)
        # Unknown OEM preloader hash must fail closed
        with self.assertRaisesRegex(ValueError, "unsupported OEM preloader"):
            firmware_profile.select_firmware_bridge(0xE600, 0x232C00, oem_code_sha256="0" * 64)
        # Newly added stock profile without an explicit bridge_variant must fail closed (H2)
        unmapped_prof = {
            "name": "ns9999",
            "oem_code_sha256": "f" * 64,
            "tee2_atf_size": 0xE600,
            "tee2_tee_size": 0x232C00,
        }
        with patch.object(firmware_profile, "get_stock_profiles", return_value=[unmapped_prof]):
            with self.assertRaisesRegex(ValueError, "missing a qualified bridge_variant"):
                firmware_profile.select_firmware_bridge(0xE600, 0x232C00, oem_code_sha256="f" * 64)
        # build_bootchain.inputs must reject malformed/short OEM preloader code (H2)
        import build_bootchain
        with self.assertRaisesRegex(ValueError, "unexpected OEM preloader code length"):
            build_bootchain.inputs(
                {"meid": b"EchoMuseDummyID1", "oem_code": b"short", "board_compatible": b"amzn,crumpet-pvt"},
                donor_preloader=b"donor", stock_pvt_dtb=b"dtb",
            )

    def _leftover_stage(self, *, tee_size, lk_body_size, lk_offset, prepared_atags=None,
                        bridge_variant="ns6571", profile_tee_size=None):
        fdt = _sd_card_fdt()
        donor = bytes(0x40000)
        oem = (b"O" if bridge_variant == "ns6571" else bridge_variant.encode("ascii")[:1]) * firmware_profile.STOCK_REF["oem_code_size"]
        oem_sha = hashlib.sha256(oem).hexdigest()
        profile = {
            "name": f"synthetic-{bridge_variant}",
            "oem_code_sha256": oem_sha,
            "bridge_variant": bridge_variant,
            "tee2_atf_size": 0xE600,
            "tee2_tee_size": tee_size if profile_tee_size is None else profile_tee_size,
        }
        with patch.object(firmware_profile, "get_stock_profiles", return_value=[profile]):
            bridge = firmware_profile.select_firmware_bridge(0xE600, tee_size, oem_code_sha256=oem_sha)
        cfg = {
            "dtb": fdt,
            "initrd_end_offset": bootchain._find_fdt_initrd_end_offset(fdt),
            "bridge": bridge,
            "oem": oem,
            "meid": b"EchoMuseDummyID1",
            "donor": donor,
            "atf_size": 0xE600,
            "tee_size": tee_size,
        }
        if prepared_atags is not None:
            cfg["fastboot_args"] = prepared_atags
        with patch.object(slot_loader.reader, "DONOR_SHA", hashlib.sha256(donor).hexdigest()), \
                patch.object(firmware_profile, "get_stock_profiles", return_value=[profile]):
            stage = slot_loader.build(firmware=cfg, uart=True, lk_body_size=lk_body_size,
                                      lk_offset=lk_offset)
        tee1 = bytearray(0x500000)
        tee1[11 * slot_loader.BLOCK:12 * slot_loader.BLOCK] = stage
        return bytes(tee1), donor, profile

    def test_slot_loader_lk_sizes_and_offsets_roundtrip_through_post_ota_block11(self):
        atags = _prepared_atags()
        for variant, tee_size in (("ns6555", 0x232C00), ("ns6548", 0x232E00)):
            for lk_body_size, lk_offset in ((233532, 0x100000), (233508, 0x280000),
                                            (232680, 0x100000), (232680, 0x280000)):
                with self.subTest(variant=variant, tee_size=hex(tee_size),
                                  lk_body_size=lk_body_size, lk_offset=hex(lk_offset)):
                    tee1, donor, profile = self._leftover_stage(
                        tee_size=tee_size, lk_body_size=lk_body_size, lk_offset=lk_offset,
                        prepared_atags=atags, bridge_variant=variant)
                    with patch.object(firmware_profile, "get_stock_profiles", return_value=[profile]), \
                            patch.object(slot_loader.reader, "DONOR_SHA",
                                         hashlib.sha256(donor).hexdigest()):
                        serial = bootchain._extract_leftover_block11_serial(tee1, donor=donor)
                    self.assertEqual(serial, "G091470502050TEST")
        # M4: unqualified OEM/container cross-combination (e.g. ns6555 OEM paired with 0x232E00
        # even when another profile in get_stock_profiles uses 0x232E00) must be rejected!
        bad_tee1, donor, prof_ns6555 = self._leftover_stage(
            tee_size=0x232E00, lk_body_size=233508, lk_offset=0x100000,
            prepared_atags=atags, bridge_variant="ns6555", profile_tee_size=0x232C00)
        other_prof = {
            "name": "other-ns6548", "oem_code_sha256": "1" * 64,
            "bridge_variant": "ns6548", "tee2_atf_size": 0xE600, "tee2_tee_size": 0x232E00,
        }
        with patch.object(firmware_profile, "get_stock_profiles", return_value=[prof_ns6555, other_prof]), \
                patch.object(slot_loader.reader, "DONOR_SHA", hashlib.sha256(donor).hexdigest()):
            self.assertIsNone(bootchain._extract_leftover_block11_serial(bad_tee1, donor=donor))
        with self.assertRaisesRegex(ValueError, "unsupported LK NAND offset"):
            self._leftover_stage(tee_size=0x232C00, lk_body_size=233532, lk_offset=0x200000)
        with self.assertRaisesRegex(ValueError, "unsupported LK body size"):
            self._leftover_stage(tee_size=0x232C00, lk_body_size=233533, lk_offset=0x100000)

    def _make_lk_partition(self, body_size, fill_byte, total_size=lk_profiles.LK_PARTITION_SIZE):
        header = bytearray(0x200)
        struct.pack_into("<II", header, 0, lk_profiles.LK_MTK_MAGIC, body_size)
        body = bytes([fill_byte]) * body_size
        full = bytes(header) + body
        if total_size < len(full):
            return full[:total_size]
        return full.ljust(total_size, b"\xff")

    def test_button_fastboot_lk_real_identification_truncation_and_read_errors(self):
        import subprocess
        table = (
            'mtd2: 00180000 00040000 "lk_a"\n'
            'mtd3: 00180000 00040000 "lk_b"\n'
        )
        # Build synthetic full-size LK partitions with real find_profile_for_lk() (no mock of find_profile_for_lk!)
        lk_old = self._make_lk_partition(232680, 0x11)
        lk_new = self._make_lk_partition(233532, 0x22)
        p_old = lk_profiles.get_profile(CRUMPET_LK1, "crumpet")
        p_new = lk_profiles.get_profile(CRUMPET_STOCK, "crumpet")
        synth_profiles = {
            CRUMPET_LK1: lk_profiles.LKProfile(
                p_old.board, p_old.build, p_old.description, p_old.body_size,
                hashlib.sha256(lk_old[0x200:0x200 + 232680]).hexdigest(), p_old.symbols,
            ),
            CRUMPET_STOCK: lk_profiles.LKProfile(
                p_new.board, p_new.build, p_new.description, p_new.body_size,
                hashlib.sha256(lk_new[0x200:0x200 + 233532]).hexdigest(), p_new.symbols,
            ),
        }
        with patch.object(lk_profiles, "PROFILES", synth_profiles), \
                patch.dict(lk_profiles.BOARD_PROFILES, {"crumpet": tuple(synth_profiles.values())}):
            # H1: Direct find_profile_for_lk rejects truncated and oversized buffers, accepts exact 0x180000
            truncated_old = lk_old[:0x200 + 232680]
            oversized_old = lk_old + b"\xff"
            self.assertIsNone(lk_profiles.find_profile_for_lk(truncated_old, "crumpet"))
            self.assertIsNone(lk_profiles.find_profile_for_lk(oversized_old, "crumpet"))
            self.assertEqual(lk_profiles.find_profile_for_lk(lk_old, "crumpet").build, CRUMPET_LK1)

            # Issue #9 exact ordering: older qualified lk_a (20210414) + newer qualified lk_b (20230407) -> prefers lk_a
            reads = []
            images = {"/dev/mtd/mtd2": lk_old, "/dev/mtd/mtd3": lk_new}
            def adb_ok(*args):
                reads.append(args[-1])
                return images[args[-1]]
            slot, offset, profile, image = bootchain.button_fastboot_lk(adb_ok, table)
            self.assertEqual((slot, offset, profile.build, len(image)),
                             ("lk_a", 0x100000, CRUMPET_LK1, lk_profiles.LK_PARTITION_SIZE))
            # M1: Must return immediately once lk_a qualifies without reading lk_b!
            self.assertEqual(reads, ["/dev/mtd/mtd2"])

            # H1: Truncated lk_a read must NOT qualify -> falls back cleanly to complete lk_b
            images["/dev/mtd/mtd2"] = truncated_old
            slot, offset, profile, image = bootchain.button_fastboot_lk(adb_ok, table)
            self.assertEqual((slot, offset, profile.build), ("lk_b", 0x280000, CRUMPET_STOCK))

            # M1: Valid lk_a + unreadable lk_b succeeds immediately
            def adb_lkb_fails(*args):
                if args[-1] == "/dev/mtd/mtd3":
                    raise subprocess.CalledProcessError(1, args)
                return lk_old
            slot, offset, profile, _ = bootchain.button_fastboot_lk(adb_lkb_fails, table)
            self.assertEqual((slot, offset, profile.build), ("lk_a", 0x100000, CRUMPET_LK1))

            # M1: Unreadable lk_a + valid lk_b falls back to lk_b
            def adb_lka_fails(*args):
                if args[-1] == "/dev/mtd/mtd2":
                    raise subprocess.CalledProcessError(1, args)
                return lk_new
            slot, offset, profile, _ = bootchain.button_fastboot_lk(adb_lka_fails, table)
            self.assertEqual((slot, offset, profile.build), ("lk_b", 0x280000, CRUMPET_STOCK))

            # M1: Both unreadable raises RuntimeError fail-closed
            def adb_both_fail(*args):
                raise subprocess.CalledProcessError(1, args)
            with self.assertRaisesRegex(RuntimeError, "failed to read LK partition"):
                bootchain.button_fastboot_lk(adb_both_fail, table)

            # M8: ADB timeout on lk_a falls back to lk_b; timeout on both fails closed
            def adb_lka_timeout(*args):
                if args[-1] == "/dev/mtd/mtd2":
                    raise subprocess.TimeoutExpired(args, 180)
                return lk_new
            slot, offset, profile, _ = bootchain.button_fastboot_lk(adb_lka_timeout, table)
            self.assertEqual((slot, offset, profile.build), ("lk_b", 0x280000, CRUMPET_STOCK))

            def adb_both_timeout(*args):
                raise subprocess.TimeoutExpired(args, 180)
            with self.assertRaisesRegex(RuntimeError, "failed to read LK partition"):
                bootchain.button_fastboot_lk(adb_both_timeout, table)

            # Both unqualified raises ValueError
            images["/dev/mtd/mtd2"] = b"\x00" * lk_profiles.LK_PARTITION_SIZE
            images["/dev/mtd/mtd3"] = b"\x00" * lk_profiles.LK_PARTITION_SIZE
            with self.assertRaisesRegex(ValueError, "qualified original LK"):
                bootchain.button_fastboot_lk(adb_ok, table)

    def test_repeat_ensure_after_temporary_lka_fallback_recognizes_lkb_install(self):
        import subprocess
        import tempfile
        import types
        import build_bootchain as builder
        import donor_ota

        prof = next(p for p in firmware_profile.get_stock_profiles() if p["name"] == "ns6571")
        donor = bytes([0x33]) * 0x40000
        donor_atf = bytes([0x44]) * 0x20000
        oem = bytes([0x55]) * firmware_profile.STOCK_REF["oem_code_size"]
        boot0_size = firmware_profile.REQUIRED_PARTITIONS["brhgptpl_0"][1]
        tee1_size = firmware_profile.REQUIRED_PARTITIONS["tee1"][1]
        tee2_size = firmware_profile.REQUIRED_PARTITIONS["tee2"][1]
        stock_boot0 = bytearray(b"\xff" * boot0_size)
        stock_tee1 = bytearray(b"\xff" * tee1_size)
        stock_tee2 = bytes(tee2_size)
        idme = b"IDME-TEST-UNIT-01"
        devinfo = struct.pack("<I", 100) + b"\x00" * 400
        device_data_dict = {
            "serial": "G090TEST00000001",
            "idme": idme,
            "devinfo": devinfo,
            "preloader_atags": b"\x00" * 1024,
        }
        lk_old = self._make_lk_partition(232680, 0x11)
        lk_new = self._make_lk_partition(233532, 0x22)
        p_old = lk_profiles.get_profile(CRUMPET_LK1, "crumpet")
        p_new = lk_profiles.get_profile(CRUMPET_STOCK, "crumpet")
        synth_profiles = {
            CRUMPET_LK1: lk_profiles.LKProfile(
                p_old.board, p_old.build, p_old.description, p_old.body_size,
                hashlib.sha256(lk_old[0x200:0x200 + 232680]).hexdigest(), p_old.symbols,
            ),
            CRUMPET_STOCK: lk_profiles.LKProfile(
                p_new.board, p_new.build, p_new.description, p_new.body_size,
                hashlib.sha256(lk_new[0x200:0x200 + 233532]).hexdigest(), p_new.symbols,
            ),
        }
        mtd_nums = {"brhgptpl_0": 0, "lk_a": 2, "lk_b": 3, "idme_nand": 4, "misc": 8,
                    "tee1": 12, "boot_a": 13, "tee2": 14, "boot_b": 15}
        mtd_table = "".join(
            f'mtd{mtd_nums[name]}: {size:08x} 00040000 "{name}"\n'
            for name, (_, size) in firmware_profile.REQUIRED_PARTITIONS.items()
        )
        installed_preloader = bytes([0x77]) * 0x40000
        def fake_write_candidate(output, data, tee1=None, fastboot_args=None, **kw):
            output.mkdir(parents=True, exist_ok=True)
            cand = bytearray(tee1)
            marker = f"LK:{kw['lk_offset']:#x}:{kw['lk_body_size']}".encode()
            cand[0x2C0000:0x2C0000 + len(marker)] = marker
            (output / "tee1_firmware_candidate.bin").write_bytes(cand)
            return {"lk_offset": hex(kw["lk_offset"]), "lk_body_size": kw["lk_body_size"]}

        # Simulate Run 1 having installed with lk_b (0x280000) while lk_a was temporarily unreadable.
        patched_boot0 = bytearray(stock_boot0)
        patched_boot0[:0x40000] = installed_preloader
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            helper_bytes = b"HELPER"
            (td / "recovery-tools.json").write_text(
                json.dumps({"crumpet-bootchain_sha256": hashlib.sha256(helper_bytes).hexdigest()})
            )
            fake_write_candidate(td / "run1-fw", device_data_dict, tee1=bytes(stock_tee1),
                                 lk_offset=0x280000, lk_body_size=233532)
            installed_tee1 = (td / "run1-fw/tee1_firmware_candidate.bin").read_bytes()

            state = {"boot0": bytes(stock_boot0), "tee1": bytes(stock_tee1), "lka_readable": False, "stock": True}
            staged = {}

            def fake_run(cmd, **_kw):
                args_tail = cmd[3:]
                if args_tail == ["exec-out", "cat", bootchain.BACKEND]:
                    out = helper_bytes
                elif args_tail == ["shell", "cat /proc/mtd"]:
                    out = mtd_table.encode()
                elif args_tail[0] == "shell" and "info" in args_tail[1]:
                    dev = args_tail[1].split()[-1]
                    sz = {"/dev/mtd/mtd0": boot0_size, "/dev/mtd/mtd12": tee1_size, "/dev/mtd/mtd14": tee2_size}[dev]
                    out = f"size={sz} erasesize=262144 writesize=4096\n".encode()
                elif args_tail[0] == "push":
                    staged[args_tail[2]] = Path(args_tail[1]).read_bytes()
                    out = b""
                elif args_tail[0] == "shell" and " check " in args_tail[1]:
                    out = b""
                elif args_tail[0] == "shell" and " write " in args_tail[1]:
                    tokens = args_tail[1].split()
                    dev, off, remote = tokens[2], int(tokens[3], 0), tokens[4]
                    key = "boot0" if dev == "/dev/mtd/mtd0" else "tee1"
                    buf = bytearray(state[key])
                    data_blk = staged[remote]
                    buf[off:off + len(data_blk)] = data_blk
                    state[key] = bytes(buf)
                    out = b""
                elif args_tail[0] == "shell" and " read " in args_tail[1]:
                    tokens = args_tail[1].split()
                    dev, off, length, remote = tokens[2], int(tokens[3], 0), int(tokens[4], 0), tokens[5]
                    key = "boot0" if dev == "/dev/mtd/mtd0" else "tee1"
                    staged[remote] = state[key][off:off + length]
                    out = b""
                elif args_tail[0] == "shell" and "rm -f" in args_tail[1]:
                    out = b""
                elif args_tail[:2] == ["exec-out", "cat"] and args_tail[2] in staged:
                    out = staged[args_tail[2]]
                elif args_tail == ["exec-out", "cat", "/dev/mtd/mtd0"]:
                    out = state["boot0"]
                elif args_tail == ["exec-out", "cat", "/dev/mtd/mtd12"]:
                    out = state["tee1"]
                elif args_tail == ["exec-out", "cat", "/dev/mtd/mtd14"]:
                    out = stock_tee2
                elif args_tail == ["exec-out", "cat", "/dev/mtd/mtd4"]:
                    out = idme
                elif args_tail == ["exec-out", "cat", "/dev/mtd/mtd2"]:
                    if not state["lka_readable"]:
                        raise subprocess.TimeoutExpired(cmd, 180)
                    out = lk_old
                elif args_tail == ["exec-out", "cat", "/dev/mtd/mtd3"]:
                    out = lk_new
                else:
                    raise AssertionError(f"unexpected adb call: {cmd}")
                return types.SimpleNamespace(stdout=out, stderr=b"", returncode=0)

            base_args = dict(
                adb="adb", serial="G090TEST00000001",
                execute=True, ensure=True, button_fastboot=True,
                donor_dir=None, donor_ota=None, download_donor=False,
            )
            with patch.object(bootchain, "ROOT", td), \
                    patch.object(lk_profiles, "PROFILES", synth_profiles), \
                    patch.dict(lk_profiles.BOARD_PROFILES, {"crumpet": tuple(synth_profiles.values())}), \
                    patch.object(donor_ota, "load_donor_pair", return_value=(donor, donor_atf)), \
                    patch.object(bootchain.subprocess, "run", side_effect=fake_run), \
                    patch.object(device_data, "collect"), \
                    patch.object(device_data, "load_device_data", return_value=dict(device_data_dict)), \
                    patch.object(bootchain, "select_stock_profile", return_value=(prof, {"tee2_ok": True})), \
                    patch.object(bootchain, "is_stock_bootchain", side_effect=lambda *_a, **_kw: state["stock"]), \
                    patch.object(bootchain, "is_stock_with_leftover_block11", return_value=False), \
                    patch.object(bootchain, "device_preloader", return_value=installed_preloader), \
                    patch.object(bootchain, "extract_oem_code", return_value=oem), \
                    patch.object(bootchain, "validate_boot_layout"), \
                    patch("lk_bootargs.prepare", return_value=b"\x00" * 1024), \
                    patch.object(builder, "write_candidate", side_effect=fake_write_candidate):
                # Run 1: lk_a times out -> falls back to lk_b (0x280000) and installs
                bootchain.install(types.SimpleNamespace(work=td / "run1", **base_args))
                self.assertEqual(state["boot0"], installed_preloader)
                self.assertEqual(state["tee1"], installed_tee1)
                plan1 = json.loads((td / "run1/install-plan.json").read_text())
                self.assertEqual(plan1["firmware"]["lk_offset"], "0x280000")

                # Run 2: lk_a is readable again -> must recognize existing exact lk_b install as already-installed!
                state["stock"] = False
                state["lka_readable"] = True
                bootchain.install(types.SimpleNamespace(work=td / "run2", **base_args))
                plan2 = json.loads((td / "run2/install-plan.json").read_text())
                self.assertEqual(plan2["bootchain_state"], "already-installed")
                self.assertEqual(plan2["firmware"]["lk_offset"], "0x280000")
                self.assertEqual(plan2["regions"], [])

                # Run 3: Tampered tee1 must still fail closed even when both lk_a and lk_b are readable!
                tampered = bytearray(installed_tee1)
                tampered[0x2C0000] ^= 0xFF
                state["tee1"] = bytes(tampered)
                with self.assertRaisesRegex(ValueError, "neither qualified stock nor this unit's exact generated patch"):
                    bootchain.install(types.SimpleNamespace(work=td / "run3", **base_args))

    def test_standalone_build_bootchain_cli_profile_and_lk_requirements(self):
        import tempfile
        import build_bootchain as builder
        import donor_ota

        prof_old = next(p for p in firmware_profile.get_stock_profiles() if p["name"] == "ns6548")
        donor = bytes([0x33]) * 0x40000
        donor_atf = bytes([0x44]) * 0x20000
        oem = bytes([0x55]) * firmware_profile.STOCK_REF["oem_code_size"]
        lk_old = self._make_lk_partition(232680, 0x11)
        p_old = lk_profiles.get_profile(CRUMPET_LK1, "crumpet")
        synth_profiles = {
            CRUMPET_LK1: lk_profiles.LKProfile(
                p_old.board, p_old.build, p_old.description, p_old.body_size,
                hashlib.sha256(lk_old[0x200:0x200 + 232680]).hexdigest(), p_old.symbols,
            ),
        }
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            boot0_path = td / "boot0.bin"
            tee1_path = td / "tee1.bin"
            lk_path = td / "lk_b.bin"
            dd_dir = td / "device-data"
            dd_dir.mkdir()
            boot0_path.write_bytes(b"\xff" * 0x80000)
            tee1_path.write_bytes(b"\xff" * 0x300000)
            lk_path.write_bytes(lk_old)
            captured = {}

            def fake_write(output, _dd, **kw):
                captured.update(kw)
                return {"ok": True}

            base_argv = [
                "build_bootchain.py", "--device-data", str(dd_dir),
                "--stock-boot0", str(boot0_path), "--tee1", str(tee1_path),
                "--output", str(td / "out"), "--dummy-meid",
            ]
            with patch.object(donor_ota, "load_donor_pair", return_value=(donor, donor_atf)), \
                    patch.object(device_data, "load_device_data", return_value={"serial": "TEST", "idme": b"I", "devinfo": b"D"}), \
                    patch.object(builder, "extract_oem_code_from_boot0", return_value=oem), \
                    patch.object(builder, "write_candidate", side_effect=fake_write), \
                    patch.object(lk_profiles, "PROFILES", synth_profiles), \
                    patch.dict(lk_profiles.BOARD_PROFILES, {"crumpet": tuple(synth_profiles.values())}):
                # Unknown stock pair rejected
                with patch.object(sys, "argv", base_argv), \
                        patch.object(bootchain, "is_stock_bootchain", return_value=False):
                    with self.assertRaisesRegex(ValueError, "matching exactly one qualified stock profile"):
                        builder.main()
                # ns6548 without --lk-image rejected
                with patch.object(sys, "argv", base_argv), \
                        patch.object(bootchain, "is_stock_bootchain", side_effect=lambda _b, _t, profile=None: profile["name"] == "ns6548"):
                    with self.assertRaisesRegex(ValueError, "requires --lk-image"):
                        builder.main()
                # ns6548 with --lk-image and --lk-offset 0x280000 propagates exact profile & LK parameters
                with patch.object(sys, "argv", base_argv + ["--lk-image", str(lk_path), "--lk-offset", "0x280000"]), \
                        patch.object(bootchain, "is_stock_bootchain", side_effect=lambda _b, _t, profile=None: profile["name"] == "ns6548"):
                    builder.main()
                self.assertEqual(captured["tee2_atf_size"], prof_old["tee2_atf_size"])
                self.assertEqual(captured["tee2_tee_size"], prof_old["tee2_tee_size"])
                self.assertEqual(captured["lk_body_size"], 232680)
                self.assertEqual(captured["lk_offset"], 0x280000)

    def test_adbd_manifest_contains_older_crumpet_profiles(self):
        manifest = json.loads((ROOT / "assets/root-adb/manifest.json").read_text())
        by_sha = {item["source_sha256"]: item for item in manifest["adbd_patches"]}
        expected = {
            "62cb132d943c8e84839821daa295bdde35dec2684656004becda8ad7a34c048c": (
                "fireos-crumpet-ns6548-3252n",
                "6e2c6a770b1da75d190ac806307aee821f88254333783aff55237f8ca952f961"),
            "cab52071982468af1c701875f193bcdeb888301b82d39327c3106eb9d2a67371": (
                "fireos-crumpet-ns6555-4307n",
                "244cc751573442e9cd651646e8713f9a9353a173adb2aaaa8ed6d4c4ef48e136"),
            "d8d7e809eb6a96b71877623e39eca744b103929eb91f2b0479170147c8548067": (
                "fireos-crumpet-ns6559-4660n",
                "c1b66a726923e33bd9496afea263c588c981454586dcc249e2bcba9d396f140a"),
        }
        for source_sha, (name, patched_sha) in expected.items():
            self.assertIn(source_sha, by_sha)
            spec = by_sha[source_sha]
            self.assertEqual(spec["name"], name)
            self.assertEqual(spec["offset"], 1430)
            self.assertEqual(spec["expected_hex"], "19f0d5fa")
            self.assertEqual(spec["replacement_hex"], "012000bf")
            self.assertEqual(spec["patched_sha256"], patched_sha)


if __name__ == "__main__":
    unittest.main()
