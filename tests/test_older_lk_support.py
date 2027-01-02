"""Offline tests for older Crumpet LK builds and their RAM recovery / bootchain support."""
from __future__ import annotations

import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import build_bootchain as builder
import build_echo_fastboot as fastboot
import device_data
import donor_ota
import firmware_formats
import firmware_profile
import install_bootchain as bootchain
import install_echo
import lk_bootargs
import lk_fastboot as lk
import lk_profiles
import lk_stage_loader as loader_stage
import lk_stage_minimal as minimal_stage
import run_echo_fastboot as runner
import slot_loader

CRUMPET_LK_201906 = "6c96518-20190627_213148"
CRUMPET_LK_2019 = "674eac9-20190926_190455"
CRUMPET_LK_202004 = "8f1409d-20200425_062215"
CRUMPET_LK0 = "df24712-20210312_072713"
CRUMPET_LK1 = "8f885ae-20210414_064357"
CRUMPET_LK_202204 = "8680deb-20220401_063524"
CRUMPET_LK2 = "24eb7bc-20220827_065252"
CRUMPET_LK3 = "0db8914-20221005_064411"
CRUMPET_STOCK = "6f7225e-20230407_002912"
DOEBRITE_STOCK = "6f7225e-20230406_233331"
CRUMPET_ALL = (CRUMPET_STOCK, CRUMPET_LK3, CRUMPET_LK2, CRUMPET_LK_202204, CRUMPET_LK1, CRUMPET_LK0, CRUMPET_LK_202004, CRUMPET_LK_2019, CRUMPET_LK_201906)
CRUMPET_OLDER = (CRUMPET_LK3, CRUMPET_LK2, CRUMPET_LK_202204, CRUMPET_LK1, CRUMPET_LK0, CRUMPET_LK_202004, CRUMPET_LK_2019, CRUMPET_LK_201906)
TEST_SERIAL = "G091470502050TEST"

EXPECTED_LKS = {
    CRUMPET_LK_201906: (231800, "d1d2b454605c83b426483f3888cba392c3e6d581be9495a304511df43d1144ba"),
    CRUMPET_LK_2019: (233000, "d110cacfb693890e9e2f541f2f06724b534d3d1a3f004dd060a0d7a51d71dbe6"),
    CRUMPET_LK_202004: (232968, "22eb850c4997f3e7d286d2c2ce68108fa7182d00a90b512a37a813b9c6c403e7"),
    CRUMPET_LK0: (233832, "be7ace2f9cda6686a91014c10a29339efa814dd81c434ec88e6519269c268bcd"),
    CRUMPET_LK1: (232680, "01d3eb98502b483953bda99cef04ff0a81dd7c47442f60d3e66aa3a6c29d664a"),
    CRUMPET_LK_202204: (233364, "6c68c4c3deb2fce36ff1b2cba42e6da5f9dbe9e44ee49cdc01fcce4684f3f043"),
    CRUMPET_LK2: (233508, "a1c958ad856a44afa61c604862c6c1bd0032eac73c98cef3501c79e2c0b27dd3"),
    CRUMPET_LK3: (233532, "9c92a5e25f0199cfb793bf89949986eeccb83cf1ba918c4ef660ae34bf7a318a"),
    CRUMPET_STOCK: (233532, "088639251451affc04b21b8491fe46b0e315c307d1fb4f14033aeee812be5b41"),
    DOEBRITE_STOCK: (233532, "0a78a3b4cdf525bdd7cf9b3cd0bb73a9a594d32ce89e8938702969c43e04142c"),
}
STAGE_SHA256 = {
    CRUMPET_STOCK: "8f4fdc3833f40fa327b815506ae0d9c440df917bec1dda9ab8a0afe3ddd04b4c",
    CRUMPET_LK3: "8f4fdc3833f40fa327b815506ae0d9c440df917bec1dda9ab8a0afe3ddd04b4c",
    CRUMPET_LK2: "fa32935a5cd290e58e7d8593f6cfcc55cdf8332aff659722852798651abe2595",
    CRUMPET_LK_202204: "1ba0ab84722717f3ad2feada4274e11c3d2bd202c6d62761864f1772cf405a25",
    CRUMPET_LK1: "b677aba94a13fac6134d85a5365610afe27834533358ff392fc1cc46a5af6fb2",
    CRUMPET_LK0: "b22751c4f49b265f879e8b8f43592146e07c16d59a9e89c1763e93a30506bbe2",
    CRUMPET_LK_202004: "93235a0e8a8d98426057cbf9598d6358876d2e43b6ce43533fa3ebad359d0033",
    CRUMPET_LK_2019: "90bdfa2288c0b54a7bca4c3fe728054691670cff47924b1391c80b1e2e384b61",
    CRUMPET_LK_201906: "f7f5e69246b313bfa488fec738176bf764472263f04acaa7ff6d73823380c0ab",
}
MINIMAL_STAGE_SHA256 = "23182fa115d50c42236199c3964662d6a283b50e118c3dab999cd3d5674b87b7"
FULL_BLOCK11_SHA = hashlib.sha256(b"\xff" * 0x40000).hexdigest()


def _fdt_header():
    return struct.pack(">10I", 0xD00DFEED, 56, 40, 56, 40, 17, 16, 0, 0, 16) + struct.pack(">4I", 1, 0, 2, 9)


def _sd_card_fdt():
    tree = {
        "/": {"compatible": b"amzn,crumpet-pvt\0amzn,crumpet\0"},
        "/chosen": {
            "bootargs": (
                f"androidboot.slot_suffix=_a ubi.block=1,0 root=/dev/ubiblock1_0 "
                f"androidboot.serialno={TEST_SERIAL}\0"
            ).encode("ascii"),
            "linux,initrd-start": struct.pack(">I", 0x44000000),
            "linux,initrd-end": struct.pack(">I", 0x44000000),
        },
        "/idme": {}, "/idme/serial": {"value": (TEST_SERIAL + "\0").encode("ascii")},
        "/psci": {"compatible": b"arm,psci-0.2\0", "method": b"smc\0"},
        "/soc": {}, "/soc/mtee": {"compatible": b"mediatek,mtee\0"},
    }
    dtb = bytearray(firmware_formats.serialize_fdt(_fdt_header(), tree))
    _, total, off_struct, off_strings, off_rsv, *_ = struct.unpack_from(">10I", dtb)
    rsv = bootchain._EXPECTED_DTB_RESERVATIONS
    delta = len(rsv) - (off_struct - off_rsv)
    dtb[off_rsv:off_struct] = rsv
    struct.pack_into(">III", dtb, 4, total + delta, off_struct + delta, off_strings + delta)
    return bytes(dtb)


def _prepared_atags():
    mem = bytearray(60 * 4)
    struct.pack_into("<2I", mem, 0, 60, 0x88610005)
    struct.pack_into("<2I", mem, 8, 1, 0xF9C0000)
    struct.pack_into("<I", mem, 0x20, 1)
    struct.pack_into("<2Q", mem, 0x28, 0x40000000, 0xF9C0000)
    struct.pack_into("<2Q", mem, 0xE0, 0x4F9C0000, 0x40000)
    stock = (
        struct.pack("<3I3I2I", 3, 0x88610001, 0, 3, 0x88610002, 0, 2, 0x88610004)
        + bytes(mem) + struct.pack("<2I", 0, 0)
    ).ljust(lk_bootargs.SIZE, b"\0")
    return lk_bootargs.prepare(stock)


def _make_lk_partition(body_size, fill_byte):
    header = struct.pack("<II", lk_profiles.LK_MTK_MAGIC, body_size).ljust(0x200, b"\0")
    return (header + bytes([fill_byte]) * body_size).ljust(lk_profiles.LK_PARTITION_SIZE, b"\xff")


def _synth_lk_fixture():
    lk_old, lk_new = _make_lk_partition(232680, 0x11), _make_lk_partition(233532, 0x22)
    profiles = {}
    for build, image, size in ((CRUMPET_LK1, lk_old, 232680), (CRUMPET_STOCK, lk_new, 233532)):
        ref = lk_profiles.get_profile(build, "crumpet")
        profiles[build] = lk_profiles.LKProfile(
            ref.board, ref.build, ref.description, ref.body_size,
            hashlib.sha256(image[0x200:0x200 + size]).hexdigest(), ref.symbols,
        )
    return lk_old, lk_new, profiles


@contextmanager
def _patch_synth_profiles(profiles):
    with patch.object(lk_profiles, "PROFILES", profiles), \
            patch.dict(lk_profiles.BOARD_PROFILES, {"crumpet": tuple(profiles.values())}):
        yield


def _make_raw_fdt(node_props):
    strings = b"bootargs\0"
    body = bytearray(struct.pack(">I", 1) + b"\0\0\0\0")
    for name, vals in node_props:
        raw = name.encode("ascii") + b"\0"
        body += struct.pack(">I", 1) + raw + bytes((-len(raw)) % 4)
        for val in vals:
            body += struct.pack(">III", 3, len(val), 0) + val + bytes((-len(val)) % 4)
        body += struct.pack(">I", 2)
    body += struct.pack(">II", 2, 9)
    hdr = struct.pack(">10I", 0xD00DFEED, 40 + len(body) + len(strings),
                      40, 40 + len(body), 40, 17, 16, 0, len(strings), len(body))
    return hdr + bytes(body) + strings


def _without(mapping, key):
    return {k: v for k, v in mapping.items() if k != key}


def _write_meta(path, meta):
    path.with_suffix(".json").write_text(json.dumps(meta))


def _write_bundle(path, raw, meta):
    path.write_bytes(raw)
    updated = dict(meta, bundle_size=len(raw), bundle_sha256=hashlib.sha256(raw).hexdigest())
    _write_meta(path, updated)
    return updated


def _replace_hdr(base, hdr_field):
    mv = memoryview(base)
    return b"".join((mv[:64], hdr_field, mv[576:]))


def _assert_cli_rejected(test_case, path, *extra_args):
    with patch.object(lk, "open_fastboot") as mock_open:
        test_case.assertEqual(runner.main(["--bundle", str(path), "--check", *extra_args]), 1)
    mock_open.assert_not_called()


class LKProfileTests(unittest.TestCase):
    def test_profile_table_pins_all_supported_builds(self):
        self.assertEqual(set(lk_profiles.supported_builds("crumpet")), set(CRUMPET_ALL))
        self.assertEqual(lk_profiles.supported_builds("doebrite"), (DOEBRITE_STOCK,))
        for build, expected in EXPECTED_LKS.items():
            with self.subTest(build=build):
                profile = lk_profiles.get_profile("OKAY" + build.upper())
                self.assertEqual((profile.body_size, profile.body_sha256), expected)

    def test_symbol_parities_and_shared_globals(self):
        odd = (
            "loader_entry_thumb", "loader_resume_thumb", "initializer_thumb", "after_initializer_thumb",
            "core_boot_thumb", "secondary_boot_thumb", "dpc_queue_thumb", "cleanup_1_thumb",
            "cleanup_2_thumb", "cleanup_3_thumb", "cleanup_4_thumb", "get_devinfo_thumb",
            "fdt_path_offset_thumb", "fdt_setprop_thumb", "mmu_tail_thumb",
        )
        even = (
            "patch_loader_entry", "patch_return_true", "patch_kernel_call", "patch_delay_loop",
            "patch_initializer_call", "patch_dtb_call", "patch_secondary_call",
            "patch_boot_linux_call", "patch_slot_guard", "patch_init_branch", "memcpy_even",
            "mmu_entry_arm", "data_base",
        )
        shared = {
            "command_buffer": 0x41E44700, "bulk_out_ep": 0x41E45EC8, "dpc_list": 0x41E45B28,
            "endpoint_clear": 0x41E45EA4, "boot_mode_flag": 0x41E3F2B4, "hook_runtime": 0x41E45200,
        }
        for profile in lk_profiles.PROFILES.values():
            with self.subTest(build=profile.build):
                self.assertEqual(profile.symbol("loader_entry_thumb") & 1, 1)
                self.assertEqual(profile.symbol("loader_entry_thumb") & ~1, profile.symbol("patch_loader_entry"))
                for name in odd:
                    self.assertTrue(profile.symbol(name) & 1, name)
                for name in even:
                    self.assertFalse(profile.symbol(name) & 1, name)
                for name, value in profile.symbols.items():
                    self.assertGreaterEqual(value, 0x41E00000, name)
                    self.assertLess(value, 0x41E60000, name)
                bss_shift = 0x1000 if profile.build == CRUMPET_LK0 else 0
                for name, value in shared.items():
                    self.assertEqual(profile.symbol(name), value + bss_shift, name)
                self.assertEqual(profile.symbol("bulk_out_ep") - profile.symbol("command_buffer"), 0x17C8)

    def test_older_lk_symbol_overrides_are_pinned(self):
        pinned = {
            CRUMPET_LK0: {
                "command_buffer": 0x41E45700, "bulk_out_ep": 0x41E46EC8,
                "endpoint_clear": 0x41E46EA4, "boot_mode_flag": 0x41E402B4,
                "hook_runtime": 0x41E46200, "loader_entry_thumb": 0x41E1D8D5,
                "memcpy_even": 0x41E20BA8, "get_devinfo_thumb": 0x41E23975,
                "data_base": 0x41E38DC0, "str_bootargs": 0x41E3448B,
                "mmu_entry_arm": 0x41E1A4F4,
            },
            CRUMPET_LK1: {
                "loader_entry_thumb": 0x41E1D4D5, "memcpy_even": 0x41E207A8,
                "get_devinfo_thumb": 0x41E23575, "data_base": 0x41E38944,
                "str_bootargs": 0x41E33FF3, "mmu_entry_arm": 0x41E1A234,
            },
            CRUMPET_LK2: {
                "loader_entry_thumb": 0x41E1D585, "get_devinfo_thumb": 0x41E23625,
                "str_memory": 0x41E30187, "data_base": 0x41E38C80,
            },
            CRUMPET_LK_201906: {
                "loader_entry_thumb": 0x41E1D84D, "memcpy_even": 0x41E20870,
                "get_devinfo_thumb": 0x41E2363D, "data_base": 0x41E385D8,
                "str_bootargs": 0x41E33FD2, "mmu_entry_arm": 0x41E1A47C,
            },
        }
        for build, checks in pinned.items():
            profile = lk_profiles.get_profile(build, "crumpet")
            for sym, addr in checks.items():
                self.assertEqual(profile.symbol(sym), addr, (build, sym))
        self.assertEqual(lk_profiles.get_profile(CRUMPET_LK3, "crumpet").symbols,
                         lk_profiles.get_profile(CRUMPET_STOCK, "crumpet").symbols)
        import device_report
        self.assertTrue(device_report.LK_BUILD_RE.fullmatch(b"6C96518-20190627_213148"))

    def test_profile_lookup_rejects_wrong_board_and_unknown_build(self):
        for build, board, pattern in (
            ("deadbee-20250101_010203", "crumpet", "Unsupported LK build"),
            (CRUMPET_LK1, "doebrite", "belongs to crumpet"),
            (DOEBRITE_STOCK, "crumpet", "belongs to doebrite"),
        ):
            with self.subTest(build=build, board=board), self.assertRaisesRegex(ValueError, pattern):
                lk_profiles.get_profile(build, board)


class StageAssemblyTests(unittest.TestCase):
    def test_loader_stage_profiles_assemble_and_pin_stock(self):
        stages = {}
        for build, expected_sha in STAGE_SHA256.items():
            with self.subTest(build=build):
                code = loader_stage.assemble_loader_stage(lk_build=build)
                stages[build] = code
                self.assertEqual((len(code), hashlib.sha256(code).hexdigest()),
                                 (loader_stage.STAGE_SIZE, expected_sha))
        self.assertEqual(loader_stage.assemble_loader_stage(), stages[CRUMPET_STOCK])
        self.assertEqual(minimal_stage.assemble_stage(lk_loader=True, lk_build=CRUMPET_LK1), stages[CRUMPET_LK1])

    def test_minimal_stage_profiles_assemble(self):
        variants = (
            ("default", {}), ("dpc", {"dpc": True}), ("dpc_mmu", {"dpc": True, "mmu_off": True}),
            ("canary_cleanup", {"canary": "cleanup"}), ("canary_verify", {"canary": "verify"}),
        )
        stock, assembled = {}, {}
        for label, kwargs in variants:
            stock[label] = minimal_stage.assemble_stage(**kwargs)
            for build in CRUMPET_OLDER:
                with self.subTest(label=label, build=build):
                    code = minimal_stage.assemble_stage(lk_build=build, **kwargs)
                    assembled[(label, build)] = code
                    self.assertEqual(len(code), 4096)
        self.assertEqual(hashlib.sha256(stock["default"]).hexdigest(), MINIMAL_STAGE_SHA256)
        for label in ("dpc", "dpc_mmu", "canary_cleanup", "canary_verify"):
            self.assertNotEqual(assembled[(label, CRUMPET_LK1)], stock[label])
        self.assertEqual(minimal_stage.assemble_stage(lk_build=CRUMPET_LK1, dpc=True, mmu_off=False),
                         assembled[("dpc", CRUMPET_LK1)])
        self.assertEqual(assembled[("dpc_mmu", CRUMPET_LK2)], stock["dpc_mmu"])

    def test_thumb_bl_encodings_match_verified_stock_patches(self):
        for (origin, target), word in {
            (0x41E1D278, 0x41E45200): 0xFFC2F027, (0x41E1D584, 0x41E45060): 0xFD6CF027,
            (0x41E1D69A, 0x41E45080): 0xFCF1F027, (0x41E1C3D2, 0x41E450A0): 0xFE65F028,
            (0x41E1C378, 0x41E450E8): 0xFEB6F028, (0x41E1D4F6, 0x41E450CA): 0xFDE8F027,
        }.items():
            self.assertEqual(loader_stage.thumb_bl(origin, target), word)
        with self.assertRaises(ValueError):
            loader_stage.thumb_bl(0x41E1D278, 0x41E45203)
        with self.assertRaises(KeyError):
            loader_stage.resolve_source("    LKBL r5, missing_site, missing_target\n")
        with self.assertRaisesRegex(ValueError, "Unresolved LK symbol marker"):
            loader_stage.resolve_source("    LKMOV r4\n")
        self.assertEqual(loader_stage.resolve_source("    LKMOV r4, command_buffer\n"),
                         "    movw r4, #0x4700\n    movt r4, #0x41e4\n")


class FastbootProfileTests(unittest.TestCase):
    def _patch_exchange(self, build, product="CRUMPET"):
        responses = {
            b"getvar:product": "OKAY" + product, b"getvar:unlock_status": "OKAYfalse",
            b"getvar:lk_build_desc": "OKAY" + build, b"getvar:max-download-size": "OKAY0x8000000",
        }
        return patch.object(lk, "read_only_exchange", side_effect=lambda _d, cmd: responses[cmd])

    def test_gates_accepts_each_older_crumpet_lk_and_rejects_mismatch(self):
        for build in CRUMPET_ALL:
            with self.subTest(build=build), self._patch_exchange(build):
                wrong = CRUMPET_STOCK if build == CRUMPET_LK1 else CRUMPET_LK1
                result = lk.gates(None, 0x1400000, expected_product="crumpet", expected_lk_build=build)
                self.assertEqual((result["board"], result["lk_build"]), ("crumpet", build))
                lk.gates(None, 0x1400000)
                with self.assertRaisesRegex(RuntimeError, "Unexpected LK build"):
                    lk.gates(None, 0x1400000, expected_product="crumpet", expected_lk_build=wrong)
                with self.assertRaisesRegex(RuntimeError, "bundle expects"):
                    lk.gates(None, 0x1400000, expected_product="doebrite")
        with self._patch_exchange(DOEBRITE_STOCK, product="DOEBRITE"), \
                self.assertRaisesRegex(RuntimeError, "Unexpected LK build"):
            lk.gates(None, 0x1000, expected_lk_build=CRUMPET_LK1)

    def test_detect_board_reports_older_lk_build(self):
        with self._patch_exchange(CRUMPET_LK2), \
                patch.object(lk, "open_fastboot", return_value=None), patch.object(lk, "close_fastboot"):
            board, info = lk.detect_board()
        self.assertEqual((board, info["lk_build_desc"], info["lk_build"]),
                         ("crumpet", "OKAY" + CRUMPET_LK2, CRUMPET_LK2))

    def test_getvar_all_accepts_older_lk_and_lists_support(self):
        class FakeDevice:
            def __init__(self, build):
                self.vars = {"product": b"OKAYCRUMPET", "lk_build_desc": ("OKAY" + build).encode("ascii"),
                             "unlock_status": b"OKAYfalse", "max-download-size": b"OKAY0x8000000"}
                self.pending = []

            def write(self, _ep, payload, timeout=5000):
                key = payload.decode("ascii")[len("getvar:"):]
                self.pending = ([b"INFOproduct: CRUMPET", b"OKAY"] if key == "all"
                                else [self.vars.get(key, b"FAILunknown var")])
                return len(payload)

            def read(self, _ep, _size, timeout=2500):
                return self.pending.pop(0)

        for build in CRUMPET_OLDER:
            with self.subTest(build=build):
                info = lk.getvar_all(device=FakeDevice(build))
                self.assertTrue(info["ram_recovery_supported"], info)
                self.assertEqual((info["board"], info["expected_lk_build"]), ("crumpet", build))
                self.assertIn(CRUMPET_LK1, info["supported_lk_builds"])
                self.assertIsNone(info["unsupported_reason"])

    def test_loader_packets_support_all_profiles_and_dynamic_layout(self):
        for build in CRUMPET_ALL:
            with self.subTest(build=build):
                profile = lk_profiles.get_profile(build, "crumpet")
                packets = lk.loader_packets(profile=profile)
                self.assertEqual((len(packets), all(len(p) == 512 for p in packets)), (12, True))
                self.assertEqual(
                    tuple(struct.unpack_from("<I", packets[0], off)[0] for off in (0x114, 0x144, 0x148)),
                    (lk.FAKE_COUNT, lk.FAKE_COUNT, profile.symbol("loader_entry_thumb")),
                )
                cmd_buf = profile.symbol("command_buffer")
                self.assertEqual(
                    tuple(struct.unpack_from("<I", packets[-1], off)[0] for off in (0x1C8, 0x1D0, 0x1DC)),
                    (cmd_buf + 0x100, cmd_buf + 0x140, 0),
                )
                self.assertEqual([len(p) for p in lk.exploit_transfers(profile=profile)], [512] * 8 + [2048])

        synth_syms = {"command_buffer": 0x41E10000, "bulk_out_ep": 0x41E10000 + 13 * 512 + 0x20,
                      "loader_entry_thumb": 0x41E12345}
        packets = lk.loader_packets(profile=SimpleNamespace(symbol=lambda name: synth_syms[name]))
        self.assertEqual((len(packets), struct.unpack_from("<I", packets[13], 0x20)[0],
                          struct.unpack_from("<I", packets[0], 0x148)[0]),
                         (14, 0x41E10100, 0x41E12345))

    def test_runner_fail_closed_on_lk_mismatch_and_missing_lk_build(self):
        payload = bytes(0x2000)
        with self._patch_exchange(CRUMPET_LK2), self.assertRaisesRegex(RuntimeError, "Unexpected LK build"):
            lk.gates(None, len(payload), expected_product="crumpet", expected_lk_build=CRUMPET_LK1)

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bundle.bin"
            base = _write_bundle(path, payload, {
                "entry_thumb": "0x45971001", "persistent_operations": [], "target_product": "CRUMPET",
            })
            for build in CRUMPET_OLDER:
                _write_meta(path, dict(base, lk_build=build))
                _, selected = runner.load_bundle(path)
                self.assertEqual(selected["lk_build"], build)
            # Missing lk_build and mismatched handoff entries are rejected before USB access.
            for bad_meta in (base, dict(base, lk_build=CRUMPET_LK1, entry_thumb="0x41e1d585")):
                _write_meta(path, bad_meta)
                _assert_cli_rejected(self, path)
            # Direct-stage entry for the matching older LK is accepted.
            _write_meta(path, dict(base, lk_build=CRUMPET_LK1, entry_thumb="0x41e1d4d5"))
            captured = {}

            def fake_gates(_dev, size, expected_product=None, expected_lk_build=None):
                captured.update(size=size, expected_lk_build=expected_lk_build)
                return {"board": "crumpet"}

            with patch.object(lk, "open_fastboot", return_value=object()), \
                    patch.object(lk, "close_fastboot"), patch.object(lk, "gates", side_effect=fake_gates):
                self.assertEqual(runner.main(["--bundle", str(path), "--check"]), 0)
            self.assertEqual(captured["expected_lk_build"], CRUMPET_LK1)


class BundleAndCaptureTests(unittest.TestCase):
    @classmethod
    def _build(cls, **kw):
        return fastboot.build(cls.kernel, cls.fdt, cls.ramdisk, "b", **kw)

    @classmethod
    def setUpClass(cls):
        kernel = bytearray(0x110000)
        kernel[0x24:0x28] = bytes.fromhex("18286f01")
        cls.kernel = bytes(kernel)
        cls.kernel_sha = hashlib.sha256(cls.kernel).hexdigest()
        cls.fdt = firmware_formats.serialize_fdt(
            _fdt_header(), {"/": {}, "/chosen": {"bootargs": b"console=ttyMT0\0"}})
        cls.ramdisk = fastboot.minimal_ramdisk()
        cls.stock_rw, cls.stock_rw_manifest = cls._build(lk_loader=True)
        cls.stock_ro, cls.stock_ro_manifest = cls._build(lk_loader=True, readonly=True)
        cls.per_lk = {build: cls._build(lk_loader=True, lk_build=build, readonly=False) for build in CRUMPET_ALL}

    def test_build_manifest_and_stage_follow_lk_build(self):
        stock_man = self.stock_rw_manifest
        self.assertEqual((stock_man["lk_build"], stock_man["entry_thumb"]), (CRUMPET_STOCK, "0x45971001"))
        self.assertEqual(
            (stock_man["stock_loader"]["entry_thumb"],
             stock_man["stock_loader"]["boot_image_initializer_thumb"],
             stock_man["stock_loader"]["core_boot_thumb"]),
            ("0x41e1d585", "0x41e11a79", "0x41e1c241"),
        )
        # Explicit lk_build=CRUMPET_STOCK + readonly=False matches default build byte-for-byte.
        self.assertEqual(self.per_lk[CRUMPET_STOCK], (self.stock_rw, self.stock_rw_manifest))
        for build in CRUMPET_OLDER:
            with self.subTest(build=build):
                profile = lk_profiles.get_profile(build, "crumpet")
                out, manifest = self.per_lk[build]
                self.assertEqual(
                    (manifest["lk_build"], manifest["entry_thumb"], manifest["stage_sha256"],
                     manifest["stock_loader"]["entry_thumb"],
                     manifest["stock_loader"]["boot_image_initializer_thumb"]),
                    (build, "0x45971001", STAGE_SHA256[build],
                     hex(profile.symbol("loader_entry_thumb")), hex(profile.symbol("initializer_thumb"))),
                )
                if build != CRUMPET_LK3:
                    self.assertNotEqual(out, self.stock_rw)
        with self.assertRaisesRegex(ValueError, "belongs to crumpet"):
            self._build(board="doebrite", lk_build=CRUMPET_LK1)
        _, direct_man = self._build(stage="direct", lk_build=CRUMPET_LK1)
        self.assertEqual(direct_man["entry_thumb"], "0x41e1d4d5")
        with self.assertRaisesRegex(ValueError, "Unsupported LK build"):
            self._build(lk_build="deadbee-20250101_010203")

    def test_device_data_instrumentation_uses_profile_symbols(self):
        expected_branch = loader_stage._assemble(
            f"b.w {loader_stage.STAGE_ADDR + 0xD00:#x}", loader_stage.STAGE_ADDR + 2)
        stages = {}
        with patch.dict(device_data.PROFILE, {"supported_recovery_kernels": {self.kernel_sha: "synthetic"}}):
            default_image, default_report = device_data.build_capture_bundle(
                self.stock_rw, copy.deepcopy(self.stock_rw_manifest))
            default_stage = default_image[fastboot.STAGE_OFF:fastboot.STAGE_OFF + 0x1000]
            self.assertEqual(default_report["lk_build"], CRUMPET_STOCK)
            for build in CRUMPET_ALL:
                with self.subTest(build=build):
                    profile = lk_profiles.get_profile(build, "crumpet")
                    baseline, manifest = self.per_lk[build]
                    image, report = device_data.build_capture_bundle(
                        baseline, copy.deepcopy(manifest), lk_build=build)
                    stage = image[fastboot.STAGE_OFF:fastboot.STAGE_OFF + 0x1000]
                    stages[build] = stage
                    self.assertEqual((report["lk_build"], report["helper_bytes"], report["preloader_atags_bytes"]),
                                     (build, 200, 1024))
                    self.assertNotEqual(image, baseline)
                    self.assertEqual(stage[2:6], expected_branch)
                    helper = stage[0xC00:0xD00]
                    for symbol in ("memcpy_even", "get_devinfo_thumb"):
                        val = profile.symbol(symbol)
                        encoded = loader_stage._assemble(
                            f"movw r3, #{val & 0xFFFF:#06x}\nmovt r3, #{val >> 16:#06x}\n",
                            fastboot.STAGE_OFF + 0xC00,
                        )
                        self.assertIn(encoded, helper)
            self.assertEqual(stages[CRUMPET_STOCK], default_stage)
            for build in (CRUMPET_LK2, CRUMPET_LK1):
                self.assertNotEqual(stages[build], default_stage)
            with self.assertRaisesRegex(ValueError, "differs from the bundle manifest"):
                device_data.build_capture_bundle(
                    self.stock_rw, copy.deepcopy(self.stock_rw_manifest), lk_build=CRUMPET_LK1)

    def test_install_echo_bundle_cache_and_build_uses_lk_build(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for sub in ("assets/recovery", "assets/bootchain", "donor"):
                (root / sub).mkdir(parents=True)
            initramfs_sha = hashlib.sha256(b"fake-initramfs").hexdigest()
            (root / "assets/recovery/crumpet-initramfs.cpio.gz").write_bytes(b"fake-initramfs")
            (root / "assets/bootchain/profile.json").write_text(
                json.dumps({"recovery_kernel_ota": {"boot_kernel_sha256": "kh"}}))
            (root / "donor/zImage-dtb").write_bytes(b"kernel")
            bundle, raw = root / "crumpet-recovery.bin", b"fake-bundle"
            valid_meta = _write_bundle(bundle, raw, {
                "target_product": "CRUMPET", "readonly": False, "kernel_sha256": "kh",
                "lk_build": CRUMPET_STOCK, "ramdisk_sha256": initramfs_sha,
                "capture_address": "0x45981000", "preloader_atags_address": "0x45982000",
                "ramdisk_offset": "0x9a0000",
            })
            args = SimpleNamespace(donor_dir=root / "donor", donor_ota=None, recovery_ota=None)
            self.assertEqual(install_echo.ensure_recovery_bundle(
                "python", args, board="crumpet", bundle=root, lk_build=CRUMPET_STOCK), bundle)

            def run_ensure(*, fail_device_data=False, **kw):
                cmds = []

                def fake_checked(cmd, _desc, input_text=None):
                    cmds.append(cmd)
                    tool = str(cmd[1])
                    if "donor_ota.py" in tool and "--check" in cmd:
                        return "ok"
                    if "device_data.py" in tool:
                        if fail_device_data:
                            raise RuntimeError("simulated device_data failure")
                        target = Path(cmd[cmd.index("--bundle") + 1])
                        m = json.loads(target.with_suffix(".json").read_text())
                        m.update(capture_address="0x45981000", preloader_atags_address="0x45982000",
                                 ramdisk_offset="0x9a0000")
                        _write_meta(target, m)
                        return "ok"
                    _write_bundle(Path(cmd[cmd.index("--output") + 1]), b"new-bundle", {
                        "target_product": "CRUMPET", "kernel_sha256": "kh",
                        "lk_build": cmd[cmd.index("--lk-build") + 1],
                        "ramdisk_sha256": initramfs_sha, "ramdisk_offset": "0x990000",
                    })
                    return "ok"

                with patch.object(install_echo, "ensure_python_packages", side_effect=lambda py, *a, **k: py), \
                        patch.object(install_echo, "run_checked", side_effect=fake_checked):
                    return install_echo.ensure_recovery_bundle(
                        "python", args, board="crumpet", bundle=root, **kw), cmds

            # Uninstrumented writable Crumpet baseline must NOT be reused.
            _write_meta(bundle, dict(_without(valid_meta, "capture_address"), ramdisk_offset="0x990000"))
            _, cmds = run_ensure(lk_build=CRUMPET_STOCK)
            self.assertTrue(any("device_data.py" in str(c[1]) for c in cmds))

            # Corrupted cached payload digest must NOT be reused.
            bundle.write_bytes(b"corrupted!")
            _, cmds = run_ensure(lk_build=CRUMPET_STOCK)
            self.assertTrue(any("build_echo_fastboot.py" in str(c[1]) for c in cmds))

            # Interrupted instrumentation must NOT publish an incomplete cache and must clean up staging.
            bundle.unlink()
            bundle.with_suffix(".json").unlink()
            with self.assertRaisesRegex(RuntimeError, "simulated device_data failure"):
                run_ensure(fail_device_data=True, lk_build=CRUMPET_LK1)
            self.assertFalse(bundle.exists())
            self.assertFalse(bundle.with_suffix(".json").exists())
            self.assertEqual(list(root.glob("*.staging-*")), [])

            # H4: Non-boolean/case-variant/false readonly must NOT be reused for readonly=True.
            ro_bundle = root / "crumpet-recovery-ro.bin"
            base_no_ro = _without(valid_meta, "readonly")
            for bad_ro in ({"readonly": {}}, {"ReadOnly": True}, {"readonly": False}):
                ro_bundle.write_bytes(raw)
                _write_meta(ro_bundle, {**base_no_ro, **bad_ro})
                _, cmds = run_ensure(readonly=True, lk_build=CRUMPET_STOCK)
                self.assertTrue(
                    any("build_echo_fastboot.py" in str(c[1]) and "--readonly" in c for c in cmds), bad_ro)

            # Different LK build invalidates a valid stock cache and passes --lk-build to both scripts.
            _write_bundle(bundle, raw, valid_meta)
            found, cmds = run_ensure(lk_build=CRUMPET_LK1)
            self.assertEqual(found, bundle)
            for script in ("build_echo_fastboot.py", "device_data.py"):
                self.assertIn(CRUMPET_LK1, next(c for c in cmds if script in str(c[1])))

    def test_device_data_rejects_readonly_and_runner_rejects_contradictory_manifests(self):
        rw_cmd = fastboot.boot_cmdline("b", len(self.ramdisk), readonly=False)
        ro_cmd = fastboot.boot_cmdline("b", len(self.ramdisk), readonly=True)
        rw_bin, rw_man = self.per_lk[CRUMPET_STOCK]

        with patch.dict(device_data.PROFILE, {"supported_recovery_kernels": {self.kernel_sha: "synthetic"}}):
            # M3 + H6 on device_data: reject readonly bundle, forged readonly=False, unterminated/CR/readonly header.
            for label, raw, meta, hdr_patch, pattern in (
                ("ro_bundle", self.stock_ro, self.stock_ro_manifest, None, "read-only recovery bundle"),
                ("forged_ro_false", self.stock_ro, dict(self.stock_ro_manifest, readonly=False), None,
                 "readonly metadata disagrees"),
                ("hdr_no_nul", rw_bin, rw_man, b"a" * 512, "not NUL-terminated"),
                ("hdr_cr", rw_bin, rw_man, (rw_cmd[:-1] + b"\r\0").ljust(512, b"\0"),
                 "non-printable or control characters"),
                ("ro_hdr_rw_fdt", rw_bin, rw_man, ro_cmd.ljust(512, b"\0"), "readonly metadata disagrees"),
            ):
                with self.subTest(case=label), self.assertRaisesRegex(ValueError, pattern):
                    case_meta = copy.deepcopy(meta)
                    case_raw = raw if hdr_patch is None else _replace_hdr(raw, hdr_patch)
                    if hdr_patch is not None:
                        case_meta.update(bundle_size=len(case_raw),
                                         bundle_sha256=hashlib.sha256(case_raw).hexdigest())
                    device_data.build_capture_bundle(case_raw, case_meta)

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "real-ro.bin"
            base_bin, base_man = self.stock_ro, copy.deepcopy(self.stock_ro_manifest)
            path.write_bytes(base_bin)
            _write_meta(path, base_man)
            loaded, loaded_meta = runner.load_bundle(path)
            self.assertEqual(len(loaded), len(base_bin))
            self.assertTrue(loaded_meta["readonly"])

            # H3 + L5 + H4 metadata rejections on valid RO payload.
            no_ro = _without(base_man, "readonly")
            for label, bad_meta, pattern in (
                ("missing_fdt_size", _without(base_man, "fdt_size"), "missing fdt_offset or fdt_size"),
                ("missing_fdt_offset", _without(base_man, "fdt_offset"), "missing fdt_offset or fdt_size"),
                ("dict_readonly", dict(base_man, readonly={}), "readonly must be a boolean"),
                ("case_readonly", {**no_ro, "ReadOnly": True}, "Ambiguous readonly key"),
                ("oversized_fdt", dict(base_man, fdt_size=hex(len(base_bin))), "Invalid bundle FDT geometry"),
            ):
                _write_meta(path, bad_meta)
                with self.subTest(case=label), self.assertRaisesRegex(ValueError, pattern):
                    runner.load_bundle(path)

            # M9 + H5 + H6 malformed FDT checks.
            def write_fdt_bundle(fdt_bytes, cmdline_bytes=None):
                mv = memoryview(base_bin)
                hdr = cmdline_bytes.ljust(512, b"\0") if cmdline_bytes is not None else mv[64:576]
                raw = b"".join((mv[:64], hdr, mv[576:0x980000], fdt_bytes, mv[0x980000 + len(fdt_bytes):]))
                extra = {"fdt_size": hex(len(fdt_bytes)), "fdt_sha256": hashlib.sha256(fdt_bytes).hexdigest()}
                if cmdline_bytes is not None:
                    extra["cmdline"] = cmdline_bytes.split(b"\0", 1)[0].decode("ascii")
                _write_bundle(path, raw, dict(base_man, **extra))

            dup_fdt = _make_raw_fdt([("chosen", [rw_cmd, ro_cmd])])
            with self.assertRaisesRegex(ValueError, "Duplicate FDT property"):
                fastboot.fdt_properties(dup_fdt)
            cr_cmd = ro_cmd[:-1] + b"\r\0"
            for label, fdt_bytes, cmd_override, pattern in (
                ("dup_bootargs", dup_fdt, None, "Duplicate FDT property"),
                ("chosen_at_0", _make_raw_fdt([("chosen@0", [rw_cmd]), ("chosen", [ro_cmd])]), None,
                 "must contain only /chosen"),
                ("unterminated_fdt", _make_raw_fdt([("chosen", [ro_cmd[:-1]])]), None,
                 "canonically NUL-terminated"),
                ("cr_fdt", _make_raw_fdt([("chosen", [cr_cmd])]), cr_cmd,
                 "non-printable or control characters"),
            ):
                write_fdt_bundle(fdt_bytes, cmd_override)
                with self.subTest(case=label), self.assertRaisesRegex(ValueError, pattern):
                    runner.load_bundle(path, require_readonly=True)

            # H3: Contradictory initrd arg between header and FDT (matching readonly=True).
            alt_cmd = ro_cmd.replace(b"0x45990000", b"0x459a0000")
            _write_bundle(path, _replace_hdr(base_bin, alt_cmd.ljust(512, b"\0")),
                          dict(base_man, cmdline=alt_cmd.rstrip(b"\0").decode()))
            with self.assertRaisesRegex(ValueError, "header cmdline disagrees with embedded FDT bootargs"):
                runner.load_bundle(path)

            # H4 + H3 on writable bundle: --readonly CLI rejections and forged RO header over RW FDT.
            rw_path = Path(folder) / "real-rw.bin"
            rw_meta = copy.deepcopy(rw_man)
            rw_path.write_bytes(rw_bin)
            rw_no_ro = _without(rw_meta, "readonly")
            for meta_variant in (rw_meta, dict(rw_meta, readonly={}), {**rw_no_ro, "ReadOnly": True}):
                _write_meta(rw_path, meta_variant)
                _assert_cli_rejected(self, rw_path, "--readonly")

            meta_forged = _write_bundle(
                path, _replace_hdr(rw_bin, ro_cmd.ljust(512, b"\0")),
                dict(rw_meta, readonly=True, cmdline=ro_cmd.rstrip(b"\0").decode()),
            )
            with self.assertRaisesRegex(ValueError, "disagrees with embedded FDT bootargs"):
                runner.load_bundle(path)
            _write_meta(path, _without(meta_forged, "fdt_size"))
            with self.assertRaisesRegex(ValueError, "missing fdt_offset or fdt_size"):
                runner.load_bundle(path)

            # Non-ANDROID bundle: readonly/cmdline disagreements and contradictory lk_build/board fields.
            bad_path = Path(folder) / "bad.bin"
            hdr = bytearray(0x2000)
            hdr[64:64 + len(b"console=tty0")] = b"console=tty0"
            bad_base = _write_bundle(bad_path, bytes(hdr), {
                "entry_thumb": "0x41e1d585", "persistent_operations": [],
                "target_product": "CRUMPET", "lk_build": CRUMPET_STOCK,
            })
            for overrides, pattern in (({"readonly": True}, "readonly metadata disagrees"),
                                       ({"cmdline": "console=ttyS0"}, "cmdline disagrees")):
                _write_meta(bad_path, {**bad_base, **overrides})
                with self.assertRaisesRegex(ValueError, pattern):
                    runner.load_bundle(bad_path)
            for overrides in ({"lk_build_desc": CRUMPET_LK1}, {"board": "doebrite"}):
                _write_meta(bad_path, {**bad_base, **overrides})
                _assert_cli_rejected(self, bad_path)


class BootchainProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sd_fdt = _sd_card_fdt()
        cls.sd_initrd_off = bootchain._find_fdt_initrd_end_offset(cls.sd_fdt)
        cls.atags = _prepared_atags()
        cls.donor_zero = bytes(0x40000)
        cls.donor_zero_sha = hashlib.sha256(cls.donor_zero).hexdigest()
        cls.donor_install = bytes([0x33]) * 0x40000
        cls.donor_atf = bytes([0x44]) * 0x20000
        cls.oem_synth = bytes([0x55]) * firmware_profile.STOCK_REF["oem_code_size"]
        cls.block11_prefix = bytes(11 * slot_loader.BLOCK)
        cls.block11_suffix = bytes(0x500000 - 12 * slot_loader.BLOCK)
        cls.lk_old, cls.lk_new, cls.synth_profiles = _synth_lk_fixture()

    def test_profile_json_contains_older_crumpet_bootchains(self):
        profiles = {p["name"]: p for p in firmware_profile.get_stock_profiles()}
        expected = {
            "ns6548": {
                "boot0_gfh_end": 0x2C890,
                "boot0_tail_sha256": "2cf5e9dc630ca4ac218be3de4025be3847f05b67b09af92a07874283445c9d4b",
                "boot0_after_donor_sha256": "c16e9ba4bf899767325e69fe19a1ba67a7c1ca88a0fe08a1806b7a24482e2f3e",
                "oem_code_sha256": "6a79c5a7ac2022b35f51d5fb4fc5f012209d4375b2f405d56bfbef6281c533fe",
                "tee2_atf_size": 0xE600, "tee2_tee_offset": 0xE800, "tee2_tee_size": 0x232E00,
                "tee2_tee_sha256": "0b8551de24dd9dc4c9cbfad73316ef9fbe12fe50ce003e01fd9c30a6590fcd96",
            },
            "ns6555": {
                "boot0_gfh_end": 0x2C920,
                "boot0_tail_sha256": "af61364a82a0ffa32d2db068885d39750e00694083320722f2b506e7a4b09a87",
                "boot0_after_donor_sha256": "29751a5a977da32bdfb9d897b9374ef5787e98e69615f5299fb13937358e6dad",
                "oem_code_sha256": "7dc50818068a01fb022e363166d64c2a299ff3d9e20437db271deb359f34ae1e",
                "tee2_tee_size": 0x232C00,
                "tee2_atf_sha256": "830798ba8fe05562c2a69f704334ce7bb14fd8e10e68576ce2dd3087de512816",
            },
            "crumpet_20230607": {
                "boot0_gfh_end": 0x2C920,
                "boot0_tail_sha256": "f0054e59815f6bb47338875f9de719db1aa6d3bb2c6cf9ac6b493a2f155a2bf6",
                "boot0_after_donor_sha256": "efd264f4157ed4043a37d8728ff5e9eca2b191d043db1389567bced109656f12",
                "oem_code_sha256": "07b23fb3641684a56310fab5aff989a076b202e42d78fa1397533c73e7910d85",
                "tee2_tee_size": 0x232C00,
                "tee2_atf_sha256": "830798ba8fe05562c2a69f704334ce7bb14fd8e10e68576ce2dd3087de512816",
            },
        }
        self.assertEqual(profiles["ns6571"]["boot0_gfh_end"], 0x2CA84)
        for name, fields in expected.items():
            self.assertIn(name, profiles)
            for key, value in fields.items():
                self.assertEqual(profiles[name][key], value, (name, key))
        self.assertEqual(profiles["ns6548"]["tee1_blocks_sha256"]["0"],
                         "05d0cf149f4cdecbf837750c775d19bd04d88f36448e10a9c16e146515b58477")
        self.assertEqual(profiles["ns6548"]["tee1_blocks_sha256"]["11"], FULL_BLOCK11_SHA)
        self.assertEqual(profiles["ns6555"]["tee1_blocks_sha256"]["0"],
                         "c447047cf717217dfb6d0025c428bf46218553f02ece95121dc477c248522ab6")

    def test_firmware_bridge_patches_tee_size_for_ns6548(self):
        base = firmware_profile.select_firmware_bridge(0xD600, 0x232C00)
        e600 = firmware_profile.select_firmware_bridge(0xE600, 0x232C00)
        ns6548 = firmware_profile.select_firmware_bridge(0xE600, 0x232E00)
        self.assertEqual(struct.unpack_from("<I", e600, 0x02D0)[0], 0xE3022C00)
        for off, word in ((0x02D0, 0xE3022E00), (0x02C4, 0xE3A02CE6), (0x02D4, 0xE2861B3A), (0x0500, 0xE320F000)):
            self.assertEqual(struct.unpack_from("<I", ns6548, off)[0], word, hex(off))
        self.assertEqual(len(ns6548), len(base))
        allowed = {i for o in (0x02C4, 0x02D0, 0x02D4, 0x0500) for i in range(o, o + 4)}
        self.assertTrue({i for i in range(len(base)) if base[i] != ns6548[i]} <= allowed)
        for atf, tee, pattern in ((0xE600, 0x232D00, "unsupported TEE container size"),
                                  (0xF600, 0x232C00, "unsupported ATF container size")):
            with self.assertRaisesRegex(ValueError, pattern):
                firmware_profile.select_firmware_bridge(atf, tee)

    def test_firmware_bridge_relocates_preloader_symbols_for_ns6548_and_ns6555(self):
        profiles = {p["name"]: p for p in firmware_profile.get_stock_profiles()}
        base_e600 = firmware_profile.select_firmware_bridge(0xE600, 0x232C00)
        for name in ("ns6571", "ns6561"):
            self.assertEqual(firmware_profile.select_firmware_bridge(
                0xE600, 0x232C00, oem_code_sha256=profiles[name]["oem_code_sha256"]), base_e600)
        reloc_checks = {
            ("ns6555", 0x232C00): {
                0x0074: 0xE3094744, 0x0094: 0xE3059B99, 0x0288: 0xE5951068, 0x0298: 0x05950070,
                0x0514: 0xE28610B0, 0x0534: 0xE2862044, 0x0680: 0x00216291, 0x0690: 0x002162A1,
                0x0594: 0xE30E3315, 0x02D0: 0xE3022C00,
            },
            ("ns6548", 0x232E00): {
                0x0074: 0xE3094744, 0x0094: 0xE3059B71, 0x0680: 0x00216251,
                0x0690: 0x00216261, 0x0594: 0xE30E32ED, 0x02D0: 0xE3022E00,
            },
        }
        for (name, tee_sz), words in reloc_checks.items():
            bridge = firmware_profile.select_firmware_bridge(
                0xE600, tee_sz, oem_code_sha256=profiles[name]["oem_code_sha256"])
            for off, word in words.items():
                self.assertEqual(struct.unpack_from("<I", bridge, off)[0], word, (name, hex(off)))
        self.assertEqual(
            firmware_profile.select_firmware_bridge(
                0xE600, 0x232C00, oem_code_sha256=profiles["crumpet_20230607"]["oem_code_sha256"]),
            firmware_profile.select_firmware_bridge(
                0xE600, 0x232C00, oem_code_sha256=profiles["ns6555"]["oem_code_sha256"]),
        )
        with self.assertRaisesRegex(ValueError, "unsupported OEM preloader"):
            firmware_profile.select_firmware_bridge(0xE600, 0x232C00, oem_code_sha256="0" * 64)
        unmapped = {"name": "ns9999", "oem_code_sha256": "f" * 64, "tee2_atf_size": 0xE600, "tee2_tee_size": 0x232C00}
        with patch.object(firmware_profile, "get_stock_profiles", return_value=[unmapped]), \
                self.assertRaisesRegex(ValueError, "missing a qualified bridge_variant"):
            firmware_profile.select_firmware_bridge(0xE600, 0x232C00, oem_code_sha256="f" * 64)
        with self.assertRaisesRegex(ValueError, "unexpected OEM preloader code length"):
            builder.inputs({"meid": b"EchoMuseDummyID1", "oem_code": b"short",
                            "board_compatible": b"amzn,crumpet-pvt"},
                           donor_preloader=b"donor", stock_pvt_dtb=b"dtb")

    def _leftover_stage(self, *, tee_size, lk_body_size, lk_offset, prepared_atags=None,
                        bridge_variant="ns6571", profile_tee_size=None):
        fill = b"O" if bridge_variant == "ns6571" else bridge_variant.encode("ascii")[:1]
        oem = fill * firmware_profile.STOCK_REF["oem_code_size"]
        oem_sha = hashlib.sha256(oem).hexdigest()
        profile = {
            "name": f"synthetic-{bridge_variant}", "oem_code_sha256": oem_sha,
            "bridge_variant": bridge_variant, "tee2_atf_size": 0xE600,
            "tee2_tee_size": tee_size if profile_tee_size is None else profile_tee_size,
        }
        with patch.object(firmware_profile, "get_stock_profiles", return_value=[profile]), \
                patch.object(slot_loader.reader, "DONOR_SHA", self.donor_zero_sha):
            bridge = firmware_profile.select_firmware_bridge(0xE600, tee_size, oem_code_sha256=oem_sha)
            cfg = {
                "dtb": self.sd_fdt, "initrd_end_offset": self.sd_initrd_off, "bridge": bridge,
                "oem": oem, "meid": b"EchoMuseDummyID1", "donor": self.donor_zero,
                "atf_size": 0xE600, "tee_size": tee_size,
            }
            if prepared_atags is not None:
                cfg["fastboot_args"] = prepared_atags
            stage = slot_loader.build(firmware=cfg, uart=True, lk_body_size=lk_body_size, lk_offset=lk_offset)
        return b"".join((self.block11_prefix, stage, self.block11_suffix)), profile

    def test_slot_loader_lk_sizes_and_offsets_roundtrip_through_post_ota_block11(self):
        for variant, tee_size in (("ns6555", 0x232C00), ("ns6548", 0x232E00), ("crumpet_20191028", 0x232E00)):
            for lk_body_size, lk_offset in ((233532, 0x100000), (233508, 0x280000),
                                            (233364, 0x100000), (233364, 0x280000),
                                            (233000, 0x100000), (233000, 0x280000),
                                            (232968, 0x100000), (232968, 0x280000),
                                            (232680, 0x100000), (232680, 0x280000),
                                            (231800, 0x100000), (231800, 0x280000)):
                with self.subTest(variant=variant, tee_size=hex(tee_size),
                                  lk_body_size=lk_body_size, lk_offset=hex(lk_offset)):
                    tee1, profile = self._leftover_stage(
                        tee_size=tee_size, lk_body_size=lk_body_size, lk_offset=lk_offset,
                        prepared_atags=self.atags, bridge_variant=variant)
                    with patch.object(firmware_profile, "get_stock_profiles", return_value=[profile]), \
                            patch.object(slot_loader.reader, "DONOR_SHA", self.donor_zero_sha):
                        self.assertEqual(bootchain._extract_leftover_block11_serial(tee1, donor=self.donor_zero),
                                         TEST_SERIAL)
        # M4: Unqualified OEM/container cross-combination must be rejected even if another profile uses that size.
        bad_tee1, prof_ns6555 = self._leftover_stage(
            tee_size=0x232E00, lk_body_size=233508, lk_offset=0x100000,
            prepared_atags=self.atags, bridge_variant="ns6555", profile_tee_size=0x232C00)
        other = {"name": "other-ns6548", "oem_code_sha256": "1" * 64,
                 "bridge_variant": "ns6548", "tee2_atf_size": 0xE600, "tee2_tee_size": 0x232E00}
        with patch.object(firmware_profile, "get_stock_profiles", return_value=[prof_ns6555, other]), \
                patch.object(slot_loader.reader, "DONOR_SHA", self.donor_zero_sha):
            self.assertIsNone(bootchain._extract_leftover_block11_serial(bad_tee1, donor=self.donor_zero))
        for kw, pattern in (({"lk_body_size": 233532, "lk_offset": 0x200000}, "unsupported LK NAND offset"),
                            ({"lk_body_size": 233533, "lk_offset": 0x100000}, "unsupported LK body size")):
            with self.assertRaisesRegex(ValueError, pattern):
                self._leftover_stage(tee_size=0x232C00, **kw)

    def test_button_fastboot_lk_real_identification_truncation_and_read_errors(self):
        table = 'mtd2: 00180000 00040000 "lk_a"\nmtd3: 00180000 00040000 "lk_b"\n'
        truncated_old = self.lk_old[:0x200 + 232680]
        with _patch_synth_profiles(self.synth_profiles):
            # H1: Direct find_profile_for_lk enforces exact partition size.
            self.assertIsNone(lk_profiles.find_profile_for_lk(truncated_old, "crumpet"))
            self.assertIsNone(lk_profiles.find_profile_for_lk(self.lk_old + b"\xff", "crumpet"))
            self.assertEqual(lk_profiles.find_profile_for_lk(self.lk_old, "crumpet").build, CRUMPET_LK1)

            def run_select(lka_val, lkb_val):
                reads, by_dev = [], {"/dev/mtd/mtd2": lka_val, "/dev/mtd/mtd3": lkb_val}

                def adb(*args):
                    reads.append(args[-1])
                    val = by_dev[args[-1]]
                    if callable(val):
                        raise val(args)
                    return val

                slot, off, prof, img = bootchain.button_fastboot_lk(adb, table)
                return (slot, off, prof.build, len(img)), reads

            # Issue #9 + M1: older qualified lk_a preferred immediately without reading lk_b.
            self.assertEqual(run_select(self.lk_old, self.lk_new),
                             (("lk_a", 0x100000, CRUMPET_LK1, lk_profiles.LK_PARTITION_SIZE), ["/dev/mtd/mtd2"]))
            # H1 + M1 + M8 fallback matrix.
            err_proc = lambda args: subprocess.CalledProcessError(1, args)
            err_to = lambda args: subprocess.TimeoutExpired(args, 180)
            for lka, lkb, expected in (
                (truncated_old, self.lk_new, ("lk_b", 0x280000, CRUMPET_STOCK)),
                (self.lk_old, err_proc, ("lk_a", 0x100000, CRUMPET_LK1)),
                (err_proc, self.lk_new, ("lk_b", 0x280000, CRUMPET_STOCK)),
                (err_to, self.lk_new, ("lk_b", 0x280000, CRUMPET_STOCK)),
            ):
                self.assertEqual(run_select(lka, lkb)[0][:3], expected)
            # Fail-closed double errors & double unqualified.
            zeros = b"\x00" * lk_profiles.LK_PARTITION_SIZE
            for lka, lkb, exc, pattern in (
                (err_proc, err_proc, RuntimeError, "failed to read LK partition"),
                (err_to, err_to, RuntimeError, "failed to read LK partition"),
                (zeros, zeros, ValueError, "qualified original LK"),
            ):
                with self.assertRaisesRegex(exc, pattern):
                    run_select(lka, lkb)

    def test_repeat_ensure_after_temporary_lka_fallback_recognizes_lkb_install(self):
        prof = next(p for p in firmware_profile.get_stock_profiles() if p["name"] == "ns6571")
        sizes = {k: firmware_profile.REQUIRED_PARTITIONS[k][1] for k in ("brhgptpl_0", "tee1", "tee2")}
        stock_boot0, stock_tee1, stock_tee2 = b"\xff" * sizes["brhgptpl_0"], b"\xff" * sizes["tee1"], bytes(sizes["tee2"])
        idme = b"IDME-TEST-UNIT-01"
        dd = {"serial": "G090TEST00000001", "idme": idme, "devinfo": struct.pack("<I", 100) + b"\x00" * 400,
              "preloader_atags": b"\x00" * 1024}
        mtd_nums = {"brhgptpl_0": 0, "lk_a": 2, "lk_b": 3, "idme_nand": 4, "misc": 8,
                    "tee1": 12, "boot_a": 13, "tee2": 14, "boot_b": 15}
        mtd_table = "".join(f'mtd{mtd_nums[n]}: {sz:08x} 00040000 "{n}"\n'
                            for n, (_, sz) in firmware_profile.REQUIRED_PARTITIONS.items())
        installed_preloader = bytes([0x77]) * 0x40000

        def make_cand(tee1, lk_offset, lk_body_size):
            marker = f"LK:{lk_offset:#x}:{lk_body_size}".encode()
            mv = memoryview(tee1)
            return b"".join((mv[:0x2C0000], marker, mv[0x2C0000 + len(marker):]))

        def fake_write_candidate(output, _data, tee1=None, fastboot_args=None, **kw):
            output.mkdir(parents=True, exist_ok=True)
            (output / "tee1_firmware_candidate.bin").write_bytes(
                make_cand(tee1, kw["lk_offset"], kw["lk_body_size"]))
            return {"lk_offset": hex(kw["lk_offset"]), "lk_body_size": kw["lk_body_size"]}

        installed_tee1 = make_cand(stock_tee1, 0x280000, 233532)
        with tempfile.TemporaryDirectory() as folder:
            td = Path(folder)
            helper_bytes = b"HELPER"
            (td / "recovery-tools.json").write_text(
                json.dumps({"crumpet-bootchain_sha256": hashlib.sha256(helper_bytes).hexdigest()}))
            state = {"boot0": stock_boot0, "tee1": stock_tee1, "lka_readable": False, "stock": True}
            staged = {}
            dev_sizes = {"/dev/mtd/mtd0": sizes["brhgptpl_0"], "/dev/mtd/mtd12": sizes["tee1"],
                         "/dev/mtd/mtd14": sizes["tee2"]}
            dev_keys = {"/dev/mtd/mtd0": "boot0", "/dev/mtd/mtd12": "tee1"}

            def fake_run(cmd, **_kw):
                t, out = cmd[3:], b""
                if t == ["exec-out", "cat", bootchain.BACKEND]:
                    out = helper_bytes
                elif t == ["shell", "cat /proc/mtd"]:
                    out = mtd_table.encode()
                elif t[0] == "shell" and "info" in t[1]:
                    out = f"size={dev_sizes[t[1].split()[-1]]} erasesize=262144 writesize=4096\n".encode()
                elif t[0] == "push":
                    staged[t[2]] = Path(t[1]).read_bytes()
                elif t[0] == "shell" and " check " in t[1]:
                    pass
                elif t[0] == "shell" and " write " in t[1]:
                    _, _, dev, off_s, remote = t[1].split()
                    key, off, blk = dev_keys[dev], int(off_s, 0), staged[remote]
                    mv = memoryview(state[key])
                    state[key] = b"".join((mv[:off], blk, mv[off + len(blk):]))
                elif t[0] == "shell" and " read " in t[1]:
                    _, _, dev, off_s, ln_s, remote = t[1].split()
                    off, length = int(off_s, 0), int(ln_s, 0)
                    staged[remote] = state[dev_keys[dev]][off:off + length]
                elif t[0] == "shell" and "rm -f" in t[1]:
                    pass
                elif len(t) == 3 and t[:2] == ["exec-out", "cat"] and t[2] in staged:
                    out = staged[t[2]]
                elif len(t) == 3 and t[:2] == ["exec-out", "cat"]:
                    dev = t[2]
                    if dev == "/dev/mtd/mtd2" and not state["lka_readable"]:
                        raise subprocess.TimeoutExpired(cmd, 180)
                    cat_map = {"/dev/mtd/mtd0": state["boot0"], "/dev/mtd/mtd12": state["tee1"],
                               "/dev/mtd/mtd14": stock_tee2, "/dev/mtd/mtd4": idme,
                               "/dev/mtd/mtd2": self.lk_old, "/dev/mtd/mtd3": self.lk_new}
                    if dev not in cat_map:
                        raise AssertionError(f"unexpected adb call: {cmd}")
                    out = cat_map[dev]
                else:
                    raise AssertionError(f"unexpected adb call: {cmd}")
                return SimpleNamespace(stdout=out, stderr=b"", returncode=0)

            base_args = dict(adb="adb", serial="G090TEST00000001", execute=True, ensure=True,
                             button_fastboot=True, donor_dir=None, donor_ota=None, download_donor=False)
            with _patch_synth_profiles(self.synth_profiles), \
                    patch.object(donor_ota, "load_donor_pair", return_value=(self.donor_install, self.donor_atf)), \
                    patch.object(bootchain.subprocess, "run", side_effect=fake_run), \
                    patch.object(device_data, "collect"), \
                    patch.object(device_data, "load_device_data", return_value=dict(dd)), \
                    patch.object(lk_bootargs, "prepare", return_value=b"\x00" * 1024), \
                    patch.object(builder, "write_candidate", side_effect=fake_write_candidate), \
                    patch.multiple(
                        bootchain, ROOT=td,
                        select_stock_profile=lambda *_a, **_kw: (prof, {"tee2_ok": True}),
                        is_stock_bootchain=lambda *_a, **_kw: state["stock"],
                        is_stock_with_leftover_block11=lambda *_a, **_kw: False,
                        device_preloader=lambda *_a, **_kw: installed_preloader,
                        extract_oem_code=lambda *_a, **_kw: self.oem_synth,
                        validate_boot_layout=lambda *_a, **_kw: None,
                    ):
                # Run 1: lk_a times out -> falls back to lk_b (0x280000) and installs.
                bootchain.install(SimpleNamespace(work=td / "run1", **base_args))
                self.assertEqual((state["boot0"], state["tee1"]), (installed_preloader, installed_tee1))
                plan1 = json.loads((td / "run1/install-plan.json").read_text())
                self.assertEqual(plan1["firmware"]["lk_offset"], "0x280000")

                # Run 2: lk_a readable again -> recognizes exact lk_b install as already-installed.
                state.update(stock=False, lka_readable=True)
                bootchain.install(SimpleNamespace(work=td / "run2", **base_args))
                plan2 = json.loads((td / "run2/install-plan.json").read_text())
                self.assertEqual((plan2["bootchain_state"], plan2["firmware"]["lk_offset"], plan2["regions"]),
                                 ("already-installed", "0x280000", []))

                # Run 3: Tampered tee1 fails closed even with both slots readable.
                tampered = bytearray(installed_tee1)
                tampered[0x2C0000] ^= 0xFF
                state["tee1"] = bytes(tampered)
                with self.assertRaisesRegex(ValueError, "neither qualified stock nor this unit's exact generated patch"):
                    bootchain.install(SimpleNamespace(work=td / "run3", **base_args))

    def test_standalone_build_bootchain_cli_profile_and_lk_requirements(self):
        prof_old = next(p for p in firmware_profile.get_stock_profiles() if p["name"] == "ns6548")
        only_old = {CRUMPET_LK1: self.synth_profiles[CRUMPET_LK1]}
        with tempfile.TemporaryDirectory() as folder:
            td = Path(folder)
            (td / "device-data").mkdir()
            boot0_p, tee1_p, lk_p = td / "boot0.bin", td / "tee1.bin", td / "lk_b.bin"
            boot0_p.write_bytes(b"\xff" * 0x80000)
            tee1_p.write_bytes(b"\xff" * 0x300000)
            lk_p.write_bytes(self.lk_old)
            captured = {}

            def fake_write(_output, _dd, **kw):
                captured.update(kw)
                return {"ok": True}

            base_argv = ["build_bootchain.py", "--device-data", str(td / "device-data"),
                         "--stock-boot0", str(boot0_p), "--tee1", str(tee1_p),
                         "--output", str(td / "out"), "--dummy-meid"]
            is_ns6548 = lambda _b, _t, profile=None: profile["name"] == "ns6548"
            with patch.object(donor_ota, "load_donor_pair", return_value=(self.donor_install, self.donor_atf)), \
                    patch.object(device_data, "load_device_data",
                                 return_value={"serial": "TEST", "idme": b"I", "devinfo": b"D"}), \
                    patch.object(builder, "extract_oem_code_from_boot0", return_value=self.oem_synth), \
                    patch.object(builder, "write_candidate", side_effect=fake_write), \
                    _patch_synth_profiles(only_old):
                for stock_fn, pattern in (
                    (lambda *_a, **_kw: False, "matching exactly one qualified stock profile"),
                    (is_ns6548, "requires --lk-image"),
                    (lambda _b, _t, profile=None: profile["name"] == "crumpet_20190926", "requires --lk-image"),
                    (lambda _b, _t, profile=None: profile["name"] == "crumpet_20191028", "requires --lk-image"),
                    (lambda _b, _t, profile=None: profile["name"] == "crumpet_20191028_tee20190926", "requires --lk-image"),
                    (lambda _b, _t, profile=None: profile["name"] == "crumpet_20230607", "requires --lk-image"),
                ):
                    with patch.object(sys, "argv", base_argv), \
                            patch.object(bootchain, "is_stock_bootchain", side_effect=stock_fn), \
                            self.assertRaisesRegex(ValueError, pattern):
                        builder.main()
                with patch.object(sys, "argv", base_argv + ["--lk-image", str(lk_p), "--lk-offset", "0x280000"]), \
                        patch.object(bootchain, "is_stock_bootchain", side_effect=is_ns6548):
                    builder.main()
                self.assertEqual(
                    (captured["tee2_atf_size"], captured["tee2_tee_size"],
                     captured["lk_body_size"], captured["lk_offset"]),
                    (prof_old["tee2_atf_size"], prof_old["tee2_tee_size"], 232680, 0x280000),
                )

    def test_boot0_erased_nand_trailing_padding_acceptance_and_rejection(self):
        # Synthetic 256 KiB Boot0 with signed-style MTK GFH header ("MMM\x01") at 0x8000.
        # Models NS6548 (gfh_end == donor_end == 0x2c890) and NS6571 (gfh_end == 0x2ca84 > donor_end).
        donor_end = 0x2C890
        donor = bytearray(0x2D000)
        donor[0x8000:0x8004] = b"MMM\x01"
        struct.pack_into("<I", donor, 0x8020, donor_end - 0x8000)
        donor[0x8300:donor_end] = b"\x5A" * (donor_end - 0x8300)
        donor = bytes(donor)

        def make_boot0(gfh_end, fill_byte, *, ff_from=None):
            buf = bytearray(0x40000)
            buf[0x8000:0x8004] = b"MMM\x01"
            struct.pack_into("<I", buf, 0x8020, gfh_end - 0x8000)
            buf[0x8300:gfh_end] = bytes([fill_byte]) * (gfh_end - 0x8300)
            if ff_from is not None:
                buf[ff_from:] = b"\xff" * (0x40000 - ff_from)
            return bytes(buf)

        tee1 = bytearray(firmware_profile.STOCK_REF["tee1_size"])
        tee1_hashes = {str(n): hashlib.sha256(tee1[n * 0x40000:(n + 1) * 0x40000]).hexdigest()
                       for n in firmware_profile.TEE1_BLOCKS}
        tee1 = bytes(tee1)
        brlyt_sha = hashlib.sha256(bytes(0x2000)).hexdigest()

        for name, gfh_end, fill in (("ns6548_like", 0x2C890, 0x5A), ("ns6571_like", 0x2CA84, 0xA5)):
            boot0_ota = make_boot0(gfh_end, fill)
            boot0_ff_sector = make_boot0(gfh_end, fill, ff_from=0x2CC00)
            boot0_ff_gfh = make_boot0(gfh_end, fill, ff_from=gfh_end)
            prof = {
                "name": name,
                "boot0_gfh_end": gfh_end,
                "boot0_tail_sha256": hashlib.sha256(boot0_ota[0x8000:]).hexdigest(),
                "boot0_after_donor_sha256": hashlib.sha256(boot0_ota[donor_end:]).hexdigest(),
                "oem_code_sha256": hashlib.sha256(boot0_ota[0x8300:0x2D000]).hexdigest(),
                "tee1_blocks_sha256": tee1_hashes,
            }
            with self.subTest(profile=name), \
                    patch.dict(firmware_profile.STOCK_REF, {"boot0_brlyt_sha256": brlyt_sha}), \
                    patch.object(bootchain, "validate_boot_layout"), \
                    patch.object(bootchain, "match_tee2_profiles", return_value=[(prof, {"tee2_ok": True})]):
                for variant in (boot0_ota, boot0_ff_sector, boot0_ff_gfh):
                    self.assertEqual(firmware_profile.canonical_boot0_tail(variant), boot0_ota[0x8000:])
                    self.assertTrue(bootchain.is_stock_bootchain(variant, tee1, profile=prof))
                    selected_prof, _ = bootchain.select_stock_profile(variant, tee1, b"", donor=donor)
                    self.assertEqual(selected_prof["name"], name)
                    oem = bootchain.extract_oem_code(variant, tee1, profile=prof)
                    self.assertEqual(oem, boot0_ota[0x8300:0x2D000])
                    patched = bootchain.device_preloader(variant, tee1, donor=donor, profile=prof)
                    self.assertEqual(patched[:0x8000], variant[:0x8000])
                    self.assertEqual(patched[0x8000:donor_end], donor[0x8000:donor_end])
                    self.assertEqual(patched[donor_end:], variant[donor_end:])
                    # Repeat --ensure with modified TEE1 (carrying embedded OEM) recognizes patched Boot0
                    # through both device_preloader() and select_stock_profile(..., allow_patched=True).
                    patched_tee1 = bytearray(tee1)
                    patched_tee1[0] = 0x11
                    patched_tee1[0x2C0000 + 0x16000:0x2C0000 + 0x16000 + len(oem)] = oem
                    patched_tee1 = bytes(patched_tee1)
                    self.assertEqual(
                        bootchain.device_preloader(patched, patched_tee1, donor=donor,
                                                   allow_patched=True, profile=prof),
                        patched,
                    )
                    sel_patched, _ = bootchain.select_stock_profile(
                        patched, patched_tee1, b"", donor=donor, allow_patched=True)
                    self.assertEqual(sel_patched["name"], name)

                # Short 0x2D000 Boot0 image extraction also normalizes erased trailing padding consistently.
                short_ff = boot0_ff_sector[:0x2D000]
                self.assertEqual(
                    firmware_profile.extract_oem_code_from_boot0(short_ff, expected_sha=prof["oem_code_sha256"]),
                    boot0_ota[0x8300:0x2D000],
                )
                bad_short = bytearray(short_ff)
                bad_short[0x2CE00] = 0x42
                with self.assertRaisesRegex(ValueError, "Boot0 OEM preloader code hash mismatch"):
                    firmware_profile.extract_oem_code_from_boot0(bytes(bad_short), expected_sha=prof["oem_code_sha256"])

                # Fail-closed negative cases: non-monotonic 0xFF before 0x00, foreign trailing byte,
                # 1-bit flip inside GFH body, forged GFH length, and tampered post-donor bytes.
                non_mono = bytearray(boot0_ff_sector)
                non_mono[0x3FFFF] = 0x00
                foreign_tail = bytearray(boot0_ff_sector)
                foreign_tail[0x30000] = 0x42
                body_flip = bytearray(boot0_ff_sector)
                body_flip[0x8300] ^= 0x01
                forged_len = bytearray(boot0_ff_sector)
                struct.pack_into("<I", forged_len, 0x8020, (gfh_end - 0x100) - 0x8000)
                for bad_label, bad in (("non_monotonic", bytes(non_mono)), ("foreign_tail", bytes(foreign_tail)),
                                       ("body_flip", bytes(body_flip)), ("forged_gfh_len", bytes(forged_len))):
                    with self.subTest(profile=name, bad=bad_label):
                        self.assertFalse(bootchain.is_stock_bootchain(bad, tee1, profile=prof))
                        with self.assertRaisesRegex(ValueError, "Boot0 OEM preloader code hash mismatch"):
                            firmware_profile.extract_oem_code_from_boot0(bad, expected_sha=prof["oem_code_sha256"])

                # Already-patched Boot0 with foreign trailing byte, non-monotonic 0xFF, or missing boot0_gfh_end
                # must fail closed.
                patched_ff = bootchain.device_preloader(boot0_ff_sector, tee1, donor=donor, profile=prof)
                patched_tee1 = b"\x11" + tee1[1:]
                for bad_off, bad_val in ((0x30000, 0x42), (0x3FFFF, 0x00)):
                    bad_patched = bytearray(patched_ff)
                    bad_patched[bad_off] = bad_val
                    with self.assertRaisesRegex(ValueError, "qualified stock preloader"):
                        bootchain.device_preloader(bytes(bad_patched), patched_tee1, donor=donor,
                                                   allow_patched=True, profile=prof)
                with self.assertRaisesRegex(ValueError, "qualified stock preloader"):
                    bootchain.device_preloader(patched_ff, patched_tee1, donor=donor,
                                               allow_patched=True, profile=_without(prof, "boot0_gfh_end"))
                if gfh_end > donor_end:
                    # Tampering with preserved OEM tail bytes between donor_end and gfh_end must fail closed.
                    bad_tail = bytearray(patched_ff)
                    bad_tail[donor_end] ^= 0x01
                    with self.assertRaisesRegex(ValueError, "qualified stock preloader"):
                        bootchain.device_preloader(bytes(bad_tail), patched_tee1, donor=donor,
                                                   allow_patched=True, profile=prof)

        # Boundary test: even if a profile's active OEM tail ends in 0x00 right at gfh_end - 1,
        # flipping that byte to 0xFF must NOT be stripped across boot0_gfh_end!
        boundary_end = 0x2CA84
        boot0_zero_end = bytearray(make_boot0(boundary_end, 0xA5))
        boot0_zero_end[boundary_end - 1] = 0x00
        boot0_zero_end = bytes(boot0_zero_end)
        prof_zero_end = {
            "name": "zero_end_boundary", "boot0_gfh_end": boundary_end,
            "boot0_tail_sha256": hashlib.sha256(boot0_zero_end[0x8000:]).hexdigest(),
            "boot0_after_donor_sha256": hashlib.sha256(boot0_zero_end[donor_end:]).hexdigest(),
            "oem_code_sha256": hashlib.sha256(boot0_zero_end[0x8300:0x2D000]).hexdigest(),
            "tee1_blocks_sha256": tee1_hashes,
        }
        with patch.dict(firmware_profile.STOCK_REF, {"boot0_brlyt_sha256": brlyt_sha}), \
                patch.object(bootchain, "validate_boot_layout"):
            patched_ok = bytearray(bootchain.device_preloader(boot0_zero_end, tee1, donor=donor, profile=prof_zero_end))
            patched_ok[0x2CC00:] = b"\xff" * (0x40000 - 0x2CC00)
            self.assertEqual(
                bootchain.device_preloader(bytes(patched_ok), b"\x11" + tee1[1:], donor=donor,
                                           allow_patched=True, profile=prof_zero_end),
                bytes(patched_ok),
            )
            # Flipping active byte at boundary_end - 1 from 0x00 to 0xFF must be rejected!
            corrupted_boundary = bytearray(patched_ok)
            corrupted_boundary[boundary_end - 1:0x2CC00] = b"\xff" * (0x2CC00 - (boundary_end - 1))
            with self.assertRaisesRegex(ValueError, "qualified stock preloader"):
                bootchain.device_preloader(bytes(corrupted_boundary), b"\x11" + tee1[1:], donor=donor,
                                           allow_patched=True, profile=prof_zero_end)

        # Unchanged-region skipping: on NS6548 (where preloader == current), install() must skip
        # brhgptpl_0-block0 completely (zero NAND erase/write on mtd0) while still verifying full readback.
        ns48_boot0 = make_boot0(donor_end, 0x5A, ff_from=0x2CC00)
        sizes = {k: firmware_profile.REQUIRED_PARTITIONS[k][1] for k in ("brhgptpl_0", "tee1", "tee2")}
        mtd_nums = {"brhgptpl_0": 0, "lk_a": 2, "lk_b": 3, "idme_nand": 4, "misc": 8,
                    "tee1": 12, "boot_a": 13, "tee2": 14, "boot_b": 15}
        mtd_table = "".join(f'mtd{mtd_nums[n]}: {sz:08x} 00040000 "{n}"\n'
                            for n, (_, sz) in firmware_profile.REQUIRED_PARTITIONS.items())
        written_devs, cat_devs = [], []
        with tempfile.TemporaryDirectory() as folder:
            td = Path(folder)
            helper_bytes = b"HELPER"
            (td / "recovery-tools.json").write_text(
                json.dumps({"crumpet-bootchain_sha256": hashlib.sha256(helper_bytes).hexdigest()}))
            state = {"boot0": ns48_boot0, "tee1": tee1}
            staged = {}
            dev_sizes = {"/dev/mtd/mtd0": sizes["brhgptpl_0"], "/dev/mtd/mtd12": sizes["tee1"],
                         "/dev/mtd/mtd14": sizes["tee2"]}

            def fake_write_cand(output, _data, tee1=None, **_kw):
                output.mkdir(parents=True, exist_ok=True)
                cand = bytearray(tee1)
                cand[0x2C0000] = 0xAA  # only tee1-block11 changes
                (output / "tee1_firmware_candidate.bin").write_bytes(cand)
                return {"ok": True}

            def fake_run(cmd, **_kw):
                t, out = cmd[3:], b""
                if t == ["exec-out", "cat", bootchain.BACKEND]:
                    out = helper_bytes
                elif t == ["shell", "cat /proc/mtd"]:
                    out = mtd_table.encode()
                elif t[0] == "shell" and "info" in t[1]:
                    out = f"size={dev_sizes[t[1].split()[-1]]} erasesize=262144 writesize=4096\n".encode()
                elif t[0] == "push":
                    staged[t[2]] = Path(t[1]).read_bytes()
                elif t[0] == "shell" and (" check " in t[1] or "rm -f" in t[1]):
                    pass
                elif t[0] == "shell" and " write " in t[1]:
                    _, _, dev, off_s, remote = t[1].split()
                    written_devs.append(dev)
                    off, blk = int(off_s, 0), staged[remote]
                    mv = memoryview(state["tee1"])
                    state["tee1"] = b"".join((mv[:off], blk, mv[off + len(blk):]))
                elif t[0] == "shell" and " read " in t[1]:
                    _, _, dev, off_s, ln_s, remote = t[1].split()
                    staged[remote] = state["tee1"][int(off_s, 0):int(off_s, 0) + int(ln_s, 0)]
                elif len(t) == 3 and t[:2] == ["exec-out", "cat"] and t[2] in staged:
                    out = staged[t[2]]
                elif len(t) == 3 and t[:2] == ["exec-out", "cat"]:
                    cat_devs.append(t[2])
                    out = {"/dev/mtd/mtd0": state["boot0"], "/dev/mtd/mtd12": state["tee1"],
                           "/dev/mtd/mtd14": bytes(sizes["tee2"]), "/dev/mtd/mtd4": b"IDME"}[t[2]]
                else:
                    raise AssertionError(f"unexpected adb call: {cmd}")
                return SimpleNamespace(stdout=out, stderr=b"", returncode=0)

            ns48_prof = {
                "name": "ns6548", "boot0_gfh_end": donor_end,
                "boot0_tail_sha256": hashlib.sha256(make_boot0(donor_end, 0x5A)[0x8000:]).hexdigest(),
                "boot0_after_donor_sha256": hashlib.sha256(make_boot0(donor_end, 0x5A)[donor_end:]).hexdigest(),
                "oem_code_sha256": hashlib.sha256(make_boot0(donor_end, 0x5A)[0x8300:0x2D000]).hexdigest(),
                "tee1_blocks_sha256": tee1_hashes, "tee2_atf_size": 0xE600, "tee2_tee_size": 0x232E00,
            }
            args = SimpleNamespace(
                adb="adb", serial="G090TEST00000001", work=td / "run", execute=True, ensure=True,
                button_fastboot=False, donor_dir=None, donor_ota=None, download_donor=False,
            )
            with patch.dict(firmware_profile.STOCK_REF, {"boot0_brlyt_sha256": brlyt_sha}), \
                    patch.object(donor_ota, "load_donor_pair", return_value=(donor, self.donor_atf)), \
                    patch.object(bootchain.subprocess, "run", side_effect=fake_run), \
                    patch.object(device_data, "collect"), \
                    patch.object(device_data, "load_device_data",
                                 return_value={"serial": "G090TEST00000001", "idme": b"IDME", "devinfo": b"D"}), \
                    patch.object(builder, "write_candidate", side_effect=fake_write_cand), \
                    patch.multiple(bootchain, ROOT=td, validate_boot_layout=lambda *_a, **_k: None,
                                   match_tee2_profiles=lambda _t: [(ns48_prof, {"tee2_ok": True})]):
                bootchain.install(args)
                plan = json.loads((td / "run/install-plan.json").read_text())
                self.assertEqual([r["name"] for r in plan["regions"]], ["tee1-block11"])
                self.assertEqual(written_devs, ["/dev/mtd/mtd12"])
                self.assertEqual(cat_devs[-2:], ["/dev/mtd/mtd0", "/dev/mtd/mtd12"])
                # Repeat --ensure recognizes already-installed with 0 writes.
                written_devs.clear()
                args.work = td / "run2"
                bootchain.install(args)
                plan2 = json.loads((td / "run2/install-plan.json").read_text())
                self.assertEqual((plan2["bootchain_state"], plan2["regions"], written_devs),
                                 ("already-installed", [], []))

    def test_adbd_manifest_contains_older_crumpet_profiles(self):
        manifest = json.loads((ROOT / "assets/root-adb/manifest.json").read_text())
        by_sha = {item["source_sha256"]: item for item in manifest["adbd_patches"]}
        self.assertEqual(len(by_sha), len(manifest["adbd_patches"]))
        for source_sha, (name, expected_hex, patched_sha) in {
            "049e494758e22bc89883b3adccbbfe79a4bdacb98a9fa38e5e95c720ff4bdc55": (
                "fireos-crumpet-ns6545-2990n", "19f0d5fa",
                "0b70ef49201719d7694ebf5b5cc7c5cb6fa7418349dd2c0ddadac3ccc3fbca9d"),
            "62cb132d943c8e84839821daa295bdde35dec2684656004becda8ad7a34c048c": (
                "fireos-crumpet-ns6548-3252n", "19f0d5fa",
                "6e2c6a770b1da75d190ac806307aee821f88254333783aff55237f8ca952f961"),
            "cab52071982468af1c701875f193bcdeb888301b82d39327c3106eb9d2a67371": (
                "fireos-crumpet-ns6555-4307n", "19f0d5fa",
                "244cc751573442e9cd651646e8713f9a9353a173adb2aaaa8ed6d4c4ef48e136"),
            "737c4eb0eb63ec463083c7775aa5e6e23de38f1b7285fd44f2f42e8f07d68de8": (
                "fireos-crumpet-ns6556-4397n", "19f0d5fa",
                "98d38559aef624a3b1073badcdf40535f3044cd2a1bf16a2902ff7f556b4b136"),
            "f1d2d343e2feb46990eb334ba2f1738d63957821c9fabefa7a33e6c1549e37ab": (
                "fireos-crumpet-ns6558-4521n", "19f0d5fa",
                "911079ce94cb024c30baa0da70202c431959cdd4bd44a162a9f23811245e3c10"),
            "d8d7e809eb6a96b71877623e39eca744b103929eb91f2b0479170147c8548067": (
                "fireos-crumpet-ns6559-4660n", "19f0d5fa",
                "c1b66a726923e33bd9496afea263c588c981454586dcc249e2bcba9d396f140a"),
            "ec5b7a529e5a71f3742f64cedcf6271e46d1d300877622390cbb879d4197accf": (
                "fireos-crumpet-ns6562-5143n", "19f02dfb",
                "b617025c6e89f64b91bf290f85f46baed3b5f61c49b5ec145fc617e15a2d9420"),
            "cae875c4df817e585d722d1ce64819fc573f8ecef5b0dbad6c92bd7ef9bd441b": (
                "fireos-crumpet-ns6564-5413n", "19f02dfb",
                "c5ba1f427f2591af775b7388072163c15abbaf233f60b2e0e1ac28c3de016fc4"),
            "7565e2f6378d4d3eb6432f0784719cbdc1377c01ef043c90481249fef9f94526": (
                "fireos-crumpet-2019-7565e2f6", "19f0bdfa",
                "ce3d7e29feea0365b65e5b0000b32feaf1eed1def67113c5480f942054699579"),
        }.items():
            self.assertIn(source_sha, by_sha)
            spec = by_sha[source_sha]
            self.assertEqual((spec["name"], spec["offset"], spec["expected_hex"],
                              spec["replacement_hex"], spec["patched_sha256"]),
                             (name, 1430, expected_hex, "012000bf", patched_sha))

    def test_crumpet_2019_bootchain_profiles_and_shorter_gfh_tail(self):
        profs = {p["name"]: p for p in firmware_profile.get_stock_profiles()}
        donor_end = 0x2C890
        for name, exp_gfh, exp_094, exp_2e4, exp_680, exp_bridge_sha in (
            ("crumpet_20190926", 182344, 0xE3059BA1, 0xE3026B58, 0x00216281, None),
            ("crumpet_20191028", 182248, 0xE3059B71, 0xE3026AF8, 0x00216251,
             "5d238490937b02be417c97394b1998847f22c44ff947fc01d02e9ac183e8ad8b"),
            ("crumpet_20191028_tee20190926", 182248, 0xE3059B71, 0xE3026AF8, 0x00216251,
             "5d238490937b02be417c97394b1998847f22c44ff947fc01d02e9ac183e8ad8b"),
        ):
            with self.subTest(profile=name):
                self.assertIn(name, profs)
                prof = profs[name]
                bridge = firmware_profile.select_firmware_bridge(
                    prof["tee2_atf_size"], prof["tee2_tee_size"],
                    oem_code_sha256=prof["oem_code_sha256"],
                )
                self.assertEqual(struct.unpack_from("<I", bridge, 0x0094)[0], exp_094)
                self.assertEqual(struct.unpack_from("<I", bridge, 0x02E4)[0], exp_2e4)
                self.assertEqual(struct.unpack_from("<I", bridge, 0x0680)[0], exp_680)
                if exp_bridge_sha is not None:
                    self.assertEqual(hashlib.sha256(bridge).hexdigest(), exp_bridge_sha)

                # gfh_end < donor_end (0x2c890): canonical_boot0_after_donor normalizes erased tail.
                gfh_end = prof["boot0_gfh_end"]
                self.assertEqual(gfh_end, exp_gfh)
                self.assertLess(gfh_end, donor_end)
                boot0 = bytearray(firmware_profile.BLOCK)
                boot0[0x8000:0x8004] = b"MMM\x01"
                struct.pack_into("<I", boot0, 0x8020, donor_end - 0x8000)
                boot0[0x2CC00:] = b"\xff" * (firmware_profile.BLOCK - 0x2CC00)
                norm = firmware_profile.canonical_boot0_after_donor(bytes(boot0), donor_end, gfh_end)
                self.assertEqual(hashlib.sha256(norm).hexdigest(), prof["boot0_after_donor_sha256"])
                # Non-monotonic garbage past donor_end must NOT be normalized.
                boot0[0x2CE00] = 0x42
                bad = firmware_profile.canonical_boot0_after_donor(bytes(boot0), donor_end, gfh_end)
                self.assertNotEqual(hashlib.sha256(bad).hexdigest(), prof["boot0_after_donor_sha256"])

        # Verify crumpet_20191028_tee20190926 pairs crumpet_20191028 Boot0/OEM with crumpet_20190926 TEE1/TEE2.
        p_hybrid = profs["crumpet_20191028_tee20190926"]
        p_1028 = profs["crumpet_20191028"]
        p_0926 = profs["crumpet_20190926"]
        for key in ("boot0_gfh_end", "boot0_tail_sha256", "boot0_after_donor_sha256",
                    "oem_code_sha256", "bridge_variant"):
            self.assertEqual(p_hybrid[key], p_1028[key])
        for key in ("tee1_blocks_sha256", "tee2_atf_offset", "tee2_atf_size",
                    "tee2_atf_sha256", "tee2_tee_offset", "tee2_tee_size", "tee2_tee_sha256"):
            self.assertEqual(p_hybrid[key], p_0926[key])

    def test_crumpet_20191028_tee20190926_hybrid_disambiguates_stock_and_ensure(self):
        h = lambda b: hashlib.sha256(b).hexdigest()
        donor_end = 0x2C890
        donor = bytearray(0x2D000)
        donor[0x8000:0x8004] = b"MMM\x01"
        struct.pack_into("<I", donor, 0x8020, donor_end - 0x8000)
        donor[0x8300:donor_end] = b"\x5A" * (donor_end - 0x8300)
        donor = bytes(donor)

        def make_boot0(gfh_end, fill_byte):
            buf = bytearray(firmware_profile.BLOCK)
            buf[0x8000:0x8004] = b"MMM\x01"
            struct.pack_into("<I", buf, 0x8020, gfh_end - 0x8000)
            buf[0x8300:gfh_end] = bytes([fill_byte]) * (gfh_end - 0x8300)
            return bytes(buf)

        def make_tee1(fill_byte):
            buf = bytearray(firmware_profile.STOCK_REF["tee1_size"])
            buf[0] = fill_byte
            return bytes(buf)

        def make_tee2(fill_byte):
            buf = bytearray(firmware_profile.STOCK_REF["tee2_size"])
            struct.pack_into("<II32s", buf, 0, 0x58881688, 0xE600, b"atf")
            buf[0x200:0x200 + 0xE600] = bytes([fill_byte]) * 0xE600
            struct.pack_into("<II32s", buf, 0xE800, 0x58881688, 0x232E00, b"tee")
            buf[0xEA00:0xEA00 + 0x232E00] = bytes([fill_byte ^ 0x55]) * 0x232E00
            return bytes(buf)

        boot0_0926 = make_boot0(182344, 0x26)
        boot0_1028 = make_boot0(182248, 0x28)
        tee1_0926 = make_tee1(0x11)
        tee1_1028 = make_tee1(0x22)
        tee2_0926 = make_tee2(0x11)
        tee2_1028 = make_tee2(0x22)
        brlyt_sha = h(boot0_0926[:0x2000])

        def make_prof(name, gfh_end, boot0, tee1, tee2):
            return {
                "name": name,
                "boot0_gfh_end": gfh_end,
                "boot0_tail_sha256": h(boot0[0x8000:]),
                "boot0_after_donor_sha256": h(boot0[donor_end:]),
                "oem_code_sha256": h(boot0[0x8300:0x8300 + firmware_profile.STOCK_REF["oem_code_size"]]),
                "tee1_blocks_sha256": {
                    str(n): h(tee1[n * firmware_profile.BLOCK:(n + 1) * firmware_profile.BLOCK])
                    for n in firmware_profile.TEE1_BLOCKS
                },
                "tee2_atf_offset": 0,
                "tee2_atf_size": 0xE600,
                "tee2_atf_sha256": h(tee2[:0xE800]),
                "tee2_tee_offset": 0xE800,
                "tee2_tee_size": 0x232E00,
                "tee2_tee_sha256": h(tee2[0xE800:0xE800 + 0x200 + 0x232E00]),
            }

        prof_0926 = make_prof("crumpet_20190926", 182344, boot0_0926, tee1_0926, tee2_0926)
        prof_1028 = make_prof("crumpet_20191028", 182248, boot0_1028, tee1_1028, tee2_1028)
        prof_hybrid = make_prof("crumpet_20191028_tee20190926", 182248, boot0_1028, tee1_0926, tee2_0926)
        # Both shorter-GFH profiles share identical all-zero boot0_after_donor_sha256.
        self.assertEqual(prof_0926["boot0_after_donor_sha256"], prof_hybrid["boot0_after_donor_sha256"])

        with patch.object(firmware_profile, "get_stock_profiles",
                          return_value=[prof_0926, prof_1028, prof_hybrid]), \
                patch.dict(firmware_profile.STOCK_REF, {"boot0_brlyt_sha256": brlyt_sha}), \
                patch.object(bootchain, "validate_boot_layout"):
            # Shared TEE2 returns both crumpet_20190926 and crumpet_20191028_tee20190926.
            self.assertEqual(
                [p["name"] for p, _ in bootchain.match_tee2_profiles(tee2_0926)],
                ["crumpet_20190926", "crumpet_20191028_tee20190926"],
            )

            # Stock selection disambiguates cleanly.
            sel_hyb, rep_hyb = bootchain.select_stock_profile(boot0_1028, tee1_0926, tee2_0926, donor=donor)
            sel_0926, _ = bootchain.select_stock_profile(boot0_0926, tee1_0926, tee2_0926, donor=donor)
            sel_1028, _ = bootchain.select_stock_profile(boot0_1028, tee1_1028, tee2_1028, donor=donor)
            self.assertEqual(sel_hyb["name"], "crumpet_20191028_tee20190926")
            self.assertEqual(rep_hyb["tee2_profile"], "crumpet_20191028_tee20190926")
            self.assertEqual(sel_0926["name"], "crumpet_20190926")
            self.assertEqual(sel_1028["name"], "crumpet_20191028")

            # Already-patched --ensure disambiguates via embedded OEM code in TEE1 even with shared after-donor hash.
            for prof, b0, t1 in (
                (prof_hybrid, boot0_1028, tee1_0926),
                (prof_0926, boot0_0926, tee1_0926),
            ):
                patched_b0 = bootchain.device_preloader(b0, t1, donor=donor, profile=prof)
                oem = bootchain.extract_oem_code(b0, t1, profile=prof)
                patched_t1 = bytearray(t1)
                patched_t1[0:firmware_profile.BLOCK] = b"P" * firmware_profile.BLOCK
                patched_t1[0x2C0000 + 0x16000:0x2C0000 + 0x16000 + len(oem)] = oem
                ens, _ = bootchain.select_stock_profile(
                    patched_b0, bytes(patched_t1), tee2_0926, donor=donor, allow_patched=True
                )
                self.assertEqual(ens["name"], prof["name"])

            # Unqualified reverse combination (20190926 preloader + 20191028 TEE2) stays rejected fail-closed.
            with self.assertRaisesRegex(ValueError, r"TEE2 matches crumpet_20191028, preloader matches crumpet_20190926"):
                bootchain.select_stock_profile(boot0_0926, tee1_1028, tee2_1028, donor=donor, allow_patched=True)


if __name__ == "__main__":
    unittest.main()
