"""Offline unit tests for Pascal (Echo 3rd Gen) support."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import build_echo_fastboot as fastboot
import doebrite_bootchain as dbc
import install_echo
import lk_fastboot
import lk_profiles

PASCAL_LK = "6f7225e-20230407_015438"


def mode(**values):
    args = dict(backup_only=False, bootchain_only=False, root_adb=False)
    return SimpleNamespace(**{**args, **values})


class PascalTests(unittest.TestCase):
    def test_lk_profile(self):
        self.assertEqual(lk_profiles.supported_builds("pascal"), (PASCAL_LK,))
        self.assertEqual(lk_fastboot.SUPPORTED_PRODUCTS["OKAYPASCAL"], ("pascal", (PASCAL_LK,)))
        profile = lk_profiles.default_profile("pascal")
        self.assertEqual((profile.body_size, profile.body_sha256),
                         (dbc.PASCAL_LK_DSIZE, dbc.PASCAL_LK_BODY_SHA256))
        self.assertEqual(profile.symbol("loader_entry_thumb"), profile.symbol("patch_loader_entry") + 1)
        for board in ("crumpet", "doebrite"):
            with self.assertRaises(ValueError):
                lk_profiles.get_profile(PASCAL_LK, board)

    def test_bootchain_rejects_the_other_boards_lk(self):
        lk = bytearray(0x180000)
        lk[:8] = dbc.LK_MAGIC.to_bytes(4, "little") + dbc.LK_DSIZE.to_bytes(4, "little")
        with self.assertRaisesRegex(ValueError, "Unexpected LK body size"):
            dbc.validate_lk(bytes(lk), "pascal")
        lk[4:8] = dbc.PASCAL_LK_DSIZE.to_bytes(4, "little")
        with self.assertRaisesRegex(ValueError, "qualified Pascal LK"):
            dbc.validate_lk(bytes(lk), "pascal")
        with self.assertRaisesRegex(ValueError, "Unsupported bootchain board"):
            dbc.validate_lk(bytes(lk), "crumpet")

    def test_stage2_uses_pascal_addresses(self):
        stock, pascal = dbc._stage2_source(), dbc._stage2_source("pascal")
        self.assertEqual(stock, dbc.STAGE2_SOURCE.read_text(encoding="utf-8"))
        for old, new in dbc.PASCAL_STAGE2_MOVED.items():
            self.assertNotIn(f"0x{old:08X}", pascal)
            self.assertEqual(pascal.count(f"0x{new:08X}"), stock.count(f"0x{old:08X}"))
        self.assertIn(f"0x{dbc.NAND_READ:08X}", pascal)

    def test_full_speed_usb_is_opt_in(self):
        self.assertNotIn(b"musb_hdrc", fastboot.boot_cmdline("b", 0x1000, readonly=True))
        slow = fastboot.boot_cmdline("b", 0x1000, readonly=True, full_speed_usb=True)
        self.assertTrue(slow.endswith(b" echo.readonly=1 musb_hdrc.speed=0\0"))
        self.assertLessEqual(len(slow), 512)

    def test_only_qualified_modes_are_allowed(self):
        install_echo.check_board_mode("pascal", mode(backup_only=True), False)
        install_echo.check_board_mode("pascal", mode(bootchain_only=True), False)
        for args, block_ota in ((mode(), False), (mode(bootchain_only=True), True),
                                (mode(root_adb=True), True), (mode(root_adb=True), False)):
            with self.subTest(args=args, block_ota=block_ota), \
                 self.assertRaisesRegex(RuntimeError, "Nothing was written"):
                install_echo.check_board_mode("pascal", args, block_ota)
            for board in ("crumpet", "doebrite"):
                install_echo.check_board_mode(board, args, block_ota)


if __name__ == "__main__":
    unittest.main()
