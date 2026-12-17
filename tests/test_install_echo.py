"""Offline unit tests for test_install_echo."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import install_echo as wizard


class TestInstallCrumpetWizard(unittest.TestCase):
    def test_validate_mode_flag_conflicts(self):
        parser = wizard.build_parser()
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--backup-only", "--bootchain-only"]))
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--backup-only", "--root-adb"]))
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--backup-only", "--images", "/tmp"]))
        with self.assertRaisesRegex(RuntimeError, "only be used together"):
            wizard.validate_mode_flags(parser.parse_args(["--privacy-backup"]))
        with self.assertRaisesRegex(RuntimeError, "only be used together"):
            wizard.validate_mode_flags(parser.parse_args(["--backup-dir", "/tmp/bkp"]))
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--bootchain-only", "--root-adb"]))
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--bootchain-only", "--images", "/tmp"]))
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--images", "/tmp"]))
        with self.assertRaisesRegex(RuntimeError, "only be used together"):
            wizard.validate_mode_flags(parser.parse_args(["--usb-only"]))

        wizard.validate_mode_flags(parser.parse_args(["--backup-only"]))
        wizard.validate_mode_flags(parser.parse_args(["--backup-only", "--privacy-backup", "--backup-dir", "/tmp/bkp"]))
        wizard.validate_mode_flags(parser.parse_args(["--bootchain-only"]))
        wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--usb-only"]))
        wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--config", "echomuse-install.json"]))

    def test_parse_adb_devices(self):
        listing = (
            "List of devices attached\n"
            "0123456789ABCDEF\trecovery\n"
            "192.0.2.10:5555\toffline\n"
            "\n"
        )
        self.assertEqual(
            wizard.parse_adb_devices(listing),
            [("0123456789ABCDEF", "recovery"), ("192.0.2.10:5555", "offline")],
        )

    def test_resolve_config_adb_public_key(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "echomuse-install.json"
            cfg.write_text(json.dumps({"write_data": False, "adb": {"public_key_file": ""}}))
            self.assertIsNone(wizard.resolve_config_adb_public_key(cfg))

            key = root / "my.pub"
            key.write_text("QAAA" + "A" * 696 + " user@linux\n")
            cfg.write_text(json.dumps({"write_data": False, "adb": {"public_key_file": "my.pub"}}))
            self.assertEqual(wizard.resolve_config_adb_public_key(cfg), key.resolve())

            cfg.write_text(json.dumps({"write_data": False, "adb": {"public_key_file": "missing.pub"}}))
            with self.assertRaisesRegex(RuntimeError, "was not found"):
                wizard.resolve_config_adb_public_key(cfg)

    def test_detect_linux_fastboot_sysfs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = root / "sys"
            dev = root / "dev"
            sysfs.mkdir()
            (dev / "001").mkdir(parents=True)
            self.assertEqual(wizard.detect_linux_fastboot_sysfs(sysfs, dev), (False, None, False))

            usb_dev = sysfs / "1-2"
            usb_dev.mkdir()
            (usb_dev / "idVendor").write_text("0bb4\n")
            (usb_dev / "idProduct").write_text("0c01\n")
            (usb_dev / "busnum").write_text("1\n")
            (usb_dev / "devnum").write_text("5\n")
            node = dev / "001" / "005"
            node.write_bytes(b"")

            found, devnode, rw_ok = wizard.detect_linux_fastboot_sysfs(sysfs, dev)
            self.assertTrue(found)
            self.assertEqual(devnode, node)
            self.assertTrue(rw_ok)

    def test_check_only_modes_with_stubbed_bundle_and_adb(self):
        with tempfile.TemporaryDirectory() as td:
            fake_bundle = Path(td)
            for rel in (*wizard.REQUIRED_BUNDLE_FILES, wizard.INITRAMFS_ASSET):
                p = fake_bundle / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"stub")
            (fake_bundle / "echomuse-install.json").write_text('{"write_data":false,"adb":{"public_key_file":""}}')

            def fake_run_checked(cmd, desc):
                if "-c" in cmd:
                    return "3.11.0"
                if "version" in cmd:
                    return "Android Debug Bridge version 1.0.41"
                if "--check-assets" in cmd:
                    return "Root-ADB assets verified (1 adbd profile(s))"
                raise AssertionError(f"Unexpected command: {cmd}")

            parser = wizard.build_parser()
            with patch.object(wizard, "find_adb", return_value="/usr/bin/adb"), \
                    patch.object(wizard, "run_checked", side_effect=fake_run_checked):
                wizard.run_wizard(parser.parse_args(["--backup-only", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--backup-only", "--privacy-backup", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--bootchain-only", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--root-adb", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--root-adb", "--usb-only", "--check-only"]), bundle=fake_bundle)

    def test_backup_only_fastboot_fallback_when_lk_unsupported(self):
        for privacy in (False, True):
            with self.subTest(privacy=privacy), tempfile.TemporaryDirectory() as td:
                fake_bundle = Path(td) / "bundle"
                for rel in (*wizard.REQUIRED_BUNDLE_FILES, wizard.INITRAMFS_ASSET):
                    p = fake_bundle / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(b"stub")
                # Copy real device_report.py + dependencies so the report actually runs.
                for real_tool in ("device_report.py", "build_echo_fastboot.py", "firmware_formats.py"):
                    (fake_bundle / "tools" / real_tool).write_bytes((ROOT / "tools" / real_tool).read_bytes())

                out_dir = Path(td) / "out-diag"
                secret_dsn = "G091470502050ZZZ"
                fb_payload = {
                    "success": True,
                    "board": "doebrite",
                    "fastboot": {
                        "getvar_all_status": "OKAY",
                        "product": "DOEBRITE",
                        "lk_build_desc": "deadbee-20250101_010203",
                        "unlock_status": "false",
                        "board": "doebrite",
                        "expected_lk_build": "6f7225e-20230406_233331",
                        "ram_recovery_supported": False,
                        "unsupported_reason": "Unsupported doebrite LK build",
                        "vars": {"product": "DOEBRITE", "serialno": secret_dsn},
                        "probed": {"product": "DOEBRITE", "serialno": secret_dsn},
                        "getvar_all_lines": [f"serialno: {secret_dsn}"],
                    },
                }

                real_run_checked = wizard.run_checked

                def fake_run_checked(cmd, desc, input_text=None):
                    if "-c" in cmd:
                        return "3.11.0"
                    if "version" in cmd:
                        return "Android Debug Bridge version 1.0.41"
                    if "devices" in cmd:
                        return "List of devices attached\n\n"
                    if any("device_report.py" in str(x) for x in cmd):
                        return real_run_checked(cmd, desc, input_text=input_text)
                    raise AssertionError(f"Unexpected command: {cmd}")

                argv = ["--backup-only", "--backup-dir", str(out_dir)]
                if privacy:
                    argv.append("--privacy-backup")
                parser = wizard.build_parser()
                with patch.object(wizard, "find_python", return_value=sys.executable), \
                        patch.object(wizard, "find_adb", return_value="/usr/bin/adb"), \
                        patch.object(wizard, "run_checked", side_effect=fake_run_checked), \
                        patch.object(wizard, "check_fastboot_interface", return_value=True), \
                        patch.object(wizard, "ensure_python_packages", side_effect=lambda py, *a, **kw: py), \
                        patch.object(wizard, "capture_fastboot_diagnostics", return_value=fb_payload), \
                        patch("builtins.input", return_value=""):
                    wizard.run_wizard(parser.parse_args(argv), bundle=fake_bundle)

                self.assertTrue((out_dir / "device-report.txt").is_file())
                self.assertTrue((out_dir / "device-report.json").is_file())
                self.assertEqual((out_dir / "fastboot-getvar-raw.json").exists(), not privacy)
                report_txt = (out_dir / "device-report.txt").read_text(encoding="utf-8")
                self.assertIn("deadbee-20250101_010203", report_txt)
                self.assertNotIn(secret_dsn, report_txt)

    def test_mode1_adb_prompt_defaults_to_yes_and_mentions_wifi(self):
        for answer, expect_keygen in (("", True), ("y", True), ("n", False)):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as td:
                fake_bundle = Path(td) / "bundle"
                for rel in (*wizard.REQUIRED_BUNDLE_FILES, wizard.INITRAMFS_ASSET):
                    p = fake_bundle / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(b"stub")
                img_dir = Path(td) / "imgs"
                img_dir.mkdir()
                cfg = Path(td) / "cfg.json"
                cfg.write_text(json.dumps({
                    "write_data": True,
                    "wifi": {"ssid": "Net", "password": "password123"},
                    "adb": {"public_key_file": ""},
                }))
                pub = Path(td) / "adbkey.pub"
                pub.write_text("QAAA" + "A" * 696 + " user@host\n")

                prompts = []
                checked_cmds = []

                def fake_input(prompt=""):
                    prompts.append(prompt)
                    if len(prompts) == 1:
                        return answer
                    return "q"

                def fake_run_checked(cmd, desc, input_text=None):
                    checked_cmds.append(cmd)
                    if "-c" in cmd:
                        return "3.11.0"
                    if "version" in cmd:
                        return "Android Debug Bridge version 1.0.41"
                    if any("install_slot.py" in str(x) for x in cmd):
                        return "EchoMuse data setup enabled"
                    if "devices" in cmd:
                        return "List of devices attached\n\n"
                    raise AssertionError(f"Unexpected command: {cmd}")

                parser = wizard.build_parser()
                argv = ["--images", str(img_dir), "--config", str(cfg)]
                with patch.object(wizard, "find_python", return_value=sys.executable), \
                        patch.object(wizard, "find_adb", return_value="/usr/bin/adb"), \
                        patch.object(wizard, "run_checked", side_effect=fake_run_checked), \
                        patch.object(wizard, "get_host_adb_public_key", return_value=pub) as key_mock, \
                        patch("builtins.input", side_effect=fake_input):
                    with self.assertRaisesRegex(wizard.WizardError, "Cancelled"):
                        wizard.run_wizard(parser.parse_args(argv), bundle=fake_bundle)

                self.assertIn("Authorize this PC for USB and WiFi root ADB? Enter/Y =", prompts[0])
                self.assertEqual(key_mock.called, expect_keygen)
                has_key_arg = any("--adb-public-key" in cmd for cmd in checked_cmds)
                self.assertEqual(has_key_arg, expect_keygen)

        ps1 = (ROOT / "tools" / "Install-Echo.ps1").read_text(encoding="utf-8")
        self.assertIn("Authorize this PC for USB and WiFi root ADB? Enter/Y = use or create its ADB key, N = skip", ps1)
        self.assertIn("if ($keyChoice -match '^(|y|yes)$')", ps1)


if __name__ == "__main__":
    unittest.main()
