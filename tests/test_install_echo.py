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
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            wizard.validate_mode_flags(parser.parse_args(["--bootchain-only", "--block-ota", "--no-block-ota"]))
        with self.assertRaisesRegex(RuntimeError, "only be used together"):
            wizard.validate_mode_flags(parser.parse_args(["--block-ota"]))
        with self.assertRaisesRegex(RuntimeError, "only be used together"):
            wizard.validate_mode_flags(parser.parse_args(["--no-block-ota"]))
        with self.assertRaisesRegex(RuntimeError, "only be used together"):
            wizard.validate_mode_flags(parser.parse_args(["--backup-only", "--block-ota"]))

        wizard.validate_mode_flags(parser.parse_args(["--backup-only"]))
        wizard.validate_mode_flags(parser.parse_args(["--backup-only", "--privacy-backup", "--backup-dir", "/tmp/bkp"]))
        wizard.validate_mode_flags(parser.parse_args(["--bootchain-only"]))
        wizard.validate_mode_flags(parser.parse_args(["--bootchain-only", "--block-ota"]))
        wizard.validate_mode_flags(parser.parse_args(["--bootchain-only", "--no-block-ota"]))
        wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--usb-only"]))
        wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--block-ota"]))
        wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--no-block-ota"]))
        wizard.validate_mode_flags(parser.parse_args(["--root-adb", "--config", "install.json"]))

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
            cfg = root / "install.json"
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
            (fake_bundle / "install.json").write_text('{"write_data":false,"adb":{"public_key_file":""}}')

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
                wizard.run_wizard(parser.parse_args(["--bootchain-only", "--block-ota", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--bootchain-only", "--no-block-ota", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--root-adb", "--check-only"]), bundle=fake_bundle)
                wizard.run_wizard(parser.parse_args(["--root-adb", "--no-block-ota", "--check-only"]), bundle=fake_bundle)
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
                for real_tool in ("device_report.py", "build_echo_fastboot.py", "firmware_formats.py", "lk_profiles.py"):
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
                with patch.object(wizard, "find_python", return_value="/orig/python"), \
                        patch.object(wizard, "find_adb", return_value="/usr/bin/adb"), \
                        patch.object(wizard, "run_checked", side_effect=fake_run_checked), \
                        patch.object(wizard, "check_fastboot_interface", return_value=True) as probe_mock, \
                        patch.object(wizard, "ensure_python_packages", return_value=sys.executable), \
                        patch.object(wizard, "capture_fastboot_diagnostics", return_value=fb_payload), \
                        patch("builtins.input", return_value=""):
                    wizard.run_wizard(parser.parse_args(argv), bundle=fake_bundle)
                probe_mock.assert_called_once_with(sys.executable, None)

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

    def test_ota_prompt_default_yes_and_double_confirm_on_decline(self):
        for mode2 in (True, False):
            with self.subTest(mode2=mode2, case="default_enter"):
                with patch("builtins.input", side_effect=[""]):
                    self.assertTrue(wizard.prompt_block_amazon_ota(mode2=mode2))
            with self.subTest(mode2=mode2, case="explicit_y"):
                with patch("builtins.input", side_effect=["y"]):
                    self.assertTrue(wizard.prompt_block_amazon_ota(mode2=mode2))
            with self.subTest(mode2=mode2, case="decline_then_enter_re_enables"):
                with patch("builtins.input", side_effect=["n", ""]):
                    self.assertTrue(wizard.prompt_block_amazon_ota(mode2=mode2))
            with self.subTest(mode2=mode2, case="decline_then_explicit_y_allows_unblocked"):
                with patch("builtins.input", side_effect=["n", "y"]):
                    self.assertFalse(wizard.prompt_block_amazon_ota(mode2=mode2))

        ps1 = (ROOT / "tools" / "Install-Echo.ps1").read_text(encoding="utf-8")
        self.assertIn("[switch]$BlockOta", ps1)
        self.assertIn("[switch]$NoBlockOta", ps1)
        self.assertIn("function Confirm-BlockAmazonOta", ps1)
        self.assertIn("--ota-block-only", ps1)
        self.assertIn("--no-block-ota", ps1)
        self.assertIn("Mode 1 flashes your supplied boot.img/system.img unchanged and does NOT add an Amazon OTA blocker", ps1)

    def test_mode2_ota_overlay_and_needs_gpt_upgrade_and_fallback(self):
        for case, inspect_payload, expect_tool in (
            (
                "overlay",
                {
                    "status": "ok",
                    "board": "doebrite",
                    "active_slot": "a",
                    "target_slot": "b",
                    "switch_slot": True,
                    "reason": "matching stock",
                    "fingerprint": "NS6561/7777N",
                    "blocked_ota_files": ["system/etc/init/init.ace.otad.rc"],
                },
                "patch_fireos_root_adb.py",
            ),
            (
                "needs_gpt_upgrade",
                {
                    "status": "needs_gpt_upgrade",
                    "board": "doebrite",
                    "message": "legacy shared-slot GPT",
                },
                "doebrite_bootchain.py",
            ),
            (
                "fallback_bootchain_only",
                {
                    "status": "no_stock_ota",
                    "board": "doebrite",
                    "message": "no Stock FireOS OTA service files found",
                },
                "doebrite_bootchain.py",
            ),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                fake_bundle = Path(td) / "bundle"
                for rel in (*wizard.REQUIRED_BUNDLE_FILES, wizard.INITRAMFS_ASSET):
                    p = fake_bundle / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(b"stub")

                ran_cmds = []

                def fake_run_checked(cmd, desc, input_text=None):
                    if "-c" in cmd:
                        return "3.11.0"
                    if "version" in cmd:
                        return "Android Debug Bridge version 1.0.41"
                    if "--check-assets" in cmd:
                        return "Root-ADB assets verified (1 adbd profile(s))"
                    if "devices" in cmd:
                        return "List of devices attached\n0123456789ABCDEF\trecovery\n"
                    if "getprop ro.product.device" in cmd:
                        return "doebrite"
                    if "test -x /sbin/crumpet-rollback-mtd" in cmd:
                        return ""
                    if "/sbin/crumpet-active-slot.sh" in cmd:
                        return "a"
                    if "--inspect-json" in cmd:
                        self.assertIn("--ota-block-only", cmd)
                        return json.dumps(inspect_payload)
                    raise AssertionError(f"Unexpected run_checked command: {cmd}")

                class FakeProc:
                    def __init__(self, stdout=""):
                        self.returncode = 0
                        self.stdout = stdout

                def fake_subprocess_run(cmd, *a, **kw):
                    ran_cmds.append(cmd)
                    if "getprop ro.echo.recovery" in cmd:
                        return FakeProc(stdout="1.0.2")
                    return FakeProc()

                parser = wizard.build_parser()
                argv = ["--bootchain-only", "--block-ota"]
                # Inputs: backup choice = "n", final confirm = "YES"
                with patch.object(wizard, "find_python", return_value=sys.executable), \
                        patch.object(wizard, "find_adb", return_value="/usr/bin/adb"), \
                        patch.object(wizard, "run_checked", side_effect=fake_run_checked), \
                        patch.object(wizard, "ensure_python_packages", side_effect=lambda py, *a, **kw: py) as pkg_mock, \
                        patch.object(wizard.subprocess, "run", side_effect=fake_subprocess_run), \
                        patch("builtins.input", side_effect=["n", "YES"]):
                    wizard.run_wizard(parser.parse_args(argv), bundle=fake_bundle)

                tool_cmds = [cmd for cmd in ran_cmds if any(expect_tool in str(x) for x in cmd)]
                self.assertEqual(len(tool_cmds), 1, ran_cmds)
                if case == "overlay":
                    self.assertIn("--ota-block-only", tool_cmds[0])
                    self.assertTrue(pkg_mock.called)
                else:
                    self.assertFalse(pkg_mock.called)
                    finish_cmds = [cmd for cmd in ran_cmds if any("finish_install.py" in str(x) for x in cmd)]
                    self.assertEqual(len(finish_cmds), 1, ran_cmds)
                    # Mode 2 boots writable RAM recovery, so finish_install.py MUST NOT receive --readonly
                    self.assertNotIn("--readonly", finish_cmds[0])

        # Verify Install-Echo.ps1 also omits --readonly on Mode 2 finish_install.py, handles needs_reboot,
        # and discloses /data/misc/adb/adb_keys ONLY in Mode 3 (never in Mode 2 OTA-only).
        ps1 = (ROOT / "tools" / "Install-Echo.ps1").read_text(encoding="utf-8")
        py_wiz = (ROOT / "tools" / "install_echo.py").read_text(encoding="utf-8")
        self.assertIn("status -eq 'needs_reboot'", ps1)
        # Only Mode 0 ($BackupOnly: run_echo_fastboot, build_echo_fastboot, backup_device, finish_install) should pass --readonly
        self.assertEqual(ps1.count("'--readonly'"), 4)
        self.assertIn("if ($BackupOnly) { $runnerArgs += @('--readonly') }", ps1)
        mode2_overlay_ps1 = ps1.split("if ($BootchainOnly -and $otaBlockMode -eq 'overlay') {", 1)[1].split("} elseif ($BootchainOnly) {", 1)[0]
        mode2_section = ps1.split("elseif ($BootchainOnly) {", 2)[-1].split("elseif ($RootAdb)", 1)[0]
        mode3_ps1 = ps1.split("} elseif ($RootAdb) {", 3)[-1].split("\n    } else {", 1)[0]
        self.assertNotIn("--readonly", mode2_section)
        self.assertNotIn("adb_keys", mode2_overlay_ps1)
        self.assertIn("adb_keys", mode3_ps1)

        mode2_overlay_py = py_wiz.split('if args.bootchain_only and ota_block_mode == "overlay":', 1)[1].split("elif args.bootchain_only:", 1)[0]
        mode3_py = py_wiz.split("elif args.root_adb:", 2)[-1].split("\n        else:", 1)[0]
        self.assertNotIn("adb_keys", mode2_overlay_py)
        self.assertIn("adb_keys", mode3_py)

    def test_ensure_keystone_runtime_setuptools_and_macos_homebrew_link(self):
        proc = lambda rc=0, out="", err="": wizard.subprocess.CompletedProcess([], rc, out, err)

        # Python 3.12+ missing distutils -> installs setuptools and succeeds.
        with patch.object(wizard.sys, "platform", "linux"), \
                patch.object(wizard.subprocess, "run", side_effect=[proc(1, err="No module named 'distutils'"), proc(0)]), \
                patch.object(wizard, "run_checked", return_value="") as checked:
            wizard._ensure_keystone_runtime("/fake/venv/bin/python")
        self.assertTrue(any("setuptools" in c.args[0] for c in checked.call_args_list))

        # Unrelated import error on macOS surfaces stderr without invoking Homebrew.
        with patch.object(wizard.sys, "platform", "darwin"), \
                patch.object(wizard.subprocess, "run", return_value=proc(1, err="SyntaxError: bad file")), \
                patch.object(wizard.shutil, "which") as which_mock:
            with self.assertRaisesRegex(RuntimeError, "SyntaxError: bad file"):
                wizard._ensure_keystone_runtime("/fake/venv/bin/python")
        which_mock.assert_not_called()

        # macOS: symlinks Homebrew libkeystone.dylib inside venv (and refuses to touch outside-venv paths).
        with tempfile.TemporaryDirectory() as td:
            brew_prefix = Path(td) / "opt" / "keystone"
            (brew_prefix / "lib").mkdir(parents=True)
            dylib = brew_prefix / "lib" / "libkeystone.dylib"
            dylib.write_bytes(b"arm64-dylib")
            venv_py = Path(td) / "venv" / "bin" / "python"
            pkg_dir = Path(td) / "venv" / "lib" / "site-packages" / "keystone"
            pkg_dir.mkdir(parents=True)
            target = pkg_dir / "libkeystone.dylib"
            target.write_bytes(b"x86_64-dylib")
            outside = Path(td) / "outside" / "keystone"
            outside.mkdir(parents=True)
            outside_target = outside / "libkeystone.dylib"
            outside_target.write_bytes(b"keep-me")
            linked = []

            def fake_symlink(self, dst):
                linked.append((self, dst))

            def fake_run(cmd, **kw):
                if cmd[:2] == ["brew", "--prefix"]:
                    return proc(0, out=f"{brew_prefix}\n")
                return proc(0 if linked else 1, err="ERROR: fail to load the dynamic library.")

            with patch.object(wizard.sys, "platform", "darwin"), \
                    patch.object(wizard.shutil, "which", return_value="/opt/homebrew/bin/brew"), \
                    patch.object(wizard.subprocess, "run", side_effect=fake_run), \
                    patch.object(Path, "symlink_to", fake_symlink):
                # Outside-venv package dir must never be unlinked.
                with patch.object(wizard, "run_checked", return_value=str(outside)):
                    with self.assertRaisesRegex(RuntimeError, "dynamic library"):
                        wizard._ensure_keystone_runtime(str(venv_py))
                self.assertTrue(outside_target.exists())
                # Inside-venv package dir unlinks old dylib and symlinks Homebrew dylib.
                with patch.object(wizard, "run_checked", return_value=str(pkg_dir)):
                    wizard._ensure_keystone_runtime(str(venv_py))
            self.assertEqual(linked, [(target.resolve(), dylib)])
            self.assertFalse(target.exists())

    def test_run_device_backup_runs_backup_and_device_report_for_all_modes(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "full"
            out_dir.mkdir()
            calls = []

            def fake_run(cmd, **kw):
                calls.append((cmd, kw))
                return SimpleNamespace(returncode=0)

            with patch.object(wizard.subprocess, "run", side_effect=fake_run):
                # Mode 1/2/3 pre-install full backup (readonly=False, no fastboot_diag)
                wizard.run_device_backup("/py", Path("/b"), "/adb", "SER", out_dir)
                # Mode 0 privacy backup (readonly=True, privacy=True, fastboot via stdin)
                wizard.run_device_backup(
                    "/py", Path("/b"), "/adb", "SER", out_dir,
                    fastboot_diag={"fastboot": {"product": "CRUMPET"}}, readonly=True, privacy=True,
                )
            self.assertEqual(len(calls), 4)
            # Full backup invokes backup_device.py (without --readonly/--privacy) then device_report.py
            self.assertIn("backup_device.py", str(calls[0][0][1]))
            self.assertNotIn("--readonly", calls[0][0])
            self.assertNotIn("--privacy", calls[0][0])
            self.assertIn("device_report.py", str(calls[1][0][1]))
            self.assertNotIn("--privacy", calls[1][0])
            self.assertNotIn("--fastboot-stdin", calls[1][0])
            # Mode 0 privacy invokes backup_device.py (--readonly --privacy) then device_report.py (--privacy --fastboot-stdin)
            self.assertIn("--readonly", calls[2][0])
            self.assertIn("--privacy", calls[2][0])
            self.assertIn("--privacy", calls[3][0])
            self.assertIn("--fastboot-stdin", calls[3][0])
            self.assertIn("CRUMPET", calls[3][1]["input"])
            self.assertFalse((out_dir / "fastboot-getvar-raw.json").exists())

            # Mode 0 full backup (non-private) writes fastboot-getvar-raw.json and passes --fastboot-json
            calls.clear()
            with patch.object(wizard.subprocess, "run", side_effect=fake_run):
                wizard.run_device_backup(
                    "/py", Path("/b"), "/adb", "SER", out_dir,
                    fastboot_diag={"fastboot": {"product": "CRUMPET"}}, readonly=True, privacy=False,
                )
            self.assertTrue((out_dir / "fastboot-getvar-raw.json").is_file())
            self.assertIn("--fastboot-json", calls[1][0])

            # Backup or report failure raises RuntimeError instead of continuing silently
            with patch.object(wizard.subprocess, "run", return_value=SimpleNamespace(returncode=1)):
                with self.assertRaisesRegex(RuntimeError, "full partition backup failed"):
                    wizard.run_device_backup("/py", Path("/b"), "/adb", "SER", out_dir)
            with patch.object(
                wizard.subprocess, "run",
                side_effect=[SimpleNamespace(returncode=0), SimpleNamespace(returncode=1)],
            ):
                with self.assertRaisesRegex(RuntimeError, "device-report.txt"):
                    wizard.run_device_backup("/py", Path("/b"), "/adb", "SER", out_dir)

    def test_check_fastboot_interface_surfaces_macos_backend_error(self):
        import contextlib
        import io
        from types import SimpleNamespace

        with patch.object(wizard.sys, "platform", "darwin"):
            # Exit 0 -> found
            with patch.object(wizard.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
                self.assertTrue(wizard.check_fastboot_interface("/py"))
            # Exit 3 -> device not present (not backend error)
            buf3 = io.StringIO()
            with patch.object(wizard.subprocess, "run", return_value=SimpleNamespace(returncode=3, stdout="", stderr="")), \
                    contextlib.redirect_stdout(buf3):
                self.assertFalse(wizard.check_fastboot_interface("/py"))
            self.assertIn("Cannot see the Crumpet Fastboot USB device", buf3.getvalue())
            # Exit 1 (unhandled Python error, e.g. ImportError) -> surfaced, NOT mistaken for missing device or missing libusb
            buf1 = io.StringIO()
            with patch.object(
                wizard.subprocess, "run",
                return_value=SimpleNamespace(returncode=1, stdout="", stderr="ModuleNotFoundError: No module named 'lk_fastboot'"),
            ), contextlib.redirect_stdout(buf1):
                self.assertFalse(wizard.check_fastboot_interface("/py"))
            self.assertIn("Fastboot USB probe failed: ModuleNotFoundError", buf1.getvalue())
            self.assertNotIn("brew install libusb", buf1.getvalue())
            # Exit 2 -> backend error is surfaced with macOS Homebrew hint
            buf2 = io.StringIO()
            with patch.object(
                wizard.subprocess, "run",
                return_value=SimpleNamespace(returncode=2, stdout="", stderr="No libusb backend available"),
            ), contextlib.redirect_stdout(buf2):
                self.assertFalse(wizard.check_fastboot_interface("/py"))
            self.assertIn("Fastboot USB probe failed: No libusb backend available", buf2.getvalue())
            self.assertIn("brew install libusb", buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
