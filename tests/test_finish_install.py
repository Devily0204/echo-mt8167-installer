"""Offline unit tests for recovery shutdown and poweroff disconnect handling."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))

import finish_install  # noqa: E402


def _make_fake_capture(*, readonly: bool = False, still_listed: bool = False):
    calls: list[tuple[str, ...]] = []

    def fake_capture(adb, *parts):
        calls.append(parts)
        cmd = parts[-1]
        if parts == ("get-state",):
            return b"recovery"
        if cmd == "getprop ro.product.device":
            return b"crumpet"
        if cmd == "getprop ro.echo.recovery":
            return b"mini-1"
        if cmd == "getprop ro.echo.readonly":
            return b"1" if readonly else b"0"
        if cmd == "id -u":
            return b"0"
        if cmd == "cat /proc/mounts":
            return b"rootfs / rootfs rw 0 0\n"
        if cmd == "devices":
            if still_listed:
                return b"List of devices attached\n0123456789ABCDEF\trecovery\n"
            return b"List of devices attached\n"
        return b""

    return fake_capture, calls


class FinishInstallTests(unittest.TestCase):
    def test_poweroff_accepts_adb_exit_255_and_timeout_when_device_disconnects(self):
        for scenario in ("rc0", "rc255", "timeout"):
            with self.subTest(scenario=scenario):
                fake_cap, _calls = _make_fake_capture()

                def fake_run(cmd, **_kw):
                    if cmd[-1] == "poweroff -f || reboot -p":
                        if scenario == "timeout":
                            raise subprocess.TimeoutExpired(cmd, 15)
                        rc = 0 if scenario == "rc0" else 255
                        return SimpleNamespace(returncode=rc, stderr=b"")
                    if cmd[-1] == "get-state":
                        return SimpleNamespace(returncode=1, stderr=b"error: device not found")
                    raise AssertionError(cmd)

                with patch.object(finish_install, "capture", side_effect=fake_cap), \
                        patch.object(finish_install.subprocess, "run", side_effect=fake_run), \
                        patch.object(finish_install.time, "sleep"):
                    finish_install.finish(["adb", "-s", "0123456789ABCDEF"])

    def test_poweroff_fails_when_command_errors_and_device_stays_online(self):
        fake_cap, _calls = _make_fake_capture(still_listed=True)

        def fake_run(cmd, **_kw):
            if cmd[-1] == "poweroff -f || reboot -p":
                return SimpleNamespace(returncode=127, stderr=b"poweroff: not found")
            if cmd[-1] == "get-state":
                return SimpleNamespace(returncode=0, stderr=b"")
            raise AssertionError(cmd)

        clock = [0.0]

        def fake_monotonic():
            val = clock[0]
            clock[0] += 2.0
            return val

        with patch.object(finish_install, "capture", side_effect=fake_cap), \
                patch.object(finish_install.subprocess, "run", side_effect=fake_run), \
                patch.object(finish_install.time, "monotonic", side_effect=fake_monotonic), \
                patch.object(finish_install.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, r"exited with status 127.*poweroff: not found"):
                finish_install.finish(["adb", "-s", "0123456789ABCDEF"])

    def test_poweroff_fails_if_device_still_responds_after_rc_255(self):
        fake_cap, _calls = _make_fake_capture(still_listed=True)

        def fake_run(cmd, **_kw):
            if cmd[-1] == "poweroff -f || reboot -p":
                return SimpleNamespace(returncode=255, stderr=b"")
            if cmd[-1] == "get-state":
                return SimpleNamespace(returncode=0, stderr=b"")
            raise AssertionError(cmd)

        clock = [0.0]

        def fake_monotonic():
            val = clock[0]
            clock[0] += 25.0
            return val

        with patch.object(finish_install, "capture", side_effect=fake_cap), \
                patch.object(finish_install.subprocess, "run", side_effect=fake_run), \
                patch.object(finish_install.time, "monotonic", side_effect=fake_monotonic), \
                patch.object(finish_install.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, r"RAM recovery still responds"):
                finish_install.finish(["adb", "-s", "0123456789ABCDEF"])


if __name__ == "__main__":
    unittest.main()
