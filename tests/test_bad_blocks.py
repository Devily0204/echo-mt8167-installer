"""Offline NAND regressions. Only the recovery transport sees simulated flash."""
import hashlib
import io
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(os.environ.get("ECHO_REPO_ROOT", Path(__file__).resolve().parents[1]))
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]

import backup_device as backup
import build_bootchain as builder
import device_data
import device_report
import doebrite_bootchain
import donor_ota
import firmware_profile as fw
import install_bootchain as boot
import patch_fireos_root_adb as root_adb
import slot_loader
import test_bootchain as stock
import test_device_report as fixtures
import test_older_lk_support as lk
from firmware_profile import BLOCK
from install_bootchain import sha
from install_transaction import Transaction

ERASED = b"\xff" * BLOCK
BOOT0 = "brhgptpl_0"
INDEX = {0: BOOT0, 1: "idme_nand", 2: "persist", 3: "userdata", 9: "misc",
         10: "lk_a", 11: "lk_b", 12: "tee1", 13: "boot_a", 14: "tee2", 15: "boot_b"}
DEVICES = {f"/dev/mtd/mtd{i}": name for i, name in INDEX.items()}
BOOT_B = "/dev/mtd/mtd15"
SERIAL = lk.TEST_SERIAL


class Maps(unittest.TestCase):
    def test_parse_normalizes_and_rejects_inconsistent_maps(self):
        parse = backup.parse_badblocks_output
        self.assertEqual(parse("blocks=20 bad=2 offsets=0x100000,0x80000\n"),
                         dict(blocks=20, bad=2, offsets=[2 * BLOCK, 4 * BLOCK]))
        self.assertEqual(parse("blocks=8 bad=0 offsets=none"), dict(blocks=8, bad=0, offsets=[]))
        for text in ("", "blocks=0 bad=0 offsets=none", "blocks=8 bad=1 offsets=none",
                     "blocks=8 bad=2 offsets=0x40000,0x40000", "blocks=8 bad=1 offsets=0x1000",
                     "blocks=8 bad=1 offsets=0x200000", "blocks=8 bad=1 offsets=-0x40000"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse(text)

    def test_scan_and_rescan_pin_geometry_and_positions_even_when_counts_match(self):
        shell = Mock(return_value=b"blocks=4 bad=1 offsets=0x40000")
        args = shell, "/tmp/mtd", BOOT_B, 4 * BLOCK
        bb, good = backup.scan_partition_bad_blocks(*args, "boot_b", min_good=3)
        shell.assert_called_once_with("/tmp/mtd badblocks " + BOOT_B)
        self.assertEqual(good, [0, 2 * BLOCK, 3 * BLOCK])
        backup.assert_live_bad_blocks(*args, bb["offsets"], "boot_b")
        for blocks, off in ((4, 0), (5, BLOCK)):
            shell.return_value = f"blocks={blocks} bad=1 offsets={off}"
            with self.assertRaisesRegex(ValueError, "map changed for boot_b"):
                backup.assert_live_bad_blocks(*args, bb["offsets"], "boot_b")
        with self.assertRaisesRegex(ValueError, "Unexpected NAND block count"):
            backup.scan_partition_bad_blocks(*args, "boot_b")

    def test_strip_and_wipe_preserve_physical_layout(self):
        bad = [0, 4, 10]
        logical = backup.strip_bad_blocks(b"XXaaXXbbccXX", bad, 2)
        self.assertEqual(logical, b"aabbcc")
        self.assertEqual(backup.good_block_offsets(12, bad, 2), [2, 6, 8])
        wiped = backup.reinsert_wiped_bad_blocks(logical, 12, bad, 2)
        self.assertEqual(wiped, b"\xff\xffaa\xff\xffbbcc\xff\xff")
        with self.assertRaisesRegex(ValueError, "Logical length"):
            backup.reinsert_wiped_bad_blocks(logical[:-1], 12, bad, 2)


class Recovery(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.enter = stack.enter_context
        self.tmp = Path(self.enter(tempfile.TemporaryDirectory()))
        self.enter(redirect_stdout(io.StringIO()))
        self.enter(patch.object(subprocess, "run", self.transport))
        idme = fixtures._make_idme_partition([("serial", SERIAL.encode())])
        self.images = dict(persist=ERASED, userdata=ERASED, idme_nand=idme)
        self.bad, self.sysfs, self.remote = {}, {}, {}  # None denotes an unavailable scan or count.
        self.scans, self.writes, self.logical_reads = [], [], []
        self.board, self.active = "crumpet", "a"

    def size(self, name):
        return len(self.images[name]) if name in self.images else fw.REQUIRED_PARTITIONS[name][1]

    def shift(self, name, *blocks):
        self.bad[name] = [i * BLOCK for i in sorted(blocks)]
        for off in self.bad[name]:
            data = self.images[name]
            self.images[name] = data[:off] + b"\xee" * BLOCK + data[off:-BLOCK]

    def transport(self, cmd, stdout=None, **kwargs):
        self.assertEqual(cmd[:3], ["offline", "-s", "test"])
        if cmd[3] == "push":
            self.remote[cmd[5]] = Path(cmd[4]).read_bytes()
            return subprocess.CompletedProcess(cmd, 0)
        line = " ".join(cmd[4:]).removeprefix("-T ") if len(cmd) > 4 else cmd[3]
        data = self.command(line)
        data = data.encode() if isinstance(data, str) else data
        if stdout is not None:
            stdout.write(data)
        return subprocess.CompletedProcess(cmd, 0, stdout=data)

    def command(self, line):
        replies = {"get-state": "recovery", "getprop ro.product.device": self.board,
                   "getprop ro.echo.recovery": "1", "id -u": "0", "cat /proc/mounts": "rootfs / rootfs rw 0 0",
                   "uname -a": "Linux", "getprop": "", "dmesg": "", "sync": "",
                   "command -v sha256sum; sync": "", "/sbin/crumpet-active-slot.sh": self.active,
                   "cat /proc/meminfo": "MemAvailable: 100000 kB"}
        if line in replies:
            return replies[line]
        if line == "cat /proc/mtd":
            return "dev: size erasesize name\n" + "".join(
                f'mtd{i}: {self.size(name):08x} 00040000 "{name}"\n' for i, name in INDEX.items())
        if line.startswith("for n in size erasesize"):
            name = INDEX[int(line.split("/sys/class/mtd/mtd")[1].split("/")[0])]
            count = self.sysfs.get(name, len(self.bad.get(name) or []))
            return "" if count is None else f"bad_blocks={count}\n"
        if line.startswith(("if mkdir ", "if [ -f ", "mkdir -p ", "chmod ", "rm -rf ")):
            return ""
        if line.startswith("rm -f "):
            self.remote.pop(line.split()[-1], None)
            return ""
        if line.startswith(("sh -c ", "dd if=")):
            dd = shlex.split(line)[2] if line.startswith("sh -c ") else line
            opts = dict(arg.split("=", 1) for arg in dd.split() if "=" in arg)
            data = self.images[DEVICES[opts["if"]]][:int(opts["bs"]) * int(opts["count"])]
            return sha(data) if line.endswith("| sha256sum") else data
        command, *args = line.split()
        if command in ("cat", "sha256sum"):
            path, = args
            data = self.images[DEVICES[path]] if path in DEVICES else self.remote[path]
            return data if command == "cat" else sha(data)
        return self.mtd(command, *args)

    def mtd(self, helper, op, dev, *args):
        self.assertIn(Path(helper).name, {"crumpet-mtd", "crumpet-bootchain", "crumpet-rollback-mtd"})
        name = DEVICES[dev]
        size, bad = self.size(name), self.bad.get(name, [])
        if op == "badblocks":
            self.scans.append(name)
            if bad is None:
                raise subprocess.CalledProcessError(1, op, stderr=b"scan failed")
            offsets = ",".join(map(hex, bad)) or "none"
            return f"blocks={size // BLOCK} bad={len(bad)} offsets={offsets}\n"
        if op == "info":
            return f"size={size} erasesize={BLOCK} writesize=4096"
        if op == "bcb-select":
            self.assertEqual(name, "misc")
            self.active, = args
            return ""
        if op == "read-logical":
            self.logical_reads.append(name)
            self.remote[args[1]] = self.logical(name)[:int(args[0])]
            return ""
        offset = int(args[0])
        self.assertIn(offset, range(0, size, BLOCK))
        length = BLOCK if op == "write" else int(args[1])
        self.assertLessEqual(offset + length, size)
        self.assertTrue(set(bad).isdisjoint(range(offset, offset + length, BLOCK)))
        if op == "read":
            self.remote[args[2]] = self.images[name][offset:offset + length]
        elif op == "write":
            data = self.remote[args[1]]
            self.assertEqual(len(data), BLOCK)
            self.writes.append((name, offset))
            old = self.images[name]
            self.images[name] = old[:offset] + data + old[offset + BLOCK:]
        else:
            self.assertEqual(op, "check")
        return ""

    def logical(self, name):
        data = self.images[name]
        return b"".join(data[i:i + BLOCK] for i in range(0, len(data), BLOCK) if i not in self.bad[name])

    def stock_images(self):
        boot0, tee1, tee2 = stock.make_synthetic_boot0(), stock.make_synthetic_tee1(), stock.make_synthetic_tee2()
        self.enter(patch.dict(fw.STOCK_REF, stock.synthetic_stock_ref(boot0, tee1, tee2)))
        self.enter(patch.dict(fw.DERIVED, stock.synthetic_derived(boot0)))
        old, new, profiles = lk._synth_lk_fixture()
        self.enter(lk._patch_synth_profiles(profiles))
        self.images.update(brhgptpl_0=boot0, tee1=tee1, tee2=tee2, lk_a=new, lk_b=old)


class Bootchain(Recovery):
    def setUp(self):
        super().setUp()
        self.stock_images()
        self.donor = stock.make_synthetic_donor()
        atf = b"A" * fw.DONOR_OTA["atf_size"]
        # Pin the real bootstrap and carrier built with the synthetic donor.
        self.enter(patch.dict(fw.DERIVED, {
            "block4_bootstrap.bin": "0c88a5c119001b7b01bc688d166fab1fbb24a3ca248413b0095eb1143f7e50c4",
            "tee1_block0.bin": "b3ec1b7e1094ca9f1d559f023b6af194df21f75387ddbd67a5674a6394f8d29f",
        }))
        self.enter(patch.multiple(fw, DONOR_SHA=sha(self.donor), DONOR_ATF_SHA=sha(atf)))
        self.enter(patch.object(donor_ota, "load_donor_pair", return_value=(self.donor, atf)))
        self.remote[boot.BACKEND] = b"helper"
        (self.tmp / "recovery-tools.json").write_text(json.dumps({"crumpet-bootchain_sha256": sha(b"helper")}))
        self.enter(patch.object(boot, "ROOT", self.tmp))
        self.data = dict(serial=SERIAL, idme=self.images["idme_nand"], devinfo=b"D", meid=device_data.DUMMY_MEID,
                         board_compatible=b"amzn,crumpet-pvt", preloader_atags=lk._prepared_atags())
        self.enter(patch.multiple(device_data, collect=Mock(), load_device_data=Mock(return_value=self.data)))
        dtb = lk._sd_card_fdt()
        self.enter(patch.multiple(builder, DONOR_SHA=sha(self.donor), load_stock_dtb=Mock(),
                                  firmware_dtb=Mock(return_value=(dtb, boot._find_fdt_initrd_end_offset(dtb)))))

    def install(self, folder, *, button=False, execute=False):
        work = self.tmp / folder
        boot.install(SimpleNamespace(adb="offline", serial="test", work=work, ensure=True,
                                     button_fastboot=button, execute=execute, yes=execute))
        return json.loads((work / "install-plan.json").read_text())

    def test_shifted_stage_is_built_written_verified_and_idempotent(self):
        self.shift("tee1", 1)
        self.shift("tee2", 2, 4)
        self.bad["misc"] = [0]
        original = self.logical("tee1")
        plan = self.install("first", execute=True)
        self.assertEqual(plan["bad_blocks"], self.bad)
        self.assertEqual(self.writes, [("tee1", n * BLOCK) for n in (12, 5, 4, 3, 2, 0)] + [(BOOT0, 0)])
        self.assertEqual((self.tmp / "first/original-tee1.bin").read_bytes(), original)
        self.assertEqual(struct.unpack_from("<I", self.images["tee1"], 5 * BLOCK + 0x10C38)[0], 0x1100000)
        manifest = plan["firmware"]
        self.assertEqual(manifest["stage_physical_offset"], "0x1100000")
        self.assertEqual((manifest["tee2_bytes"], manifest["tee2_runtime_read_bytes"]), (0x500000, 0x280000))
        stage = self.images["tee1"][12 * BLOCK:13 * BLOCK]
        self.assertIn(struct.pack("<I", fw.ISBAD), stage[:0x1800])
        self.assertEqual((len(stage), sha(stage)), (BLOCK, manifest["block11_sha256"]))
        self.writes.clear()
        repeat = self.install("repeat", execute=True)
        self.assertEqual(repeat["bootchain_state"], "already-installed")
        self.assertEqual(repeat["bad_blocks"], self.bad)
        self.assertEqual(self.writes, [])

    def test_preflight_guards_before_any_write(self):
        for name, count, reason in ((BOOT0, 1, "has a NAND bad block"), ("misc", 7, "only 1 good"),
                                    ("tee1", 9, "only 11 good"), ("tee2", 11, "only 9 good"),
                                    ("boot_a", 61, "only 0 good"), ("boot_b", 61, "only 0 good")):
            with self.subTest(name=name), patch.dict(self.bad, {name: list(range(0, count * BLOCK, BLOCK))}):
                with self.assertRaisesRegex(ValueError, name + " .*" + reason):
                    self.install(name, execute=True)
                self.assertEqual(self.writes, [])
        for offset in (0x1080000, 0x1300000, 0x10C1000):
            with self.assertRaisesRegex(ValueError, "stage physical offset"):
                builder.build(stage_offset=offset)

    def test_button_reads_shifted_lk_lazily_and_reloads_r7_before_magic_check(self):
        self.shift("lk_a", 0)
        self.bad["lk_b"] = None
        plan = self.install("button", button=True)
        self.assertEqual(plan["firmware"]["lk_offset"], "0x100000")
        self.assertNotIn("lk_b", self.scans)
        self.assertEqual((self.tmp / "button/original-lk_a.bin").read_bytes(), self.logical("lk_a"))
        stage = (self.tmp / "button/firmware/tee1_block11_firmware.bin").read_bytes()
        words = struct.unpack_from("<1536I", stage)
        # ARM PC-relative literal loads use PC = address of instruction + 8.
        def literal(i, reg):
            self.assertEqual(words[i] & 0xFFFFF000, 0xE59F0000 | reg << 12)
            return struct.unpack_from("<I", stage, i * 4 + 8 + (words[i] & 0xFFF))[0]

        matches = [i for i in range(2, len(words) - 2)
                   if words[i] == 0xE5970000 and words[i + 2] == 0xE1500001 and literal(i + 1, 1) == 0x58881688]
        i, = matches
        self.assertEqual(words[i - 2] >> 24, 0xEB)  # bl read_blocks_skip_bad
        self.assertEqual(literal(i - 1, 7), slot_loader.BOOT_IMAGE)

    def test_upgrade_probe_never_overwrites_lk_a_candidate(self):
        self.install("original", execute=True)
        for folder, bad in (("readable", []), ("failed", None)):
            with self.subTest(probe=folder):
                self.bad["lk_b"] = bad
                self.scans.clear()
                plan = self.install(folder, button=True)
                self.assertIn("lk_b", self.scans)
                self.assertEqual(plan["bootchain_state"], "upgrade-installed")
                self.assertEqual(plan["firmware"]["lk_offset"], "0x100000")
                saved = self.tmp / folder / "firmware/tee1_firmware_candidate.bin"
                self.assertEqual(sha(saved.read_bytes()), plan["firmware"]["full_tee1_sha256"])
                self.assertFalse((saved.parents[1] / "firmware-alt").exists())

    def test_lk_scan_failure_falls_back_then_fails_closed(self):
        self.bad["lk_a"] = None
        self.assertEqual(self.install("fallback", button=True)["firmware"]["lk_offset"], "0x280000")
        self.bad["lk_b"] = None
        self.scans.clear()
        self.install("no-button", button=False)
        self.assertTrue({"lk_a", "lk_b"}.isdisjoint(self.scans))
        with self.assertRaisesRegex(RuntimeError, "failed to read LK partition"):
            self.install("neither", button=True, execute=True)
        self.assertEqual(self.writes, [])

    def test_prior_patch_requires_exact_stage_pointer_digest_and_serial(self):
        self.install("current", execute=True)
        current, preloader = self.images["tee1"], self.images[BOOT0]
        profile = fw.get_stock_profiles()[0]
        oem = boot.extract_oem_code(preloader, current, allow_patched=True, profile=profile)
        cfg = builder.inputs(self.data, donor_preloader=self.donor, oem_code=oem)
        legacy = slot_loader.build(firmware=cfg, uart=True, legacy_linear=True)
        self.assertNotEqual(legacy, current[11 * BLOCK:12 * BLOCK])

        def with_stage(stage):
            image = bytearray(current)
            image[11 * BLOCK:12 * BLOCK] = stage
            image[4 * BLOCK + 0x11000:4 * BLOCK + 0x11020] = hashlib.sha256(stage).digest()
            return bytes(image)

        def qualifies(image, serial=SERIAL):
            return boot.is_prior_patched_bootchain(preloader, image, preloader, current, serial, profile,
                                                    donor=self.donor)

        old = with_stage(legacy)
        for image in (old, current):
            self.assertTrue(boot.has_leftover_patched_tee1_block11(image, expected_serial=SERIAL, donor=self.donor))
            self.assertTrue(qualifies(image))
        self.assertFalse(qualifies(old, "OTHER"))
        wrong = bytearray(old)
        struct.pack_into("<I", wrong, 4 * BLOCK + 0x10C38, 0x1100000)
        self.assertFalse(qualifies(bytes(wrong)))
        for offset in (0, 4 * BLOCK + 0x10808, 4 * BLOCK + 0x11000):
            changed = bytearray(old)
            changed[offset] ^= 1
            self.assertFalse(qualifies(bytes(changed)), hex(offset))
        changed = bytearray(legacy)
        changed[0x20] ^= 1
        self.assertFalse(qualifies(with_stage(changed)))
        mutated = slot_loader.build(firmware=dict(cfg, dtb=cfg["dtb"].replace(b"root=", b"noop=")),
                                    uart=True, legacy_linear=True)
        self.assertFalse(qualifies(with_stage(mutated)))

    def test_stock_after_ota_pins_dtb_even_when_stage_rebuilds(self):
        self.install("stock")
        stage = (self.tmp / "stock/firmware/tee1_block11_firmware.bin").read_bytes()
        tee = self.images["tee1"]
        self.images["tee1"] = tee[:11 * BLOCK] + stage + tee[12 * BLOCK:]
        self.assertEqual(self.install("leftover")["bootchain_state"], "stock-after-ota")
        self.images["tee1"] = self.images["tee1"].replace(b"root=", b"noop=")
        with self.assertRaisesRegex(ValueError, "leftover TEE1 block 11 DTB or ATAG"):
            self.install("changed", execute=True)
        self.assertEqual(self.writes, [])


class Backups(Recovery):
    def setUp(self):
        super().setUp()
        self.images = dict.fromkeys(INDEX.values(), ERASED) | self.images
        self.remote["/sys/firmware/fdt"] = fixtures._make_synthetic_fdt({"/": {"compatible": b"amzn,crumpet-pvt\0"}})
        self.clean = fixtures._make_android_boot({"init.rc": b"on boot\n"})
        self.secret = fixtures._make_android_boot({"root-adb/host-adb.pub": b"ssh-rsa SECRET\n"})
        self.images["boot_a"] = self.secret.ljust(BLOCK, b"\0") + self.clean.ljust(BLOCK, b"\0")
        self.images["misc"] = b"X" * BLOCK + b"M" * BLOCK
        self.bad.update(boot_a=[0], misc=[0])

    def save(self, folder, privacy=True):
        self.out = self.tmp / folder
        backup.backup(SimpleNamespace(adb="offline", serial="test", output=self.out, privacy=privacy))
        manifest = json.loads((self.out / "manifest.json").read_text())
        self.assertEqual(manifest["state"], "complete")
        self.excluded = manifest["excluded_partitions"]
        return {p["name"]: p for p in manifest["partitions"]}

    def report(self):
        report = device_report.build_report(self.out, fastboot_data={"fastboot": {"product": "CRUMPET"}})
        self.text = (self.out / "device-report.txt").read_text(encoding="utf-8")
        return report

    def test_privacy_wipes_boot_and_misc_in_place_and_hashes_published_bytes(self):
        entries = self.save("wiped")
        for name in ("boot_a", "misc"):
            item = entries[name]
            expected = ERASED + self.images[name][BLOCK:]
            published = (self.out / item["file"]).read_bytes()
            self.assertEqual(published, expected)
            self.assertTrue(item["bad_blocks_wiped"])
            self.assertEqual(item["size"], len(expected))
            self.assertEqual(item["sha256"], sha(expected))
            self.assertEqual(device_report._strip_known_bad_blocks(published, item), expected[BLOCK:])

    def test_privacy_excludes_boot_and_misc_without_a_trustworthy_map(self):
        names = ("boot_a", "misc")
        for mode, offsets, sysfs in (("failed", None, 1), ("unknown", None, None), ("conflict", [], 1)):
            with self.subTest(mode=mode):
                self.bad, self.sysfs = dict.fromkeys(names, offsets), dict.fromkeys(names, sysfs)
                self.assert_excluded(mode, names)

    def assert_excluded(self, folder, names):
        entries = self.save(folder)
        for name in names:
            self.assertIn(name, self.excluded)
            self.assertNotIn(name, entries)
            self.assertFalse(list(self.out.glob(f"mtd*-{name}*.bin")))

    def test_stripping_a_bad_header_must_not_publish_the_compressed_ramdisk(self):
        self.images["boot_a"] = b"ANDROID!".ljust(BLOCK, b"\0") + self.secret[2048:].ljust(BLOCK, b"\0")
        self.assert_excluded("lost-header", ["boot_a"])

    def test_full_backup_preserves_conflict_in_manifest_and_report(self):
        self.sysfs["boot_a"] = 0
        self.bad["misc"] = []
        item = self.save("full", privacy=False)["boot_a"]
        self.assertTrue(item["bad_blocks_conflict"])
        self.assertEqual((item["helper_bad_blocks"], item["sysfs_bad_blocks"]), (1, 0))
        self.assertNotIn("bad_blocks", item)
        self.assertEqual((self.out / item["file"]).read_bytes(), self.images["boot_a"])
        parts = self.report()["backup"]["partitions"]
        self.assertTrue(any(p.get("bad_blocks_conflict") for p in parts if p["name"] == "boot_a"))
        self.assertIn("CONFLICT (helper=1, sysfs=0)", self.text)
        self.assertNotIn("none detected", self.text)

    def test_clean_sysfs_allows_legacy_helper_without_maps(self):
        self.bad = {"boot_a": None}  # sysfs reports zero by default
        self.assertEqual(self.save("legacy", privacy=False)["boot_a"]["bad_block_offsets"], [])
        self.report()
        self.assertIn("NAND bad blocks: none detected", self.text)

    def test_report_recognizes_shifted_tee_and_lk_and_names_physical_blocks(self):
        self.stock_images()
        expected = sha(self.images["tee1"][BLOCK:2 * BLOCK])
        self.shift("tee1", 1)
        self.shift("tee2", 2, 4)
        self.shift("lk_a", 0)
        self.save("full", privacy=False)
        report = self.report()
        self.assertEqual(report["unknown_firmware"], [])
        self.assertEqual(report["lk"]["lk_a"]["partition_sha256"], sha(self.logical("lk_a")))
        self.assertEqual(report["tee"]["tee1"]["block_sha256"]["block1"], expected)
        for line in ("NAND bad blocks:", "misc (mtd9): 1 bad block(s) (blocks: 0; offsets: 0x0)",
                     "tee1 (mtd12): 1 bad block(s) (blocks: 1; offsets: 0x40000)",
                     "tee2 (mtd14): 2 bad block(s) (blocks: 2, 4; offsets: 0x80000, 0x100000)"):
            self.assertIn(line, self.text)

    def test_report_rejects_truncation_even_when_the_qualified_body_fits(self):
        self.stock_images()
        # With one bad block the logical length is 19 blocks. A 19-block *dump* is still short.
        for blocks, offset in ((10, 2 * BLOCK), (19, 0)):
            with self.subTest(blocks=blocks):
                self.bad["tee2"] = [offset]
                entries = self.save(str(blocks), privacy=False)
                for name, count in (("lk_a", 1), ("tee2", blocks)):
                    (self.out / entries[name]["file"]).write_bytes(self.images[name][:count * BLOCK])
                self.assertEqual({e["component"] for e in self.report()["unknown_firmware"]}, {"lk_a", "tee2"})

    def test_stale_ramdisk_in_tail_or_page_padding_is_wiped(self):
        kernel, _, ramdisk, _, _, _, _, page = struct.unpack_from("<8I", self.clean, 8)
        rd_off = page + ((kernel + page - 1) // page) * page
        end = rd_off + ramdisk
        marker = b"\x1f\x8b\x08\x00STALE_KEY_IN_PAD"
        kern_pad = self.clean[:page + kernel] + marker + self.clean[page + kernel + len(marker):]
        rd_pad = self.clean[:end] + marker + self.clean[end + len(marker):]
        tail = (self.clean.ljust(BLOCK // 2, b"\0") + self.secret).ljust(BLOCK, b"\0")
        for image, tail_fill in ((kern_pad, b"\0"), (rd_pad, b"\xff"), (tail, b"\xff")):
            sanitized, ok, modified = device_report.sanitize_boot_image_bytes(image, set(), require_recognized=True)
            self.assertTrue(ok and modified and sanitized.startswith(backup.SANBOOT_MAGIC))
            self.assertEqual(sanitized[page + kernel:rd_off], bytes(rd_off - (page + kernel)))
            self.assertEqual(sanitized[end:], tail_fill * (len(image) - end))
        _, ok, _ = device_report.sanitize_boot_image_bytes(b"GARBAGE" + self.secret, set(), require_recognized=True)
        self.assertFalse(ok)


class RestoreGuards(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.image = Path(folder.name) / "renamed.bin"
        self.cases = [ERASED * 2 + magic + bytes(BLOCK) for magic in (b"SANBOOT!", b"SANIDME!", b"SANTEE1!")]
        self.cases.append(backup.PRIVACY_SANITIZED_MARKER.rjust(BLOCK, b"\0") + ERASED * 2)

    def test_host_detects_shifted_markers_after_rename(self):
        for data in self.cases:
            self.image.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "sanitized privacy backup"):
                backup.assert_restorable_backup(self.image)

    def test_recovery_detects_shifted_markers_before_raw_flash(self):
        shell = shutil.which("sh")
        if not shell and os.name == "nt" and shutil.which("git"):
            shell = shutil.which("sh", path=str(Path(shutil.which("git")).parents[1] / "bin"))
        if not shell:
            self.skipTest("recovery marker test needs a POSIX shell")
        script = (ROOT / "recovery/initramfs/sbin/crumpet-flash.sh").read_text()
        for data in self.cases:
            self.image.write_bytes(data)
            # Even without the marker guard, an invalid target cannot reach device commands.
            result = subprocess.run([shell, "-s", "--", "invalid", self.image.name, "--raw"], input=script,
                                    cwd=self.image.parent, text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("sanitized privacy backup", result.stderr)


class Rollback(Recovery):
    def setUp(self):
        super().setUp()
        self.tx = Transaction(SimpleNamespace(adb="offline", serial="test", work=self.tmp / "tx",
                                              images=self.tmp, expect_active_slot="a"))
        self.tx.remote = "/tmp/tx"
        self.sess = root_adb._RecoverySession("offline", "test")

    def snapshot(self):
        (self.tmp / "boot.img").write_bytes(b"B" * (4 * BLOCK))
        self.images.update(brhgptpl_0=bytes(BLOCK), tee1=stock.make_synthetic_tee1(), boot_b=b"B" * root_adb.BOOT_MAX_SIZE)
        self.shift("boot_b", 1)
        self.remote["/dev/ubi1_1"] = bytes(4096)
        geometry = dict(size=4096, volume_type="dynamic", reserved_ebs=1, usable_eb_size=253952)
        self.enter(patch.multiple(self.tx, volume=Mock(return_value=("/dev/ubi1_1", geometry)), helpers=Mock()))
        self.tx.snapshot()
        return next(e for e in self.tx.report["entries"] if e["name"] == "boot_b")

    def test_doebrite_needs_full_wrapped_capacity_before_copying(self):
        self.board = "doebrite"
        with patch.object(doebrite_bootchain, "classify_boot_slot_safety", return_value="independent"):
            with self.assertRaisesRegex(ValueError, "need 15990784 bytes for doebrite boot image"):
                self.snapshot()
        self.assertEqual((self.logical_reads, self.writes), ([], []))

    def test_independent_logical_reads_and_atomic_publication(self):
        dest = self.tmp / "part.bin"
        args = self.sess.adb, self.sess.shell, "/sbin/crumpet-mtd", BOOT_B, 2 * BLOCK, [BLOCK], dest, "/tmp/part"
        a, b = b"A" * BLOCK, b"B" * BLOCK
        with patch.object(self, "logical", side_effect=[a[:-1], a, b, b, b]) as read:
            for reason in ("Short logical", "Independent logical NAND read differs"):
                with self.assertRaisesRegex(ValueError, reason):
                    backup.copy_partition_logical(*args)
                self.assertEqual(list(self.tmp.glob("part*")), [])
                self.assertEqual(self.remote, {})
            self.assertEqual(read.call_count, 3)
            self.assertEqual(backup.copy_partition_logical(*args), sha(b))
            self.assertEqual(read.call_count, 5)
            self.assertEqual(dest.read_bytes(), b)
            self.assertEqual(self.remote, {})

    def test_journal_requires_canonical_offsets_and_exact_good_size(self):
        item = self.snapshot()
        self.assertEqual((item["bad_block_offsets"], item["good_size"]), ([BLOCK], 60 * BLOCK))
        for bad in ([2 * BLOCK, BLOCK], [BLOCK, BLOCK], [False], ["0"], None):
            with self.subTest(bad=bad), patch.dict(item, bad_block_offsets=bad):
                with self.assertRaisesRegex(ValueError, "Invalid bad_block_offsets"):
                    self.tx.validate_backups()
        with patch.dict(item, good_size=item["size"]), self.assertRaisesRegex(ValueError, "Inconsistent good_size"):
            self.tx.validate_backups()

    def test_changed_map_blocks_only_unsafe_restore(self):
        self.snapshot()
        self.logical_reads.clear()
        self.active = "b"
        self.tx.report["dirty"] = ["slot", "bootchain"]
        self.bad["boot_b"] = [2 * BLOCK]
        self.images["tee1"] = ERASED + self.images["tee1"][BLOCK:]
        self.images[BOOT0] = ERASED
        with self.assertRaisesRegex(RuntimeError, "ROLLBACK INCOMPLETE.*map changed for boot_b"):
            self.tx.rollback()
        self.assertEqual(self.active, "a")
        self.assertEqual(self.tx.report["state"], "rollback-required")
        self.assertEqual(len(self.tx.report["rollback_errors"]), 1)
        self.assertEqual(self.writes, [("tee1", 0), (BOOT0, 0)])
        self.assertEqual(self.logical_reads, [])
        events = [json.loads(line) for line in (self.tx.work / "events.jsonl").read_text().splitlines()]
        self.assertEqual({e["region"] for e in events if e["event"] == "rollback-verified"},
                         {"system_b", "tee1", BOOT0})

    def test_only_legacy_journals_can_fall_back_to_full_range_check(self):
        item = dict(kind="mtd", name="boot_b", size=root_adb.BOOT_MAX_SIZE)
        error = subprocess.CalledProcessError(1, "badblocks")
        with patch.object(self.tx, "shell", side_effect=[error, ""]) as shell:
            self.tx.verify_live_bad_blocks(item, BOOT_B)
            shell.assert_called_with(f"/tmp/tx/crumpet-rollback-mtd check {BOOT_B} 0 15990784")
        for entry, calls in ((item, 2), (dict(item, bad_block_offsets=[]), 1)):
            with patch.object(self.tx, "shell", side_effect=error) as shell:
                with self.assertRaises(subprocess.CalledProcessError):
                    self.tx.verify_live_bad_blocks(entry, BOOT_B)
                self.assertEqual(shell.call_count, calls)

    def test_root_write_and_transaction_restore_touch_only_changed_good_block(self):
        item = self.snapshot()
        original = (self.tx.work / item["file"]).read_bytes()
        new = original[:BLOCK] + ERASED + original[2 * BLOCK:]
        offsets = backup.good_block_offsets(item["size"], item["bad_block_offsets"])
        result = root_adb._write_mtd_blocks(self.sess, "/sbin/crumpet-mtd", BOOT_B, original, new,
                                            self.tx.work / "restore-block.bin", "/tmp/r",
                                            self.tx.bind, self.tx.event, physical_offsets=offsets)
        self.assertEqual(result, [2 * BLOCK])
        self.assertEqual(self.writes, [("boot_b", 2 * BLOCK)])
        self.assertEqual(self.logical("boot_b"), new)
        self.tx.restore_item(item)
        self.assertEqual(self.writes, [("boot_b", 2 * BLOCK)] * 2)
        self.assertEqual(self.logical("boot_b"), original)

    def test_trailing_bad_block_requires_logical_verification_even_without_writes(self):
        self.images["boot_b"] = ERASED * 4
        self.shift("boot_b", 3)
        data = ERASED * 3
        result = root_adb._write_mtd_blocks(self.sess, "/sbin/crumpet-mtd", BOOT_B, data, data, self.tmp / "unused",
                                            "/tmp/r", self.tx.bind, self.tx.event,
                                            physical_offsets=[0, BLOCK, 2 * BLOCK], use_logical=True)
        self.assertEqual((result, self.logical_reads), ([], ["boot_b"]))

    def test_root_rollback_rescans_before_any_restore_write(self):
        self.images["boot_b"] = ERASED * 61
        key = self.tmp / "host.pub"
        key.write_text("QAAA" + "A" * 696 + " user@host\n")
        helper = "crumpet-rollback-mtd"
        (self.tmp / helper).write_bytes(b"helper")
        (self.tmp / "tools.json").write_text(json.dumps({helper: sha(b"helper")}))
        args = SimpleNamespace(adb="offline", serial="test", work=self.tmp / "root", adb_public_key=key,
                               expect_active_slot="a", expect_target_slot="b", slot="auto", execute=True,
                               usb_only=True, skip_bootchain=True, no_poweroff=True)
        system = dict(supported=True, fingerprint="same", files={"sbin/adbd": b"ADBD"})
        build = dict(root_adb_transport="USB", ota_overlays_configured=False, blocked_ota_files=[])
        self.enter(patch.object(root_adb._RecoverySession, "read_system_slot", return_value=system))
        self.enter(patch.multiple(root_adb, ROLLBACK_DIR=self.tmp, load_assets=Mock(return_value=({}, b"", b"")),
                                  build_root_adb_boot_image=Mock(return_value=(b"N" * 4096, build))))

        def fail_after_write(*args, **kwargs):
            write(*args, **kwargs)
            self.bad["boot_b"] = [BLOCK]
            raise OSError("write failed")

        write = root_adb._write_mtd_blocks
        with patch.object(root_adb, "_write_mtd_blocks", side_effect=fail_after_write) as attempt:
            with self.assertRaisesRegex(RuntimeError, "write failed.*map changed for boot_b"):
                root_adb.install_live(args)
            attempt.assert_called_once()
        self.assertEqual(self.scans.count("boot_b"), 2)
        self.assertEqual(self.writes, [("boot_b", 0)])


if __name__ == "__main__":
    unittest.main()
