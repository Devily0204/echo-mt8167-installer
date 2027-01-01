"""Back up every visible NAND partition to the PC before installation."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from device_report import (  # noqa: E402
    GENERIC_PLACEHOLDER_SERIALS,
    PRIVACY_SANITIZED_MARKER,
    SANBOOT_MAGIC,
    collect_idme_secrets,
    sanitize_boot_image_bytes,
    sanitize_fdt_bytes,
    sanitize_idme_bytes,
    sanitize_tee1_bytes,
    scrub_text,
    verify_no_leaks,
)

# other partitions. Only the first 15,990,784 physical bytes of each slot are
# ever read or written; clamp the inventory so snapshots never exceed them.
BOOT_SLOT_PHYSICAL_SIZE = 15990784
BOOT_SLOT_CHAINB_SIZE = 67108864
MTD_READ_BLOCK = 262144
# Only persist (device calibration/DRM) and userdata (UBIFS user/Wi-Fi/account
# data) are excluded from privacy backups. idme_nand, tee1, boot_a, boot_b,
# recovery.dtb, and text logs are saved in sanitized/redacted form instead.
PRIVACY_EXCLUDED_PARTITIONS = frozenset({"persist", "userdata"})
PRIVACY_SENTINEL_NAME = "DO-NOT-FLASH-PRIVACY-BACKUP.txt"
PRIVACY_SENTINEL_TEXT = (
    "DIAGNOSTIC PRIVACY BACKUP ONLY — DO NOT RESTORE OR FLASH!\n"
    "\n"
    "This directory was created in Mode 0 (--privacy-backup / -PrivacyBackup).\n"
    "- Private device fields in idme_nand, embedded DTBs, Root-ADB boot images,\n"
    "  and logs were zeroed/redacted so this backup can be shared safely.\n"
    "- persist and userdata were excluded.\n"
    "- Flashing sanitized files back onto an Echo Dot can permanently brick it.\n"
    "Always use a private full backup (without --privacy-backup) for restoration.\n"
)


def _file_has_sanitized_marker(path: Path) -> bool:
    """Return True if a file's head, tail, or first non-erased 256-KiB block contains a privacy-sanitized marker."""
    def _has_marker(blob: bytes) -> bool:
        if blob[:8] in (SANBOOT_MAGIC, b"SANIDME!", b"SANTEE1!"):
            return True
        return PRIVACY_SANITIZED_MARKER in blob or b"<REDACTED_HOST_ADB_PUB>" in blob

    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            head = fh.read(4096)
            if _has_marker(head):
                return True
            tail = b""
            if size > 4096:
                fh.seek(max(0, size - 4096))
                tail = fh.read(4096)
                if _has_marker(tail):
                    return True
            # When leading bad blocks were wiped to 0xFF, SANBOOT! / marker shifts to the first good block.
            if size >= MTD_READ_BLOCK and head == b"\xff" * 4096:
                off = MTD_READ_BLOCK
                while off < size:
                    fh.seek(off)
                    blk_head = fh.read(4096)
                    if blk_head != b"\xff" * len(blk_head):
                        if _has_marker(blk_head):
                            return True
                        break
                    off += MTD_READ_BLOCK
            # When trailing bad blocks were wiped to 0xFF, a logical tail marker (e.g. sanitized TEE1)
            # shifts backward into the tail of the last non-erased 256-KiB block.
            if size >= MTD_READ_BLOCK and tail == b"\xff" * 4096:
                end = (size // MTD_READ_BLOCK) * MTD_READ_BLOCK
                if end == size:
                    end -= MTD_READ_BLOCK
                while end >= 4096:
                    fh.seek(end - 4096)
                    blk_tail = fh.read(4096)
                    if blk_tail != b"\xff" * len(blk_tail):
                        if _has_marker(blk_tail):
                            return True
                        break
                    end -= MTD_READ_BLOCK
    except OSError:
        return False
    return False


def assert_restorable_backup(path: Path) -> None:
    """Fail closed if path points to a sanitized privacy backup file or directory."""
    resolved = Path(path).resolve()
    candidates = [resolved]
    if resolved.is_file():
        if ".sanitized." in resolved.name or _file_has_sanitized_marker(resolved):
            raise ValueError(
                f"Refusing to restore/flash sanitized privacy backup file: {resolved.name}. "
                "Privacy backups have zeroed device fields and must never be flashed."
            )
        candidates.append(resolved.parent)
    for directory in candidates:
        if not directory.is_dir():
            continue
        if (directory / PRIVACY_SENTINEL_NAME).exists():
            raise ValueError(
                f"Refusing to restore/flash from privacy backup directory: {directory}. "
                "Privacy backups are for diagnostics only and must never be flashed."
            )
        manifest_path = directory / "manifest.json"
        if manifest_path.is_file():
            try:
                meta = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError) as exc:
                raise ValueError(
                    f"Refusing to restore/flash from backup with unreadable or malformed manifest.json: {manifest_path}"
                ) from exc
            if not isinstance(meta, dict):
                raise ValueError(
                    f"Refusing to restore/flash from backup with invalid manifest.json structure: {manifest_path}"
                )
            if (
                meta.get("backup_type") == "privacy"
                or meta.get("restorable") is False
                or meta.get("sanitized") is True
            ):
                raise ValueError(
                    f"Refusing to restore/flash from non-restorable privacy backup: {directory}. "
                    "Use a full backup created without --privacy-backup."
                )
        for child in directory.iterdir():
            if child.is_file() and (".sanitized." in child.name or _file_has_sanitized_marker(child)):
                raise ValueError(
                    f"Refusing to restore/flash directory containing sanitized files ({child.name}): {directory}."
                )


def capture(adb, *parts):
    return subprocess.run(adb + list(parts), check=True, capture_output=True, timeout=900).stdout


def parse_badblocks_output(text, block_size=MTD_READ_BLOCK):
    match = re.search(r"\bblocks=(\d+)\s+bad=(\d+)\s+offsets=(\S+)", text or "")
    if not match:
        raise ValueError(f"Invalid badblocks output: {(text or '').strip()!r}")
    total_blocks = int(match.group(1))
    bad_count = int(match.group(2))
    raw_offsets = match.group(3)
    if total_blocks <= 0 or bad_count < 0 or bad_count > total_blocks:
        raise ValueError(f"Invalid badblocks counts: blocks={total_blocks} bad={bad_count}")
    if raw_offsets == "none":
        offsets = []
    else:
        offsets = [int(tok, 0) for tok in raw_offsets.split(",")]
    if len(offsets) != bad_count or len(set(offsets)) != len(offsets):
        raise ValueError(f"Inconsistent badblocks offsets: count={bad_count} offsets={offsets!r}")
    limit = total_blocks * block_size
    if any(off < 0 or off >= limit or off % block_size != 0 for off in offsets):
        raise ValueError(f"Unaligned or out-of-range badblocks offsets: {offsets!r}")
    offsets.sort()
    return {"blocks": total_blocks, "bad": bad_count, "offsets": offsets}


def parse_sysfs_bad_blocks(sysfs_text):
    match = re.search(r"(?m)^bad_blocks=(\d+)\s*$", sysfs_text or "")
    return int(match.group(1)) if match else None


def query_bad_blocks(shell_fn, helper, device, block_size=MTD_READ_BLOCK):
    output = shell_fn(f"{shlex.quote(helper)} badblocks {shlex.quote(device)}")
    if isinstance(output, bytes):
        output = output.decode("utf-8", "replace")
    return parse_badblocks_output(output, block_size=block_size)


def scan_partition_bad_blocks(shell_fn, helper, device, size, name, *,
                              min_good=0, allow_bad=True, block_size=MTD_READ_BLOCK):
    bb = query_bad_blocks(shell_fn, helper, device, block_size=block_size)
    if bb["blocks"] * block_size != size:
        raise ValueError(f"Unexpected NAND block count for {name}: {bb['blocks']}")
    good = good_block_offsets(size, bb["offsets"], block_size=block_size)
    if not allow_bad and bb["bad"] > 0:
        raise ValueError(f"{name} has a NAND bad block; refusing writes")
    if len(good) < min_good:
        raise ValueError(
            f"{name} has only {len(good)} good block(s) ({bb['bad']} bad); "
            f"need at least {min_good} good blocks; refusing writes"
        )
    return bb, good


def assert_live_bad_blocks(shell_fn, helper, device, size, expected_offsets, name, block_size=MTD_READ_BLOCK):
    live = query_bad_blocks(shell_fn, helper, device, block_size=block_size)
    if live["blocks"] * block_size != size or live["offsets"] != expected_offsets:
        raise ValueError(
            f"Live NAND bad-block map changed for {name}: "
            f"expected={expected_offsets!r}, live={live['offsets']!r}; refusing unsafe rollback writes"
        )


def good_block_offsets(total_size, bad_offsets, block_size=MTD_READ_BLOCK):
    if total_size <= 0 or total_size % block_size != 0:
        raise ValueError(f"Partition size {total_size} is not a positive multiple of {block_size}")
    bad_set = set(bad_offsets)
    for off in bad_set:
        if off < 0 or off >= total_size or off % block_size != 0:
            raise ValueError(f"Invalid bad-block offset {off:#x} for partition size {total_size:#x}")
    return [off for off in range(0, total_size, block_size) if off not in bad_set]


def strip_bad_blocks(raw, bad_offsets, block_size=MTD_READ_BLOCK):
    if not bad_offsets:
        return raw
    good = good_block_offsets(len(raw), bad_offsets, block_size=block_size)
    return b"".join(raw[off:off + block_size] for off in good)


def reinsert_wiped_bad_blocks(logical, total_size, bad_offsets, block_size=MTD_READ_BLOCK):
    if not bad_offsets:
        return logical
    good = good_block_offsets(total_size, bad_offsets, block_size=block_size)
    if len(logical) != len(good) * block_size:
        raise ValueError(f"Logical length {len(logical)} does not match {len(good)} good blocks")
    bad_set = set(bad_offsets)
    out = bytearray(b"\xff" * total_size)
    pos = 0
    for off in range(0, total_size, block_size):
        if off not in bad_set:
            out[off:off + block_size] = logical[pos:pos + block_size]
            pos += block_size
    return bytes(out)


def copy_partition_logical(adb, shell_fn, helper, device, size, bad_offsets, destination, remote_tmp):
    if not bad_offsets:
        return copy_partition(adb, device, size, destination)
    good_size = len(good_block_offsets(size, bad_offsets)) * MTD_READ_BLOCK
    if good_size <= 0:
        raise ValueError(f"Partition {device} has no good blocks")
    partial = destination.with_suffix(destination.suffix + ".partial")
    remote_verify = remote_tmp + ".verify"
    try:
        shell_fn(f"{shlex.quote(helper)} read-logical {shlex.quote(device)} {good_size} {shlex.quote(remote_tmp)}")
        with partial.open("xb") as output:
            subprocess.run(adb + ["exec-out", "cat", remote_tmp], stdout=output,
                           stderr=subprocess.PIPE, check=True, timeout=900)
        if partial.stat().st_size != good_size:
            raise ValueError(f"Short logical NAND read from {device}")
        digest = hashlib.sha256()
        with partial.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        # Independent second NAND read to detect read disturbance or transport corruption.
        shell_fn(f"{shlex.quote(helper)} read-logical {shlex.quote(device)} {good_size} {shlex.quote(remote_verify)}")
        expected = shell_fn("sha256sum " + shlex.quote(remote_verify))
        if isinstance(expected, bytes):
            expected = expected.decode("utf-8", "replace")
        parts = expected.split()
        if not parts or parts[0] != digest.hexdigest():
            raise ValueError(f"Independent logical NAND read differs for {device}")
        partial.replace(destination)
        return digest.hexdigest()
    finally:
        partial.unlink(missing_ok=True)
        for path in (remote_tmp, remote_verify):
            try:
                shell_fn("rm -f " + shlex.quote(path))
            except Exception:
                pass


def partitions(table):
    result = []
    for line in table.splitlines():
        if not line.strip() or line.startswith("dev:"):
            continue
        match = re.fullmatch(r'mtd(\d+): ([0-9a-fA-F]+) ([0-9a-fA-F]+) "([^"]+)"', line)
        if not match:
            raise ValueError("Invalid /proc/mtd entry")
        index, size, erase, name = match.groups()
        size, erase = int(size, 16), int(erase, 16)
        if size <= 0 or erase <= 0 or size % erase:
            raise ValueError("Invalid MTD geometry")
        raw_size = size
        if name in ("boot_a", "boot_b") and size > BOOT_SLOT_PHYSICAL_SIZE:
            if size != BOOT_SLOT_CHAINB_SIZE or BOOT_SLOT_PHYSICAL_SIZE % erase:
                raise ValueError(f"Unsupported {name} MTD size: {size:#x} (expected {BOOT_SLOT_PHYSICAL_SIZE:#x} or {BOOT_SLOT_CHAINB_SIZE:#x})")
            size = BOOT_SLOT_PHYSICAL_SIZE
        entry = dict(index=int(index), name=name, size=size, erase_size=erase)
        if raw_size != size:
            entry["raw_size"] = raw_size
        result.append(entry)
    if (not result or len({p["index"] for p in result}) != len(result)
            or len({p["name"] for p in result}) != len(result)):
        raise ValueError("Missing or ambiguous MTD inventory")
    if not {"idme_nand", "brhgptpl_0", "tee1", "tee2", "boot_a", "boot_b", "persist", "userdata", "misc"} <= {p["name"] for p in result}:
        raise ValueError("Required Echo MT8167 partitions are missing")
    return result


def storage_mounts(table):
    result = []
    for line in table.splitlines():
        fields = line.split()
        if len(fields) < 3:
            raise ValueError("Invalid /proc/mounts entry")
        source, target, filesystem = fields[:3]
        if filesystem in ("ubifs", "squashfs", "jffs2", "yaffs2") or source.startswith(("/dev/mtd", "/dev/ubi", "/dev/block/ubi", "/dev/crumpet/")):
            target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), target)
            if target == "/":
                raise ValueError("Backup requires RAM recovery with NAND root unmounted")
            result.append(target)
    return sorted(set(result), key=lambda path: path.count("/"), reverse=True)


def copy_partition(adb, device, size, destination):
    partial = destination.with_suffix(destination.suffix + ".partial")
    bounded_mtd = (device.startswith("/dev/mtd/") and size % MTD_READ_BLOCK == 0)
    if bounded_mtd:
        count = size // MTD_READ_BLOCK
        read_cmd = (f"dd if={shlex.quote(device)} bs={MTD_READ_BLOCK} count={count} 2>/dev/null")
        command = adb + ["exec-out", "sh -c " + shlex.quote(read_cmd)]
    else:
        command = adb + ["exec-out", "cat", device]
    with partial.open("xb") as output:
        subprocess.run(command, stdout=output,
                       stderr=subprocess.PIPE, check=True, timeout=900)
    if partial.stat().st_size != size:
        raise ValueError(f"Short NAND read from {device}")
    digest = hashlib.sha256()
    with partial.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    if bounded_mtd:
        expected = capture(adb, "shell", "-T", read_cmd + " | sha256sum").decode().split()
    else:
        expected = capture(adb, "exec-out", "sha256sum " + shlex.quote(device)).decode().split()
    if not expected or expected[0] != digest.hexdigest():
        raise ValueError(f"Independent NAND read differs for {device}")
    partial.replace(destination)
    return digest.hexdigest()


def _has_recovery_version(adb):
    return bool(capture(adb, "shell", "getprop ro.echo.recovery").strip())


def _primary_storage_mounts(table):
    """Return unique storage mount targets skipping duplicate bind-mounts of the same source."""
    seen_sources = set()
    targets = []
    for line in table.splitlines():
        fields = line.split()
        if len(fields) < 3:
            raise ValueError("Invalid /proc/mounts entry")
        source, target, filesystem = fields[:3]
        if filesystem in ("ubifs", "squashfs", "jffs2", "yaffs2") or source.startswith(("/dev/mtd", "/dev/ubi", "/dev/block/ubi", "/dev/crumpet/")):
            target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), target)
            if target == "/":
                raise ValueError("Backup requires RAM recovery with NAND root unmounted")
            if source not in seen_sources:
                seen_sources.add(source)
                targets.append(target)
    return sorted(set(targets), key=lambda path: path.count("/"), reverse=True)


def _mount_cmd(action, target):
    q = shlex.quote(target)
    if action == "unmount":
        return f"if [ -x /sbin/crumpet-mount.sh ]; then /sbin/crumpet-mount.sh unmount {q}; else umount {q}; fi"
    return f"if [ -x /sbin/crumpet-mount.sh ]; then /sbin/crumpet-mount.sh mount {q}; else mount {q}; fi"


def backup(args):
    privacy = bool(getattr(args, "privacy", False))
    readonly = bool(getattr(args, "readonly", False))
    adb = [args.adb, "-s", args.serial]
    if (capture(adb, "get-state").strip() != b"recovery"
            or capture(adb, "shell", "getprop ro.product.device").strip() not in (b"crumpet", b"doebrite")
            or not _has_recovery_version(adb)
            or capture(adb, "shell", "id -u").strip() != b"0"):
        raise ValueError("A single rooted Echo MT8167 RAM recovery connection is required")
    if readonly and capture(adb, "shell", "getprop ro.echo.readonly").strip() != b"1":
        raise ValueError("Read-only backup requires RAM recovery booted with echo.readonly=1 (no UBI attach)")
    table = capture(adb, "exec-out", "cat /proc/mtd").decode()
    inventory = partitions(table)
    identity_device = next(f'/dev/mtd/mtd{p["index"]}' for p in inventory if p["name"] == "idme_nand")
    identity = capture(adb, "exec-out", "cat " + identity_device)
    identity_hash = hashlib.sha256(identity).hexdigest()
    sanitized_idme, idme_ok = sanitize_idme_bytes(identity) if privacy else (b"", True)
    idme_secrets = collect_idme_secrets(identity) if privacy else set()
    if privacy and args.serial.lower() not in GENERIC_PLACEHOLDER_SERIALS:
        idme_secrets.add(args.serial)
    if privacy:
        selected = [p for p in inventory if p["name"] not in PRIVACY_EXCLUDED_PARTITIONS]
        excluded = [p["name"] for p in inventory if p["name"] in PRIVACY_EXCLUDED_PARTITIONS]
    else:
        selected = list(inventory)
        excluded = []
    required = sum(p["size"] for p in selected)
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(f"Backup destination already exists: {output}")
    if shutil.disk_usage(output.parent).free < required + 64 * 1024 * 1024:
        raise ValueError(f"Backup needs at least {required + 64 * 1024 * 1024} free bytes on the PC")

    # In privacy mode, stage raw sensitive dumps in a private temp directory outside
    # output and assemble the shareable output directory in a sibling staging directory
    # that is only renamed into place after final leak verification succeeds.
    raw_stage_ctx = tempfile.TemporaryDirectory(prefix="echo-privacy-raw-") if privacy else None
    raw_stage = Path(raw_stage_ctx.name) if raw_stage_ctx is not None else None
    work_out = (
        output.parent / f".{output.name}.staging-{uuid.uuid4().hex[:8]}"
        if privacy
        else output
    )
    work_out.mkdir(exist_ok=False)
    published = False
    try:
        if privacy:
            (work_out / PRIVACY_SENTINEL_NAME).write_text(PRIVACY_SENTINEL_TEXT, encoding="utf-8")
        adb_serial_out = (
            "<REDACTED>"
            if privacy and args.serial.lower() not in GENERIC_PLACEHOLDER_SERIALS
            else args.serial
        )
        report = dict(state="incomplete", backup_type="privacy" if privacy else "full",
                      restorable=not privacy,
                      sanitized=privacy,
                      sanitized_partitions=[],
                      readonly_recovery=readonly,
                      created_utc=datetime.now(timezone.utc).isoformat(),
                      adb_serial=adb_serial_out,
                      idme_sha256=None if privacy else identity_hash,
                      partition_bytes=required,
                      format=("Sanitized diagnostic backup (NOT RESTORABLE; private fields zeroed/redacted)"
                              if privacy else "ECC-corrected MTD main data, physical offsets preserved"),
                      coverage=("all firmware/boot/IDME partitions with private fields sanitized; persist and userdata excluded"
                                if privacy else "every partition in /proc/mtd, including both slots and userdata"),
                      excluded_partitions=excluded,
                      includes_oob=False, includes_unexposed_bbt_tail=False, partitions=[])
        if privacy:
            report["warning"] = "DIAGNOSTIC PRIVACY BACKUP ONLY — NOT RESTORABLE! Do not flash these files back to a device."
        (work_out / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
        unmounted = []
        try:
            (work_out / "proc-mtd.txt").write_text(table)
            (work_out / "mounts-before.txt").write_bytes(capture(adb, "exec-out", "cat /proc/mounts"))
            (work_out / "kernel.txt").write_bytes(capture(adb, "exec-out", "uname -a"))
            if not privacy:
                for name, command in (("properties.txt", "getprop"),
                                      ("kernel-log-before.txt", "dmesg")):
                    (work_out / name).write_bytes(capture(adb, "exec-out", command))
                (work_out / "recovery.dtb").write_bytes(capture(adb, "exec-out", "cat /sys/firmware/fdt"))
            elif idme_ok:
                for name, command in (("properties.txt", "getprop"),
                                      ("kernel-log-before.txt", "dmesg")):
                    raw_out = capture(adb, "exec-out", command)
                    scrubbed = scrub_text(raw_out.decode("utf-8", "replace"), idme_secrets)
                    (work_out / name).write_text(scrubbed, encoding="utf-8")
                raw_fdt = capture(adb, "exec-out", "cat /sys/firmware/fdt")
                san_fdt, fdt_ok = sanitize_fdt_bytes(raw_fdt, idme_secrets)
                if fdt_ok:
                    (work_out / "recovery.sanitized.dtb").write_bytes(san_fdt)
            capture(adb, "shell", "command -v sha256sum" if readonly else "command -v sha256sum; sync")
            try:
                mounts_before = (work_out / "mounts-before.txt").read_text()
                if readonly and storage_mounts(mounts_before):
                    raise ValueError("Read-only backup refused: NAND filesystems are already mounted")
                primary_mounts = set(_primary_storage_mounts(mounts_before))
                for target in storage_mounts(mounts_before):
                    if target in primary_mounts:
                        unmounted.append(target)
                    capture(adb, "shell", _mount_cmd("unmount", target))
                    if target in storage_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
                        raise ValueError(f"Could not unmount {target}; backup stopped before installation")
                for item in selected:
                    if storage_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
                        raise ValueError("NAND was mounted again during backup")
                    if capture(adb, "exec-out", "cat " + identity_device) != identity:
                        raise ValueError("Physical device changed during backup")
                    device = f'/dev/mtd/mtd{item["index"]}'
                    label = re.sub(r"[^A-Za-z0-9_.-]", "_", item["name"])
                    filename = f'mtd{item["index"]}-{label}.bin'
                    part_sanitized = False
                    part_bad_blocks_wiped = False
                    sysfs = f'/sys/class/mtd/mtd{item["index"]}'
                    geometry = capture(adb, "exec-out", f'for n in size erasesize writesize oobsize bad_blocks ecc_failures corrected_bits bbtblocks; do if [ -r {sysfs}/$n ]; then echo "$n=$(cat {sysfs}/$n)"; fi; done').decode()
                    sysfs_bad = parse_sysfs_bad_blocks(geometry)
                    bad_offsets = None
                    helper_bad = None
                    bad_blocks_conflict = False
                    try:
                        bb = parse_badblocks_output(
                            capture(adb, "exec-out", f"/sbin/crumpet-mtd badblocks {shlex.quote(device)}").decode("utf-8", "replace"),
                            block_size=item["erase_size"],
                        )
                        if bb["blocks"] * item["erase_size"] == item["size"]:
                            bad_offsets = bb["offsets"]
                            helper_bad = len(bad_offsets)
                    except (subprocess.SubprocessError, ValueError):
                        if sysfs_bad == 0:
                            bad_offsets = []
                    if bad_offsets is not None and sysfs_bad is not None and len(bad_offsets) != sysfs_bad:
                        bad_offsets = None
                        bad_blocks_conflict = True
                    if privacy and item["name"] == "idme_nand":
                        if not idme_ok:
                            report["excluded_partitions"].append("idme_nand")
                            continue
                        filename = f'mtd{item["index"]}-{label}.sanitized.bin'
                        (work_out / filename).write_bytes(sanitized_idme)
                        digest = hashlib.sha256(sanitized_idme).hexdigest()
                        part_sanitized = True
                        report["sanitized_partitions"].append("idme_nand")
                        print(f'Backed up sanitized {item["name"]}: {len(sanitized_idme)} bytes', flush=True)
                    elif privacy and item["name"] in ("tee1", "boot_a", "boot_b"):
                        if not idme_ok or bad_offsets is None:
                            report["excluded_partitions"].append(item["name"])
                            continue
                        print(f'Backing up {item["name"]}: {item["size"]} bytes', flush=True)
                        assert raw_stage is not None
                        staged_raw = raw_stage / filename
                        try:
                            digest = copy_partition(adb, device, item["size"], staged_raw)
                            raw_bytes = staged_raw.read_bytes()
                        finally:
                            staged_raw.unlink(missing_ok=True)
                            staged_raw.with_suffix(staged_raw.suffix + ".partial").unlink(missing_ok=True)
                        stripped = bool(bad_offsets)
                        san_input = strip_bad_blocks(raw_bytes, bad_offsets, block_size=item["erase_size"]) if stripped else raw_bytes
                        if item["name"] == "tee1":
                            san_bytes, ok, was_mod = sanitize_tee1_bytes(san_input, idme_secrets)
                        else:
                            san_bytes, ok, was_mod = sanitize_boot_image_bytes(
                                san_input, idme_secrets, require_recognized=True
                            )
                        if not ok:
                            report["excluded_partitions"].append(item["name"])
                            continue
                        if was_mod or stripped:
                            if was_mod:
                                filename = f'mtd{item["index"]}-{label}.sanitized.bin'
                                part_sanitized = True
                                report["sanitized_partitions"].append(item["name"])
                            published = (
                                reinsert_wiped_bad_blocks(san_bytes, item["size"], bad_offsets, block_size=item["erase_size"])
                                if stripped else san_bytes
                            )
                            part_bad_blocks_wiped = stripped
                            (work_out / filename).write_bytes(published)
                            digest = hashlib.sha256(published).hexdigest()
                        else:
                            (work_out / filename).write_bytes(raw_bytes)
                    else:
                        if privacy and bad_offsets is None:
                            report["excluded_partitions"].append(item["name"])
                            continue
                        print(f'Backing up {item["name"]}: {item["size"]} bytes', flush=True)
                        raw_dest = work_out / filename
                        digest = copy_partition(adb, device, item["size"], raw_dest)
                        if privacy and bad_offsets:
                            raw_bytes = raw_dest.read_bytes()
                            wiped = reinsert_wiped_bad_blocks(
                                strip_bad_blocks(raw_bytes, bad_offsets, block_size=item["erase_size"]),
                                item["size"], bad_offsets, block_size=item["erase_size"],
                            )
                            raw_dest.write_bytes(wiped)
                            digest = hashlib.sha256(wiped).hexdigest()
                            part_bad_blocks_wiped = True
                    entry_meta = dict(item, file=filename, sha256=digest, sysfs=geometry)
                    if bad_blocks_conflict:
                        entry_meta["bad_blocks_conflict"] = True
                        entry_meta["helper_bad_blocks"] = helper_bad
                        entry_meta["sysfs_bad_blocks"] = sysfs_bad
                    elif bad_offsets is not None:
                        entry_meta["bad_blocks"] = len(bad_offsets)
                        entry_meta["bad_block_offsets"] = bad_offsets
                    elif sysfs_bad is not None:
                        entry_meta["bad_blocks"] = sysfs_bad
                    if part_sanitized:
                        entry_meta["sanitized"] = True
                    if part_bad_blocks_wiped:
                        entry_meta["bad_blocks_wiped"] = True
                    report["partitions"].append(entry_meta)
                    print(f'Verified {item["name"]}', flush=True)
                if capture(adb, "exec-out", "cat /proc/mtd").decode() != table:
                    raise ValueError("MTD layout changed during backup")
                if storage_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
                    raise ValueError("NAND was mounted again during backup")
                if not privacy:
                    (work_out / "kernel-log-after.txt").write_bytes(capture(adb, "exec-out", "dmesg"))
                elif idme_ok:
                    after_log = capture(adb, "exec-out", "dmesg")
                    (work_out / "kernel-log-after.txt").write_text(
                        scrub_text(after_log.decode("utf-8", "replace"), idme_secrets), encoding="utf-8"
                    )
            finally:
                restore_errors = []
                for target in reversed(unmounted):
                    try:
                        capture(adb, "shell", _mount_cmd("mount", target))
                        if target not in storage_mounts(capture(adb, "exec-out", "cat /proc/mounts").decode()):
                            raise ValueError("mount not restored")
                    except Exception as error:
                        restore_errors.append(f"{target}: {error}")
                if restore_errors:
                    raise RuntimeError("Could not restore recovery mounts: " + "; ".join(restore_errors))
            (work_out / "SHA256SUMS").write_text("".join(f'{p["sha256"]}  {p["file"]}\n' for p in report["partitions"]))
            report["state"] = "complete"
            (work_out / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
            if privacy:
                verify_no_leaks(work_out, idme_secrets)
                work_out.rename(output)
                published = True
        except BaseException as error:
            report["state"] = "incomplete"
            report["error"] = scrub_text(str(error), idme_secrets | {args.serial}) if privacy else str(error)
            if not privacy:
                (work_out / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
            raise
    finally:
        if raw_stage_ctx is not None:
            raw_stage_ctx.cleanup()
        if privacy and not published and work_out.exists():
            shutil.rmtree(work_out, ignore_errors=True)
    print(f"Partition backup completed: {output}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF")
    parser.add_argument("--output", required=True, type=Path, help="new private backup directory on the PC")
    parser.add_argument("--privacy", action="store_true", help="exclude personal/identity-bearing partitions and raw logs")
    parser.add_argument("--readonly", action="store_true", help="require echo.readonly=1 recovery with zero NAND mounts or sync")
    args = parser.parse_args()
    try:
        backup(args)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Backup failed; installation must remain stopped. {error}\n")


if __name__ == "__main__":
    main()
