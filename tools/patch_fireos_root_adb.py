"""Install FireOS Root-ADB support."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Optional, Tuple

from backup_device import (
    assert_live_bad_blocks,
    capture,
    copy_partition,
    copy_partition_logical,
    partitions,
    scan_partition_bad_blocks,
    storage_mounts,
)
import build_echo_fastboot as boot_util
from device_report import (
    BIN_COMPACT_MAC_RE,
    BIN_DSN_RE,
    BIN_MAC_RE,
    BIN_PUBKEY_LEAK_RE,
    UNKNOWN_FIRMWARE_CONTACT,
    scrub_text,
)
import finish_install
import install_bootchain
from install_transaction import RecoveryCommandError
import sepolicy_patch

ROOT = Path(__file__).resolve().parents[1]
ASSETS_DIR = ROOT / "assets/root-adb"
ROLLBACK_DIR = ROOT / "assets/rollback"
BLOCK = 0x40000
BOOT_MAX_SIZE = 0xF40000
RAMDISK_MAX_SIZE = 0x400000
LOCK = "/tmp/crumpet-install-transaction.lock"

REQUIRED_SYSTEM_FILES = (
    "sbin/adbd",
    "init.rc",
    "sepolicy",
    "init.usb.rc",
    "init.mt8167.usb.rc",
)

OTA_ONLY_REQUIRED_SYSTEM_FILES = (
    "init.rc",
    "sepolicy",
)

OTA_MT8516_RC = "init.mt8516.rc"

OTA_RC_SERVICE_MAP = (
    ("system/etc/init/init.ace.otad.rc", "ace_otad"),
    ("system/etc/init/on_demand_update_engine.rc", "update_engine"),
    (OTA_MT8516_RC, "otad"),
)

OTA_RC_STUBS = (
    "system/etc/init/init.ace.otad.rc",
    "system/etc/init/on_demand_update_engine.rc",
)

OPTIONAL_OTA_FILES = tuple(rel for rel, _ in OTA_RC_SERVICE_MAP)

USB_STUB = b"# Configured by /sbin/root-adb/init.root-adb.rc\n"

OTA_BLOCK_RC_SNIPPET = (
    "\n"
    "# Defense-in-depth: stop Amazon OTA daemons if triggered indirectly.\n"
    "on boot\n"
    "    stop otad\n"
    "    stop ace_otad\n"
    "    stop update_engine\n"
    "\n"
    "on property:init.svc.otad=running\n"
    "    stop otad\n"
    "\n"
    "on property:init.svc.ace_otad=running\n"
    "    stop ace_otad\n"
    "\n"
    "on property:init.svc.update_engine=running\n"
    "    stop update_engine\n"
)

INIT_SCRIPT = b"""#!/bin/busybox sh
set -eu
BB=/bin/busybox
export PATH=/bin
umask 077
rescue() {
    trap - EXIT
    echo CRUMPET_ROOT_ADB_START_FAILED >/dev/console
    while :; do "$BB" sh </dev/console >/dev/console 2>&1 || true; "$BB" sleep 1; done
}
trap rescue EXIT
for dir in proc sys dev run state newroot; do "$BB" mkdir -p "/$dir"; done
"$BB" mount -t proc -o nosuid,nodev,noexec proc /proc
"$BB" mount -t sysfs -o nosuid,nodev,noexec sysfs /sys
"$BB" mount -t devtmpfs -o nosuid devtmpfs /dev || "$BB" mount -t tmpfs -o mode=0755,nosuid tmpfs /dev
[ -c /dev/null ] || "$BB" mknod -m 666 /dev/null c 1 3
[ -c /dev/console ] || "$BB" mknod -m 600 /dev/console c 5 1
"$BB" mdev -s
"$BB" mount -t tmpfs -o nosuid,nodev,mode=0755 tmpfs /run
exec </dev/null >/dev/console 2>&1
echo CRUMPET_ROOT_ADB_START
slot=
for arg in $("$BB" cat /proc/cmdline); do
    case "$arg" in androidboot.slot_suffix=_a) slot=a;; androidboot.slot_suffix=_b) slot=b;; esac
done
case "$slot" in a|b) ;; *) exit 1;; esac
system=
state=
for name in /sys/class/ubi/ubi*_*/name; do
    value=$("$BB" cat "$name")
    node=${name%/name}; node=${node##*/}
    case "$value" in
        "system_$slot") [ -z "$system" ]; system=$node;;
        userdata) [ -z "$state" ]; state=$node;;
    esac
done
[ -n "$system" ] && [ -n "$state" ]
[ -b "/dev/ubiblock${system#ubi}" ]
"$BB" mount -t squashfs -o ro "/dev/ubiblock${system#ubi}" /newroot
/bin/busybox sh /root-adb/install-overlay.sh
for dir in proc sys dev; do
    "$BB" mount --move "/$dir" "/newroot/$dir"
done
"$BB" umount /newroot/sys
"$BB" umount /newroot/proc
trap - EXIT
exec "$BB" switch_root /newroot /init
"""

INSTALL_OVERLAY_SH = b"""#!/bin/busybox sh
set -eu
BB=/bin/busybox
if ! (cd /newroot && "$BB" sha256sum -c /root-adb/checksums); then
    echo ROOT_ADB_SYSTEM_PROFILE_MISMATCH
    echo "ROOT_ADB_SYSTEM_PROFILE_MISMATCH: checksum verification failed; RAM overlay skipped" >/dev/kmsg 2>/dev/null || true
    exit 0
fi
"$BB" mkdir /root-adb-sbin-original
"$BB" cp -a /newroot/sbin/. /root-adb-sbin-original/
"$BB" mount -t ramfs -o mode=0755,nodev ramfs /newroot/sbin
"$BB" cp -a /root-adb-sbin-original/. /newroot/sbin/
"$BB" mkdir -m 0700 /newroot/sbin/root-adb
if [ -f /root-adb/seed-adb.sh ]; then
    "$BB" cp /bin/busybox /newroot/sbin/root-adb/busybox
    "$BB" chmod 0755 /newroot/sbin/root-adb/busybox
fi
if [ -f /root-adb/adbd-root ]; then
    "$BB" cp /root-adb/adbd-root /newroot/sbin/adbd
fi
for src in /root-adb/*; do
    [ -f "$src" ] || continue
    name=${src#/root-adb/}
    case "$name" in
        install-overlay.sh|checksums|overlays|adbd-root) continue ;;
    esac
    "$BB" cp -p "$src" "/newroot/sbin/root-adb/$name"
done
while IFS=' ' read -r src dst; do
    [ -n "$src" ] || continue
    [ -f "/newroot/sbin/root-adb/$src" ] || continue
    [ -f "/newroot/$dst" ] || continue
    mode=$("$BB" stat -c %a "/newroot/$dst")
    owner=$("$BB" stat -c %u:%g "/newroot/$dst")
    "$BB" chmod "$mode" "/newroot/sbin/root-adb/$src"
    "$BB" chown "$owner" "/newroot/sbin/root-adb/$src"
    "$BB" mount -o bind "/newroot/sbin/root-adb/$src" "/newroot/$dst"
done < /root-adb/overlays
echo ROOT_ADB_RAM_OVERLAY_READY
"""

SEED_ADB_SH = b"""#!/sbin/root-adb/busybox sh
set -eu
BB=/sbin/root-adb/busybox
umask 077
for name in /data /data/misc /data/misc/adb /data/misc/adb/adb_keys; do
    [ ! -L "$name" ] || exit 1
done
"$BB" mkdir -p /data/misc/adb
keys=/data/misc/adb/adb_keys
if [ ! -e "$keys" ]; then : >"$keys"; fi
[ -f "$keys" ]
if ! "$BB" grep -q -F -x -f /sbin/root-adb/host-adb.pub "$keys"; then
    printf '\\n' >>"$keys"
    "$BB" cat /sbin/root-adb/host-adb.pub >>"$keys"
fi
"$BB" chown 1000:2000 /data/misc/adb "$keys"
"$BB" chmod 2750 /data/misc/adb
"$BB" chmod 0640 "$keys"
"$BB" sync
echo ROOT_ADB_HOST_KEY_READY
# Wait for functionfs mount before starting adbd; ADB key auth remains enabled.
[ -e /dev/usb-ffs/adb/ep0 ]
/system/bin/setprop crp.root_adb.keys_ready 1
"""

ALLOW_ADB_WIFI_SH = b"""#!/sbin/root-adb/busybox sh
set -u
# Stock FireOS firewall.sh sets INPUT/OUTPUT policy to DROP and only opens
# tcp/5555 when persist.sys.usb.config contains 'adb' (which user builds strip).
# Scope strictly to wlan0 so p2p OOBE AP / Thread interfaces stay closed.
LOG=/system/bin/log
log_err() {
    [ -x "$LOG" ] && "$LOG" -p e -t RootADB "$1" 2>/dev/null || true
    echo "ROOT_ADB_FIREWALL: $1" >/dev/kmsg 2>/dev/null || true
}
for bin in /system/bin/iptables /system/bin/ip6tables; do
    if [ ! -x "$bin" ]; then
        log_err "missing executable $bin"
        continue
    fi
    if ! "$bin" -C INPUT -i wlan0 -p tcp --dport 5555 -j ACCEPT 2>/dev/null; then
        "$bin" -I INPUT 1 -i wlan0 -p tcp --dport 5555 -j ACCEPT || log_err "failed INPUT tcp/5555 rule via $bin"
    fi
    if ! "$bin" -C OUTPUT -o wlan0 -p tcp --sport 5555 -j ACCEPT 2>/dev/null; then
        "$bin" -I OUTPUT 1 -o wlan0 -p tcp --sport 5555 -j ACCEPT || log_err "failed OUTPUT tcp/5555 rule via $bin"
    fi
done
"""

WLAN_ADB_FIREWALL_RC_SNIPPET = (
    "\n"
    "# Open tcp/5555 in Stock FireOS iptables/ip6tables after def_firewall applies DROP.\n"
    "on property:sys.boot_completed=1\n"
    "    exec u:r:su:s0 root root -- /sbin/root-adb/busybox sh /sbin/root-adb/allow-adb-wifi.sh\n"
    "\n"
    "on property:init.svc.def_firewall=stopped\n"
    "    exec u:r:su:s0 root root -- /sbin/root-adb/busybox sh /sbin/root-adb/allow-adb-wifi.sh\n"
    "\n"
    "on property:init.svc.en_p2p_firewall=stopped\n"
    "    exec u:r:su:s0 root root -- /sbin/root-adb/busybox sh /sbin/root-adb/allow-adb-wifi.sh\n"
)


_STOCK_INIT_AOSP_IMPORT_RE = re.compile(rb"^[ \t]*import[ \t]+/init\.aosp\.rc[ \t]*\r?$", re.MULTILINE)


def _is_stock_fireos_init_rc(raw: bytes) -> bool:
    """Return True only when init.rc is a Stock FireOS wrapper importing /init.aosp.rc (not EchoMuse/custom)."""
    return bool(_STOCK_INIT_AOSP_IMPORT_RE.search(raw)) and b"echomuse" not in raw.lower()


def disable_service_in_rc(raw: bytes, service_name: str) -> Optional[bytes]:
    """Comment out any `service <service_name> ...` section in an Android init .rc file,
    preserving all unrelated services, actions, and comments.

    Returns the patched bytes if at least one matching service block was disabled,
    or None if no active matching service block was present.
    """
    out: list[bytes] = []
    in_target = False
    changed = False
    section_re = re.compile(rb"^[ \t]*(?:service|on|import)(?:[ \t\r\n]|$)")
    target_re = re.compile(
        rb"^[ \t]*service[ \t]+" + re.escape(service_name.encode("ascii")) + rb"(?:[ \t\r\n]|$)"
    )
    for line in raw.splitlines(keepends=True):
        stripped = line.strip()
        if not in_target:
            if target_re.match(line):
                in_target = True
                changed = True
                out.append(b"# [ota-blocker] " + line)
            else:
                out.append(line)
            continue

        if section_re.match(line):
            in_target = False
            if target_re.match(line):
                in_target = True
                changed = True
                out.append(b"# [ota-blocker] " + line)
            else:
                out.append(line)
        elif stripped == b"" or stripped.startswith(b"#"):
            out.append(line)
        elif line[:1] in (b" ", b"\t"):
            out.append(b"# [ota-blocker] " + line)
        else:
            in_target = False
            out.append(line)
    if not changed:
        return None
    return b"".join(out)


def disable_otad_in_rc(raw: bytes) -> Optional[bytes]:
    """Comment out any `service otad ...` section in an Android init .rc file."""
    return disable_service_in_rc(raw, "otad")


def _make_init_ota_block_rc() -> bytes:
    return (
        "# Echo MT8167 Amazon OTA blocker (RAM overlay only; system/userdata untouched)\n"
        + OTA_BLOCK_RC_SNIPPET.lstrip("\n")
    ).encode("ascii")


def _make_init_root_adb_rc(enable_wlan: bool, block_ota: bool = True) -> bytes:
    tcp_port = "5555" if enable_wlan else "-1"
    body = (
        "service adbd /sbin/adbd --root_seclabel=u:r:su:s0 --device_banner=device\n"
        "    class core\n"
        "    user root\n"
        "    group root shell system log input adb inet net_bt net_bt_admin sdcard_r sdcard_rw\n"
        "    socket adbd stream 0660 system system\n"
        "    disabled\n"
        "    seclabel u:r:su:s0\n"
        "\n"
        "on post-fs-data\n"
        "    restorecon /sbin/adbd\n"
        "    mkdir /dev/usb-ffs 0770 shell shell\n"
        "    mkdir /dev/usb-ffs/adb 0770 shell shell\n"
        "    restorecon_recursive /dev/usb-ffs\n"
        "    mount functionfs adb /dev/usb-ffs/adb uid=2000,gid=2000\n"
        f"    setprop service.adb.tcp.port {tcp_port}\n"
        "    setprop service.adb.root 1\n"
        "    setprop sys.usb.configfs 0\n"
        "    setprop sys.usb.ffs.ready 0\n"
        "    write /sys/devices/platform/mt_usb/cmode 1\n"
        "    write /sys/class/android_usb/android0/enable 0\n"
        "    write /sys/class/android_usb/android0/idVendor 18d1\n"
        "    write /sys/class/android_usb/android0/idProduct d001\n"
        "    write /sys/class/android_usb/android0/iManufacturer Amazon\n"
        "    write /sys/class/android_usb/android0/iProduct RootADB\n"
        "    write /sys/class/android_usb/android0/iSerial ${ro.serialno}\n"
        "    write /sys/class/android_usb/android0/f_ffs/aliases adb\n"
        "    write /sys/class/android_usb/android0/functions adb\n"
        "    setprop sys.usb.config adb\n"
        "    exec u:r:su:s0 root root -- /sbin/root-adb/busybox sh /sbin/root-adb/seed-adb.sh\n"
        "\n"
        "on property:crp.root_adb.keys_ready=1\n"
        "    restorecon_recursive /data/misc/adb\n"
        "    start adbd\n"
        "\n"
        "on property:sys.usb.ffs.ready=1\n"
        "    write /sys/class/android_usb/android0/enable 1\n"
        "    setprop sys.usb.state adb\n"
    )
    if enable_wlan:
        body += WLAN_ADB_FIREWALL_RC_SNIPPET
    if block_ota:
        body += OTA_BLOCK_RC_SNIPPET
    return body.encode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_assets(assets_dir: Path = ASSETS_DIR) -> Tuple[Dict[str, Any], bytes, bytes]:
    manifest = json.loads((assets_dir / "manifest.json").read_text(encoding="utf-8"))
    shim = (assets_dir / "slot-entry.bin").read_bytes()
    if sha(shim) != manifest["slot_entry_sha256"]:
        raise ValueError("assets/root-adb/slot-entry.bin SHA-256 mismatch")
    busybox_path = assets_dir / "busybox"
    expected_busybox = manifest.get("busybox_sha256")
    if not busybox_path.is_file() or not expected_busybox:
        raise FileNotFoundError(
            "Missing assets/root-adb/busybox (use the packaged release ZIP or build with recovery/build_binaries.sh)"
        )
    busybox = busybox_path.read_bytes()
    if sha(busybox) != expected_busybox:
        raise ValueError("assets/root-adb/busybox SHA-256 mismatch")
    if busybox[:4] != b"\x7fELF":
        raise ValueError("assets/root-adb/busybox is not an ELF binary")
    return manifest, shim, busybox


def validate_adb_public_key(raw: bytes) -> bytes:
    text = raw.decode("ascii").strip()
    if not text or "\n" in text or "\r" in text:
        raise ValueError("ADB public key must be a single non-empty ASCII line")
    if "PRIVATE" in text.upper():
        raise ValueError("Refusing private key file; pass the public adbkey.pub file")
    parts = text.split()
    if not parts or len(parts[0]) < 600:
        raise ValueError("Invalid Android ADB public key (expected RSA adbkey.pub)")
    return (text + "\n").encode("ascii")


def patch_adbd(original: bytes, manifest: Dict[str, Any]) -> Tuple[bytes, str]:
    src_hash = sha(original)
    for spec in manifest.get("adbd_patches", []):
        if spec["source_sha256"] != src_hash:
            continue
        off = int(spec["offset"])
        expected = bytes.fromhex(spec["expected_hex"])
        replacement = bytes.fromhex(spec["replacement_hex"])
        if len(expected) != len(replacement) or original[off:off + len(expected)] != expected:
            raise ValueError(f"adbd bytes at 0x{off:x} do not match expected profile {spec['name']}")
        patched = bytearray(original)
        patched[off:off + len(replacement)] = replacement
        result = bytes(patched)
        if sha(result) != spec["patched_sha256"]:
            raise ValueError(f"patched adbd SHA-256 mismatch for profile {spec['name']}")
        return result, spec["name"]
    raise ValueError(f"Unsupported sbin/adbd binary (sha256={src_hash}); refusing unqualified binary patch")


_BOOT_KERNEL_ADDR = 0x40008000
_BOOT_RAMDISK_ADDR = 0x44000000
_BOOT_TAGS_ADDR = 0x4E000000
_BOOT_PAGE_SIZE = 2048
_MTK_HDR_SIZE = 512
_MTK_MAGIC = 0x58881688
_ZIMAGE_MAGIC = 0x016F2818
_KERNEL_MIN_SIZE = 4096
_KERNEL_MAX_SIZE = 0x01000000


def _validate_arm_zimage(payload: bytes, label: str) -> None:
    """Validate ARM zImage header fields (magic, start=0, realistic end<=len)."""
    if len(payload) < _KERNEL_MIN_SIZE:
        raise ValueError(
            f"{label} is too small to be a valid ARM zImage ({len(payload)} bytes; min {_KERNEL_MIN_SIZE})"
        )
    magic, z_start, z_end = struct.unpack_from("<3I", payload, 0x24)
    if magic != _ZIMAGE_MAGIC:
        raise ValueError(f"{label} is missing ARM zImage magic 0x016F2818")
    if z_start != 0 or not (_KERNEL_MIN_SIZE <= z_end <= len(payload)):
        raise ValueError(
            f"{label} has invalid ARM zImage bounds (start=0x{z_start:x}, end=0x{z_end:x}, len=0x{len(payload):x})"
        )


def _validate_android_boot_image(
    image: bytes,
    *,
    generated: bool = False,
    label: str = "Source boot partition",
) -> Tuple[int, int, int]:
    """Validate an Android MTK boot image against Crumpet/Doebrite loader invariants.

    Returns ``(page, k_size, r_size)`` on success; raises ``ValueError`` otherwise.
    """
    if len(image) < 4096 or image[:8] != b"ANDROID!":
        raise ValueError(f"{label} does not start with ANDROID! header")
    k_size, k_addr, r_size, r_addr, s_size, _s_addr, t_addr, page, dt_size = struct.unpack_from(
        "<9I", image, 8
    )
    if page != _BOOT_PAGE_SIZE:
        raise ValueError(f"{label} has unsupported page size ({page}; expected {_BOOT_PAGE_SIZE})")
    if s_size != 0:
        raise ValueError(f"{label} has unsupported nonzero second_size ({s_size})")
    if dt_size != 0:
        raise ValueError(f"{label} has unsupported nonzero dt_size ({dt_size})")
    if (k_addr, r_addr, t_addr) != (_BOOT_KERNEL_ADDR, _BOOT_RAMDISK_ADDR, _BOOT_TAGS_ADDR):
        raise ValueError(
            f"{label} has unsupported load addresses "
            f"(kernel=0x{k_addr:08x}, ramdisk=0x{r_addr:08x}, tags=0x{t_addr:08x})"
        )
    if k_size <= _MTK_HDR_SIZE or k_size > _KERNEL_MAX_SIZE or page + k_size > len(image):
        raise ValueError(f"{label} has invalid kernel_size ({k_size})")
    mtk_magic, mtk_payload_size = struct.unpack_from("<2I", image, page)
    if mtk_magic != _MTK_MAGIC:
        raise ValueError(f"{label} kernel is missing MTK 0x58881688 header")
    expected_payload = k_size - _MTK_HDR_SIZE
    if mtk_payload_size != expected_payload or mtk_payload_size < _KERNEL_MIN_SIZE:
        raise ValueError(
            f"{label} kernel MTK payload size mismatch "
            f"(header={mtk_payload_size}, expected={expected_payload})"
        )
    _validate_arm_zimage(image[page + _MTK_HDR_SIZE:page + k_size], f"{label} kernel")
    if generated:
        align = lambda n: ((n + page - 1) // page) * page
        if r_size == 0 or r_size > RAMDISK_MAX_SIZE:
            raise ValueError(f"{label} has invalid ramdisk_size ({r_size})")
        expected_len = page + align(k_size) + align(r_size)
        if len(image) != expected_len or len(image) > BOOT_MAX_SIZE:
            raise ValueError(
                f"{label} size mismatch (actual={len(image)}, expected={expected_len}, max={BOOT_MAX_SIZE})"
            )
        ramdisk_off = page + align(k_size)
        if image[ramdisk_off:ramdisk_off + 3] != b"\x1f\x8b\x08":
            raise ValueError(f"{label} ramdisk is missing gzip header")
    return page, k_size, r_size


def build_root_adb_boot_image(
    source_boot: bytes,
    system_files: Dict[str, bytes],
    host_adb_pub: Optional[bytes] = None,
    *,
    enable_wlan: bool = True,
    block_ota: bool = True,
    ota_only: bool = False,
    assets_dir: Path = ASSETS_DIR,
) -> Tuple[bytes, Dict[str, Any]]:
    if ota_only and not block_ota:
        raise ValueError("ota_only=True requires block_ota=True")

    manifest, shim, busybox = load_assets(assets_dir)
    pub_key: Optional[bytes] = None
    if ota_only:
        required_files = OTA_ONLY_REQUIRED_SYSTEM_FILES
    else:
        if host_adb_pub is None:
            raise ValueError("host_adb_pub is required unless ota_only=True")
        pub_key = validate_adb_public_key(host_adb_pub)
        required_files = REQUIRED_SYSTEM_FILES

    for req in required_files:
        if req not in system_files:
            raise ValueError(f"Missing required system file: {req}")

    page, k_size, _ = _validate_android_boot_image(source_boot, generated=False, label="Source boot partition")

    already_shimmed = False
    raw_kernel_region = source_boot[page + _MTK_HDR_SIZE:page + k_size]
    if len(raw_kernel_region) >= len(shim):
        prior = bytearray(raw_kernel_region[:len(shim)])
        prior[0x2C:0x30] = shim[0x2C:0x30]
        if bytes(prior) == shim:
            already_shimmed = True
    if already_shimmed:
        if len(raw_kernel_region) <= 4096:
            raise ValueError("Source boot kernel contains only the slot-entry shim without an underlying kernel")
        kernel = raw_kernel_region[4096:]
    else:
        kernel = raw_kernel_region
    _validate_arm_zimage(kernel, "Underlying source kernel payload")

    wrapped = bytearray(shim.ljust(4096, b"\0") + kernel)
    struct.pack_into("<I", wrapped, 0x2C, len(wrapped))
    mtk = bytearray(source_boot[page:page + _MTK_HDR_SIZE])
    struct.pack_into("<I", mtk, 4, len(wrapped))
    kernel_section = bytes(mtk) + bytes(wrapped)

    ota_overlays: list[Tuple[str, str, bytes]] = []
    if block_ota:
        for rel, svc_name in OTA_RC_SERVICE_MAP:
            if rel in system_files:
                patched_rc = disable_service_in_rc(system_files[rel], svc_name)
                if patched_rc is not None:
                    ota_overlays.append((f"ota-{Path(rel).name}", rel, patched_rc))

    if ota_only and not ota_overlays:
        raise ValueError("No Stock FireOS OTA service files found in system image")

    patched_adbd: Optional[bytes] = None
    adbd_profile: Optional[str] = None
    if not ota_only:
        patched_adbd, adbd_profile = patch_adbd(system_files["sbin/adbd"], manifest)

    patched_sepolicy = sepolicy_patch.patch_sepolicy(
        system_files["sepolicy"],
        allow_su_transition=(not ota_only),
    )
    original_init_rc = system_files["init.rc"]
    if not _is_stock_fireos_init_rc(original_init_rc):
        raise ValueError("system init.rc is not Stock FireOS (missing 'import /init.aosp.rc' or custom OS)")
    import_rc_name = "init.ota-block.rc" if ota_only else "init.root-adb.rc"
    if b"init.root-adb.rc" in original_init_rc or b"init.ota-block.rc" in original_init_rc:
        raise ValueError(f"system init.rc already imports {import_rc_name}")
    overlay_init_rc = original_init_rc + f"\nimport /sbin/root-adb/{import_rc_name}\n".encode("ascii")

    checked_files: list[str] = list(required_files)
    for _, dst, _ in ota_overlays:
        if dst not in checked_files:
            checked_files.append(dst)

    checksums = "".join(
        f"{sha(system_files[name])}  {name}\n" for name in checked_files
    ).encode("ascii")

    overlay_pairs: list[Tuple[str, str]] = [
        ("init.rc", "init.rc"),
        ("sepolicy", "sepolicy"),
    ]
    files: Dict[str, Tuple[bytes, int]] = {
        "root-adb/sepolicy": (patched_sepolicy, 0o100600),
        "root-adb/init.rc": (overlay_init_rc, 0o100640),
        "root-adb/install-overlay.sh": (INSTALL_OVERLAY_SH, 0o100700),
        "bin/busybox": (busybox, 0o100755),
        "root-adb/checksums": (checksums, 0o100600),
        "init": (INIT_SCRIPT, 0o100755),
    }

    if ota_only:
        files["root-adb/init.ota-block.rc"] = (_make_init_ota_block_rc(), 0o100600)
    else:
        assert patched_adbd is not None and pub_key is not None
        files["root-adb/adbd-root"] = (patched_adbd, 0o100750)
        files["root-adb/init.root-adb.rc"] = (_make_init_root_adb_rc(enable_wlan, block_ota=block_ota), 0o100600)
        files["root-adb/host-adb.pub"] = (pub_key, 0o100600)
        files["root-adb/seed-adb.sh"] = (SEED_ADB_SH, 0o100700)
        if enable_wlan:
            files["root-adb/allow-adb-wifi.sh"] = (ALLOW_ADB_WIFI_SH, 0o100700)
        files["root-adb/init.usb.rc"] = (USB_STUB, 0o100640)
        files["root-adb/init.mt8167.usb.rc"] = (USB_STUB, 0o100640)
        overlay_pairs.extend([
            ("init.usb.rc", "init.usb.rc"),
            ("init.mt8167.usb.rc", "init.mt8167.usb.rc"),
        ])

    for src_name, dst_rel, data in ota_overlays:
        files[f"root-adb/{src_name}"] = (data, 0o100644)
        overlay_pairs.append((src_name, dst_rel))

    files["root-adb/overlays"] = (
        "".join(f"{src} {dst}\n" for src, dst in overlay_pairs).encode("ascii"),
        0o100600,
    )

    directories = ("bin", "dev", "proc", "sys", "run", "state", "newroot", "root-adb")
    cpio = b"".join(boot_util.newc_record(d, b"", 0o40755) for d in directories)
    for name, (value, mode) in files.items():
        cpio += boot_util.newc_record(name, value, mode)
    cpio += boot_util.newc_record("TRAILER!!!", b"", 0)
    ramdisk = gzip.compress(cpio, mtime=0)

    align = lambda n: ((n + page - 1) // page) * page
    image = bytearray(source_boot[:page])
    struct.pack_into("<I", image, 8, len(kernel_section))
    struct.pack_into("<I", image, 16, len(ramdisk))
    struct.pack_into("<I", image, 24, 0)
    struct.pack_into("<I", image, 40, 0)
    if ota_only:
        board_name = b"OTA-Block"
    else:
        board_name = b"USB+WLAN-RootADB" if enable_wlan else b"USB-RootADB"
    image[48:64] = board_name.ljust(16, b"\0")
    image += kernel_section.ljust(align(len(kernel_section)), b"\0")
    image += ramdisk.ljust(align(len(ramdisk)), b"\0")
    image[576:608] = boot_util.android_id(image) + bytes(12)
    result = bytes(image)
    if len(result) > BOOT_MAX_SIZE or len(ramdisk) > RAMDISK_MAX_SIZE:
        raise ValueError(f"Generated boot image exceeds limits (boot={len(result)}, ramdisk={len(ramdisk)})")
    _validate_android_boot_image(result, generated=True, label="Generated boot image")

    overlays_configured = bool(block_ota and ota_overlays)
    report = {
        "adbd_profile": adbd_profile,
        "already_shimmed_source": already_shimmed,
        "boot_bytes": len(result),
        "boot_sha256": sha(result),
        "ramdisk_bytes": len(ramdisk),
        "original_zimage_sha256": sha(kernel),
        "source_components": {name: sha(system_files[name]) for name in checked_files},
        "adbd_root_sha256": sha(patched_adbd) if patched_adbd is not None else None,
        "policy_root_sha256": sha(patched_sepolicy),
        "host_public_key_sha256": sha(pub_key) if pub_key is not None else None,
        "enable_wlan": False if ota_only else enable_wlan,
        "root_adb_transport": (
            "disabled (OTA-blocker only)"
            if ota_only
            else ("USB and WLAN tcp/5555" if enable_wlan else "USB only") + "; authorized host key required"
        ),
        "ota_only": ota_only,
        "amazon_ota_block_requested": block_ota,
        "ota_overlays_configured": overlays_configured,
        "ota_protection_runtime_verified": False,
        "blocked_ota_files": [dst for _, dst, _ in ota_overlays],
        "global_selinux_enforcing": True,
        "system_volume_writes": 0,
    }
    return result, report


def select_target_slot(
    active: str,
    slots_info: Dict[str, Dict[str, Any]],
    requested: str = "auto",
    *,
    ota_only: bool = False,
) -> Tuple[str, bool, str]:
    if active not in ("a", "b"):
        raise ValueError(f"Invalid active slot: {active!r}")
    inactive = "b" if active == "a" else "a"

    if requested in ("a", "b"):
        target = requested
        if not slots_info[target]["supported"]:
            raise ValueError(f"Requested slot {target.upper()} does not contain a supported FireOS system: {slots_info[target].get('error')}")
        return target, (target != active), f"explicit slot {target.upper()}"
    if requested == "active":
        if not slots_info[active]["supported"]:
            raise ValueError(f"Active slot {active.upper()} does not contain a supported FireOS system: {slots_info[active].get('error')}")
        return active, False, f"explicit active slot {active.upper()}"
    if requested == "inactive":
        if not slots_info[inactive]["supported"]:
            raise ValueError(f"Inactive slot {inactive.upper()} does not contain a supported FireOS system: {slots_info[inactive].get('error')}")
        return inactive, True, f"explicit inactive slot {inactive.upper()}"

    if requested != "auto":
        raise ValueError(f"Unknown --slot value: {requested!r}")

    if slots_info[active].get("error_kind") == "inspection_error":
        raise ValueError(f"Could not inspect active slot {active.upper()}: {slots_info[active].get('error')}")

    act_ok = bool(slots_info[active]["supported"])
    inact_ok = bool(slots_info[inactive]["supported"])
    act_fp = slots_info[active].get("fingerprint")
    inact_fp = slots_info[inactive].get("fingerprint")

    if act_fp and inact_fp:
        same_build = act_fp == inact_fp
    else:
        same_build = (
            not ota_only
            and bool(slots_info[active].get("hashes"))
            and slots_info[active].get("hashes") == slots_info[inactive].get("hashes")
        )

    if act_ok and inact_ok and same_build:
        return inactive, True, (
            f"Both slots have matching Stock FireOS; patching inactive slot {inactive.upper()} "
            f"and activating it keeps slot {active.upper()} as an untouched stock backup."
        )
    if act_ok:
        return active, False, (
            f"Active slot {active.upper()} has supported Stock FireOS while inactive slot {inactive.upper()} differs; "
            f"patching boot_{active} in place with rollback protection leaves slot {inactive.upper()} untouched."
        )
    if inact_ok:
        if ota_only:
            raise ValueError(
                f"Active slot {active.upper()} does not contain Stock FireOS OTA services "
                f"({slots_info[active].get('error') or slots_info[active].get('fingerprint')}); "
                f"refusing to automatically switch to inactive slot {inactive.upper()} "
                f"(pass --slot {inactive} explicitly if intended)."
            )
        return inactive, True, (
            f"Inactive slot {inactive.upper()} has supported Stock FireOS while active slot {active.upper()} does not; "
            f"patching boot_{inactive} and activating slot {inactive.upper()} keeps slot {active.upper()} untouched."
        )
    raise ValueError(
        f"Neither slot contains a supported Stock FireOS system. "
        f"Slot A: {slots_info['a'].get('error') or slots_info['a'].get('fingerprint')}; "
        f"Slot B: {slots_info['b'].get('error') or slots_info['b'].get('fingerprint')}"
    )


class _RecoverySession:
    def __init__(self, adb_path: str, serial: str) -> None:
        self.adb = [adb_path, "-s", serial]
        self.board = None

    def shell(self, cmd: str) -> str:
        try:
            return capture(self.adb, "shell", "-T", cmd).decode("utf-8", "replace").strip()
        except subprocess.CalledProcessError as err:
            raise RecoveryCommandError(err.returncode, err.cmd, output=err.stdout, stderr=err.stderr) from None

    def exec_out(self, cmd: str) -> bytes:
        try:
            return capture(self.adb, "exec-out", cmd)
        except subprocess.CalledProcessError as err:
            raise RecoveryCommandError(err.returncode, err.cmd, stderr=err.stderr) from None

    def require_recovery(self) -> None:
        device = self.shell("getprop ro.product.device")
        rec_ver = self.shell("getprop ro.echo.recovery")
        if (
            capture(self.adb, "get-state").strip() != b"recovery"
            or device not in ("crumpet", "doebrite")
            or not rec_ver
            or self.shell("id -u") != "0"
        ):
            raise ValueError("Rooted Echo MT8167 RAM recovery is required")
        self.board = device

    def identity(self) -> Tuple[list[dict], str]:
        inv = partitions(self.exec_out("cat /proc/mtd").decode("utf-8", "replace"))
        item = next(p for p in inv if p["name"] == "idme_nand")
        idme = self.exec_out(f"cat /dev/mtd/mtd{item['index']}")
        return inv, sha(idme)

    def read_system_slot(
        self,
        slot: str,
        manifest: Dict[str, Any],
        fetch_bytes: bool = False,
        ota_only: bool = False,
        capture_unknown_adbd: bool = False,
    ) -> Dict[str, Any]:
        mnt = f"/tmp/crumpet-rootadb-sys-{slot}"
        info: Dict[str, Any] = {
            "slot": slot,
            "supported": False,
            "fingerprint": None,
            "hashes": {},
            "ota_files": [],
            "error_kind": None,
        }
        req_files = OTA_ONLY_REQUIRED_SYSTEM_FILES if ota_only else REQUIRED_SYSTEM_FILES
        try:
            ubi_dev = self.shell(f"readlink -f /dev/crumpet/ubi/system_{slot}")
            m = re.fullmatch(r"/dev/ubi(\d+_\d+)", ubi_dev)
            if not m:
                info["error"] = f"missing /dev/crumpet/ubi/system_{slot}"
                info["error_kind"] = "inspection_error"
                return info
            ubiblock = self.shell(
                f"for p in /dev/block/ubiblock{m.group(1)} /dev/ubiblock{m.group(1)}; do "
                f"[ -b \"$p\" ] && echo \"$p\" && break; done"
            )
            if not ubiblock:
                info["error"] = f"missing ubiblock device for system_{slot} (/dev/block/ubiblock{m.group(1)})"
                info["error_kind"] = "inspection_error"
                return info
            self.shell(f"mkdir -p {mnt} && mount -t squashfs -o ro {shlex.quote(ubiblock)} {mnt}")
            try:
                fp = self.shell(
                    f"grep -m1 '^ro\\.build\\.fingerprint=' {mnt}/system/build.prop {mnt}/build.prop 2>/dev/null | head -n1 || true"
                )
                if "=" in fp:
                    info["fingerprint"] = fp.split("=", 1)[1].strip()
                def _read_verified(full_path: str, rel_name: str) -> Tuple[Optional[bytes], Optional[str]]:
                    sum_out = self.shell(f"sha256sum {shlex.quote(full_path)}").split()
                    if not sum_out or not re.fullmatch(r"[0-9a-f]{64}", sum_out[0]):
                        info["error"] = f"could not hash {rel_name} in system_{slot}"
                        info["error_kind"] = "inspection_error"
                        return None, None
                    expected_hash = sum_out[0]
                    data = self.exec_out(f"cat {shlex.quote(full_path)}")
                    if sha(data) != expected_hash:
                        info["error"] = f"read verification mismatch for {rel_name} in system_{slot}"
                        info["error_kind"] = "inspection_error"
                        return None, None
                    return data, expected_hash

                def _probe_file(full_path: str, rel_name: str) -> Optional[str]:
                    quoted = shlex.quote(full_path)
                    probe = self.shell(
                        f"if [ -f {quoted} ]; then echo present; "
                        f"elif [ -L {quoted} ] || [ -e {quoted} ]; then echo other; "
                        f"else err=$(ls -d {quoted} 2>&1 >/dev/null); "
                        f"case \"$err\" in "
                        f"*'No such file or directory'*|*'Not a directory'*) echo missing ;; "
                        f"*) echo \"error:$err\" ;; esac; fi"
                    ).strip()
                    if probe in ("present", "missing", "other"):
                        return probe
                    info["error"] = f"could not probe {rel_name} in system_{slot}: {probe!r}"
                    info["error_kind"] = "inspection_error"
                    return None

                files: Dict[str, bytes] = {}
                for rel in req_files:
                    full = f"{mnt}/{rel}"
                    state = _probe_file(full, rel)
                    if state is None:
                        return info
                    if state != "present":
                        info["error"] = f"missing {rel} in system_{slot}"
                        info["error_kind"] = "not_stock"
                        return info
                    if fetch_bytes or rel == "init.rc" or (not ota_only and rel == "sbin/adbd"):
                        data, digest = _read_verified(full, rel)
                        if data is None or digest is None:
                            return info
                        files[rel] = data
                        info["hashes"][rel] = digest
                    else:
                        sum_out = self.shell(f"sha256sum {shlex.quote(full)}").split()
                        if not sum_out or not re.fullmatch(r"[0-9a-f]{64}", sum_out[0]):
                            info["error"] = f"could not hash {rel} in system_{slot}"
                            info["error_kind"] = "inspection_error"
                            return info
                        info["hashes"][rel] = sum_out[0]

                if not _is_stock_fireos_init_rc(files["init.rc"]):
                    info["error"] = f"system_{slot} init.rc is not Stock FireOS (missing 'import /init.aosp.rc' or custom OS)"
                    info["error_kind"] = "not_stock"
                    return info

                ota_files: list[str] = []
                for rel, svc_name in OTA_RC_SERVICE_MAP:
                    full = f"{mnt}/{rel}"
                    state = _probe_file(full, rel)
                    if state is None:
                        return info
                    if state != "present":
                        continue
                    data, digest = _read_verified(full, rel)
                    if data is None or digest is None:
                        return info
                    if disable_service_in_rc(data, svc_name) is None:
                        continue
                    ota_files.append(rel)
                    info["hashes"][rel] = digest
                    if fetch_bytes:
                        files[rel] = data
                info["ota_files"] = ota_files

                if ota_only:
                    if not ota_files:
                        info["error"] = f"no Stock FireOS OTA service files found in system_{slot}"
                        info["error_kind"] = "no_ota_files"
                        return info
                else:
                    try:
                        _, adbd_profile = patch_adbd(files["sbin/adbd"], manifest)
                    except ValueError as err:
                        info["error"] = str(err)
                        info["error_kind"] = "not_stock"
                        if capture_unknown_adbd and "sbin/adbd" in files:
                            known_hashes = {spec.get("source_sha256") for spec in manifest.get("adbd_patches", [])}
                            if info["hashes"].get("sbin/adbd") not in known_hashes:
                                info["_unknown_adbd"] = files["sbin/adbd"]
                        return info
                    info["adbd_profile"] = adbd_profile
                info["supported"] = True
                if fetch_bytes:
                    info["files"] = files
                return info
            finally:
                try:
                    self.shell(f"umount {mnt}; rmdir {mnt}")
                except subprocess.SubprocessError:
                    pass
        except subprocess.SubprocessError as err:
            info["error"] = f"could not mount system_{slot}: {err}"
            info["error_kind"] = "inspection_error"
            return info


def _check_doebrite_boot_header(sess: _RecoverySession, inventory: list[dict], slot: str) -> None:
    import doebrite_bootchain
    boot_entry = next((p for p in inventory if p["name"] == f"boot_{slot}"), None)
    if boot_entry is None:
        return
    hdr = sess.exec_out(f"dd if=/dev/mtd/mtd{boot_entry['index']} bs=64 count=1 2>/dev/null")
    if len(hdr) >= 40 and hdr[:8] == b"ANDROID!":
        page_size = struct.unpack_from("<I", hdr, 36)[0]
        if page_size == doebrite_bootchain.PAGE_SIZE:
            raise ValueError(
                f"boot_{slot} does not contain a stock Android boot image. "
                f"Restore stock boot_{slot} or select the untouched stock slot with --slot."
            )


def _is_valid_arm_elf_adbd(data: bytes) -> bool:
    """Validate minimal 32-bit little-endian ARM ELF executable/PIE structure and size."""
    if not (52 <= len(data) <= 2 * 1024 * 1024) or data[:7] != b"\x7fELF\x01\x01\x01":
        return False
    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    e_phoff = struct.unpack_from("<I", data, 28)[0]
    e_ehsize, e_phentsize, e_phnum = struct.unpack_from("<HHH", data, 40)
    return (
        e_type in (2, 3)
        and e_machine == 40
        and e_version == 1
        and e_ehsize == 52
        and e_phoff >= e_ehsize
        and e_phnum > 0
        and e_phentsize >= 32
        and e_phoff + e_phnum * e_phentsize <= len(data)
    )


def _write_new_or_verify_existing(dest: Path, data: bytes, digest: str) -> None:
    """Atomically create dest without overwriting or following symlinks; reuse only an identical regular file."""
    def _verify_existing() -> None:
        st = os.lstat(dest)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to overwrite non-regular path {dest.name}")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(dest, flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_size != len(data):
                raise OSError(f"refusing to overwrite differing file {dest.name}")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                if sha(fh.read()) != digest:
                    raise OSError(f"refusing to overwrite differing file {dest.name}")
        finally:
            if fd >= 0:
                os.close(fd)

    try:
        os.lstat(dest)
    except FileNotFoundError:
        pass
    else:
        _verify_existing()
        return

    tmp = dest.parent / f".{dest.name}.{uuid.uuid4().hex}.tmp"
    tmp_created = False
    try:
        with tmp.open("xb") as fh:
            tmp_created = True
            fh.write(data)
        try:
            os.link(tmp, dest)
        except FileExistsError:
            _verify_existing()
        except OSError:
            # Fallback for filesystems without hard links (e.g. FAT32); O_EXCL still refuses overwrite.
            try:
                os.lstat(dest)
            except FileNotFoundError:
                try:
                    fh = dest.open("xb")
                except FileExistsError:
                    _verify_existing()
                else:
                    try:
                        with fh:
                            fh.write(data)
                    except BaseException:
                        try:
                            dest.unlink()
                        except OSError:
                            pass
                        raise
            else:
                _verify_existing()
    finally:
        if tmp_created:
            try:
                tmp.unlink()
            except OSError:
                pass


def _save_unknown_adbds(
    out_dir: Path,
    board: str,
    slots: Dict[str, Dict[str, Any]],
    blobs: Dict[str, bytes],
) -> Tuple[list[Tuple[Path, Optional[str], str]], list[str]]:
    """Save unrecognized Stock FireOS ARM ELF sbin/adbd binaries (deduplicated by SHA-256) for support."""
    saved: list[Tuple[Path, Optional[str], str]] = []
    errors: list[str] = []
    seen: set[str] = set()
    for slot in ("a", "b"):
        data = blobs.get(slot)
        if (
            not data
            or not _is_valid_arm_elf_adbd(data)
            or BIN_DSN_RE.search(data)
            or BIN_MAC_RE.search(data)
            or BIN_COMPACT_MAC_RE.search(data)
            or BIN_PUBKEY_LEAK_RE.search(data)
        ):
            continue
        digest = sha(data)
        if digest in seen:
            continue
        seen.add(digest)
        dest = out_dir / f"unknown-adbd-{board or 'echo'}-{digest[:12]}.bin"
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            _write_new_or_verify_existing(dest, data, digest)
        except OSError as err:
            errors.append(f"{dest.name}: {err}")
            continue
        saved.append((dest, slots[slot].get("fingerprint"), digest))
    return saved, errors


def inspect_device(
    adb_path: str,
    serial: str,
    slot_choice: str = "auto",
    assets_dir: Path = ASSETS_DIR,
    *,
    ota_only: bool = False,
    soft_status: bool = False,
    unknown_adbd_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    manifest, _, _ = load_assets(assets_dir)
    sess = _RecoverySession(adb_path, serial)
    sess.require_recovery()
    inventory, _ = sess.identity()
    if sess.board == "doebrite":
        import doebrite_bootchain
        boot0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
        boot0_bytes = sess.exec_out(f"cat /dev/mtd/mtd{boot0_entry['index']}")
        layout_state = doebrite_bootchain.classify_boot_slot_safety(boot0_bytes, sess.shell)
        if layout_state == "shared_gpt":
            msg = (
                "Doebrite has a legacy shared-slot GPT (boot_b aliases boot_a in the running kernel). "
                "Install the bootchain GPT first, power-cycle into RAM recovery so the kernel reloads "
                "separate boot_a/boot_b partitions, and rerun."
            )
            if soft_status:
                return {"status": "needs_gpt_upgrade", "board": sess.board, "message": msg}
            raise ValueError(msg)
        if layout_state == "stale_session":
            msg = (
                "Doebrite GPT was upgraded from a shared-slot layout in this RAM recovery session, "
                "so the running kernel still aliases boot_b to boot_a. Power-cycle into Fastboot "
                "and start a fresh RAM recovery session before writing boot slots."
            )
            if soft_status:
                return {"status": "needs_reboot", "board": sess.board, "message": msg}
            raise ValueError(msg)
    active = sess.shell("/sbin/crumpet-active-slot.sh")
    if active not in ("a", "b"):
        raise ValueError(f"Invalid active slot: {active!r}")
    read_kwargs: Dict[str, Any] = {"ota_only": True} if ota_only else {}
    if unknown_adbd_dir is not None and not ota_only:
        read_kwargs["capture_unknown_adbd"] = True
    slots = {s: sess.read_system_slot(s, manifest, fetch_bytes=False, **read_kwargs) for s in ("a", "b")}
    unknown_adbds = {s: raw for s in ("a", "b") if (raw := slots[s].pop("_unknown_adbd", None))}
    inspect_errors = [
        f"slot {s.upper()}: {slots[s].get('error')}"
        for s in ("a", "b")
        if slots[s].get("error_kind") == "inspection_error"
    ]
    if inspect_errors:
        raise ValueError("System slot inspection failed (" + "; ".join(inspect_errors) + ")")
    try:
        target, switch_slot, reason = select_target_slot(active, slots, slot_choice, ota_only=ota_only)
    except ValueError as err:
        if soft_status:
            return {
                "status": "no_stock_ota" if ota_only else "unsupported",
                "board": sess.board,
                "active_slot": active,
                "slots": slots,
                "message": str(err),
            }
        if unknown_adbd_dir is not None and unknown_adbds:
            save_slots = (
                (slot_choice,) if slot_choice in ("a", "b")
                else (active,) if slot_choice == "active"
                else (("b" if active == "a" else "a"),) if slot_choice == "inactive"
                else ("a", "b")
            )
            target_blobs = {s: unknown_adbds[s] for s in save_slots if s in unknown_adbds}
            saved, save_errors = _save_unknown_adbds(unknown_adbd_dir, sess.board, slots, target_blobs)
            notes: list[str] = []
            if saved:
                lines = "\n".join(
                    f"  - {p} (build: {scrub_text(fp) if fp else 'unknown'}, sha256={dig})"
                    for p, fp, dig in saved
                )
                notes.append(
                    f"Saved unrecognized Stock FireOS sbin/adbd binary:\n{lines}\n"
                    f"Please consider {UNKNOWN_FIRMWARE_CONTACT} to share this file so we can add support."
                )
            if save_errors:
                notes.append("Warning: could not save unknown sbin/adbd (" + "; ".join(save_errors) + ").")
            if notes:
                raise ValueError(f"{err}\n" + "\n".join(notes)) from None
        raise
    if sess.board == "doebrite":
        try:
            _check_doebrite_boot_header(sess, inventory, target)
        except ValueError as err:
            if soft_status:
                return {
                    "status": "unsupported_boot",
                    "board": sess.board,
                    "active_slot": active,
                    "target_slot": target,
                    "slots": slots,
                    "message": str(err),
                }
            raise
    return {
        "status": "ok",
        "active_slot": active,
        "target_slot": target,
        "switch_slot": switch_slot,
        "reason": reason,
        "board": sess.board,
        "fingerprint": slots[target].get("fingerprint"),
        "adbd_profile": slots[target].get("adbd_profile"),
        "blocked_ota_files": slots[target].get("ota_files", []),
        "ota_only": ota_only,
        "slots": slots,
    }


def _upload_verified(sess: _RecoverySession, local: Path, remote: str, expected_sha: str) -> None:
    if digest_file(local) != expected_sha:
        raise ValueError(f"Local file changed before upload: {local}")
    subprocess.run(sess.adb + ["push", str(local), remote], check=True, timeout=300)
    got = sess.shell("sha256sum " + shlex.quote(remote)).split()[0]
    if got != expected_sha:
        raise ValueError(f"ADB upload readback mismatch for {remote}")


def _write_block_scratch(scratch: Path, block: bytes) -> None:
    with scratch.open("r+b") as stream:
        stream.write(block)
        stream.flush()
        os.fsync(stream.fileno())


def _write_mtd_blocks(
    sess: _RecoverySession,
    helper_remote: str,
    mtd_dev: str,
    old_data: Optional[bytes],
    new_data: bytes,
    block_scratch: Path,
    remote_dir: str,
    bind_fn,
    event_fn,
    limited: bool = False,
    physical_offsets: Optional[list[int]] = None,
    use_logical: bool = False,
) -> list[int]:
    if len(new_data) % BLOCK != 0:
        raise ValueError("MTD image size must be an exact multiple of 256 KiB")
    if old_data is not None and len(old_data) != len(new_data):
        raise ValueError("MTD old/new sizes differ")
    block_count = len(new_data) // BLOCK
    offsets = list(range(0, len(new_data), BLOCK)) if physical_offsets is None else list(physical_offsets)
    if len(offsets) != block_count:
        raise ValueError("Physical block offset count differs from MTD data blocks")
    has_bad_skips = use_logical or (offsets != list(range(0, len(new_data), BLOCK)))
    remote_blk = f"{remote_dir}/block.bin"
    written_offsets: list[int] = []
    for idx, phys_offset in enumerate(offsets):
        logical_offset = idx * BLOCK
        new_blk = new_data[logical_offset:logical_offset + BLOCK]
        blk_sha = sha(new_blk)
        if old_data is not None:
            if old_data[logical_offset:logical_offset + BLOCK] == new_blk:
                continue
        else:
            try:
                sess.shell(f"{helper_remote} read {mtd_dev} {phys_offset} {BLOCK} {remote_blk}.rb")
                if sess.shell("sha256sum " + shlex.quote(remote_blk + ".rb")).split()[0] == blk_sha:
                    continue
            except subprocess.SubprocessError:
                pass
        bind_fn()
        _write_block_scratch(block_scratch, new_blk)
        _upload_verified(sess, block_scratch, remote_blk, blk_sha)
        written_offsets.append(phys_offset)
        sess.shell(f"{helper_remote} write {mtd_dev} {phys_offset} {remote_blk}")
        sess.shell(f"{helper_remote} read {mtd_dev} {phys_offset} {BLOCK} {remote_blk}.rb")
        rb_sha = sess.shell("sha256sum " + shlex.quote(remote_blk + ".rb")).split()[0]
        if rb_sha != blk_sha:
            raise RuntimeError(f"Readback mismatch on {mtd_dev} at offset 0x{phys_offset:x}")
    full_sha = sha(new_data)
    if has_bad_skips:
        full_remote = f"{remote_dir}/full-readback.bin"
        sess.shell(f"{helper_remote} read-logical {mtd_dev} {len(new_data)} {full_remote}")
        got_full = sess.shell("sha256sum " + shlex.quote(full_remote)).split()[0]
    elif limited:
        full_remote = f"{remote_dir}/full-readback.bin"
        sess.shell(f"{helper_remote} read {mtd_dev} 0 {len(new_data)} {full_remote}")
        got_full = sess.shell("sha256sum " + shlex.quote(full_remote)).split()[0]
    else:
        got_full = sess.shell("sha256sum " + shlex.quote(mtd_dev)).split()[0]
    if got_full != full_sha:
        raise RuntimeError(f"Full partition readback mismatch on {mtd_dev}: {got_full} != {full_sha}")
    event_fn("boot-verified", device=mtd_dev, blocks_written=len(written_offsets), sha256=full_sha)
    return written_offsets


def _best_effort_event(log_path: Path, kind: str, **values: Any) -> None:
    line = json.dumps(dict(event=kind, **values))
    try:
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
    except OSError as err:
        print(f"Could not persist event log: {err}", flush=True)
    print(line, flush=True)


def install_live(args: argparse.Namespace) -> None:
    manifest, _, _ = load_assets(ASSETS_DIR)
    ota_only = bool(getattr(args, "ota_block_only", False))
    block_ota = not bool(getattr(args, "no_block_ota", False))
    if ota_only and not block_ota:
        raise ValueError("--ota-block-only cannot be combined with --no-block-ota")
    pub_key = None if ota_only else validate_adb_public_key(args.adb_public_key.read_bytes())
    enable_wlan = False if ota_only else (not bool(args.usb_only))
    mode_label = "OTA-blocker" if ota_only else "Root-ADB"

    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    log_path = work / "events.jsonl"
    token = uuid.uuid4().hex
    remote_dir = f"/tmp/crumpet-rootadb.{token}"

    def event(kind: str, **values: Any) -> None:
        _best_effort_event(log_path, kind, **values)

    sess = _RecoverySession(args.adb, args.serial)
    sess.require_recovery()
    inventory, idme_sha = sess.identity()

    def bind() -> None:
        sess.require_recovery()
        cur_inv, cur_idme = sess.identity()
        if cur_inv != inventory or cur_idme != idme_sha:
            raise ValueError("Physical device or MTD layout changed; refusing write/rollback")

    active = sess.shell("/sbin/crumpet-active-slot.sh")
    if active not in ("a", "b"):
        raise ValueError(f"Invalid active slot: {active!r}")
    if args.expect_active_slot and active != args.expect_active_slot:
        raise ValueError(f"Active slot changed ({active} != {args.expect_active_slot})")

    sess.shell(
        f"if mkdir -m 0700 {LOCK} 2>/dev/null; then echo {token} > {LOCK}/owner; "
        f"else [ \"$(cat {LOCK}/owner)\" = {token} ]; fi"
    )
    sess.shell(f"mkdir -p {remote_dir} && chmod 0700 {remote_dir}")

    try:
        read_kwargs = {"ota_only": True} if ota_only else {}
        slots = {s: sess.read_system_slot(s, manifest, fetch_bytes=False, **read_kwargs) for s in ("a", "b")}
        inspect_errors = [
            f"slot {s.upper()}: {slots[s].get('error')}"
            for s in ("a", "b")
            if slots[s].get("error_kind") == "inspection_error"
        ]
        if inspect_errors:
            raise ValueError("System slot inspection failed (" + "; ".join(inspect_errors) + ")")
        target, switch_slot, reason = select_target_slot(active, slots, args.slot, ota_only=ota_only)
        expect_target = getattr(args, "expect_target_slot", None)
        if expect_target and target != expect_target:
            raise ValueError(f"Target slot changed since preview ({target} != {expect_target})")
        event("slot-selected", active=active, target=target, switch_slot=switch_slot, reason=reason, ota_only=ota_only)

        board = sess.board
        if board == "doebrite":
            import doebrite_bootchain
            boot0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
            boot0_check = sess.exec_out(f"cat /dev/mtd/mtd{boot0_entry['index']}")
            layout_state = doebrite_bootchain.classify_boot_slot_safety(boot0_check, sess.shell)
            if layout_state == "shared_gpt":
                raise ValueError(
                    "Doebrite has a legacy shared-slot GPT (boot_b aliases boot_a in the running kernel). "
                    "Install the bootchain GPT first, power-cycle into RAM recovery so the kernel reloads "
                    "separate boot_a/boot_b partitions, and rerun."
                )
            if layout_state == "stale_session":
                raise ValueError(
                    "Doebrite GPT was upgraded from a shared-slot layout in this RAM recovery session, "
                    "so the running kernel still aliases boot_b to boot_a. Power-cycle into Fastboot "
                    "and start a fresh RAM recovery session before writing boot slots."
                )
            _check_doebrite_boot_header(sess, inventory, target)

        sys_info = sess.read_system_slot(target, manifest, fetch_bytes=True, **read_kwargs)
        if not sys_info["supported"]:
            raise ValueError(f"Target slot {target} became unsupported: {sys_info.get('error')}")
        system_files = sys_info["files"]
        sys_dir = work / f"system_{target}-originals"
        sys_dir.mkdir()
        for rel, data in system_files.items():
            dest = sys_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)

        boot_entry = next(p for p in inventory if p["name"] == f"boot_{target}")
        if boot_entry["erase_size"] != BLOCK or boot_entry["size"] != BOOT_MAX_SIZE:
            raise ValueError(f"Unexpected boot_{target} geometry: {boot_entry}")
        boot_dev = f"/dev/mtd/mtd{boot_entry['index']}"
        mtd_helper_remote = f"{remote_dir}/crumpet-rollback-mtd"
        if args.execute:
            tool_hashes = json.loads((ROLLBACK_DIR / "tools.json").read_text(encoding="utf-8"))
            mtd_helper_local = ROLLBACK_DIR / "crumpet-rollback-mtd"
            mtd_helper_sha = tool_hashes["crumpet-rollback-mtd"]
            if digest_file(mtd_helper_local) != mtd_helper_sha:
                raise ValueError("crumpet-rollback-mtd SHA-256 mismatch")
            _upload_verified(sess, mtd_helper_local, mtd_helper_remote, mtd_helper_sha)
            sess.shell(f"chmod 0700 {mtd_helper_remote}")
            scan_helper = mtd_helper_remote
        else:
            scan_helper = "/sbin/crumpet-mtd"

        boot_bb, boot_good_offsets = scan_partition_bad_blocks(
            sess.shell, scan_helper, boot_dev, boot_entry["size"], f"boot_{target}", min_good=1
        )
        for req_name, need, allow_bad in (("misc", 2, True), ("brhgptpl_0", 1, False)):
            req = next(p for p in inventory if p["name"] == req_name)
            scan_partition_bad_blocks(
                sess.shell, scan_helper, f"/dev/mtd/mtd{req['index']}", req["size"], req_name,
                min_good=need, allow_bad=allow_bad,
            )

        orig_boot_path = work / f"original-boot_{target}.bin"
        if boot_bb["offsets"]:
            orig_boot_sha = copy_partition_logical(
                sess.adb, sess.shell, scan_helper, boot_dev, boot_entry["size"],
                boot_bb["offsets"], orig_boot_path, f"{remote_dir}/orig-boot.bin",
            )
        else:
            orig_boot_sha = copy_partition(sess.adb, boot_dev, boot_entry["size"], orig_boot_path)
        orig_boot_bytes = orig_boot_path.read_bytes()
        event("boot-snapshot-verified", partition=f"boot_{target}", sha256=orig_boot_sha)

        new_boot_img, build_manifest = build_root_adb_boot_image(
            orig_boot_bytes,
            system_files,
            pub_key,
            enable_wlan=enable_wlan,
            block_ota=block_ota,
            ota_only=ota_only,
            assets_dir=ASSETS_DIR,
        )
        new_boot_path = work / ("ota-block-boot.img" if ota_only else "root-adb-boot.img")
        new_boot_path.write_bytes(new_boot_img)
        if board == "doebrite":
            import doebrite_bootchain
            lk_entry = next(p for p in inventory if p["name"] == "lk_a")
            lk_bytes = sess.exec_out(f"cat /dev/mtd/mtd{lk_entry['index']}")
            new_boot_img, wrap_manifest = doebrite_bootchain.wrap_boot_image(
                new_boot_img, lk_bytes, target
            )
            build_manifest["doebrite_chainb"] = wrap_manifest
            event("container-built", target=target, sha256=wrap_manifest["image_sha256"],
                  payload_end=wrap_manifest["payload_end"])
        boot_good_capacity = len(boot_good_offsets) * BLOCK
        if len(new_boot_img) > boot_good_capacity:
            raise ValueError(
                f"boot_{target} has only {len(boot_good_offsets)} good blocks ({boot_good_capacity} bytes), "
                f"need {len(new_boot_img)} bytes; refusing writes"
            )
        padded_new_boot = new_boot_img.ljust(boot_good_capacity, b"\xff")

        block_scratch = work / "block-scratch.bin"
        block_scratch.write_bytes(bytes(BLOCK))

        plan_report = {
            "mode": "ota-block-only" if ota_only else "root-adb",
            "board": board,
            "active_slot": active,
            "target_slot": target,
            "switch_slot": switch_slot,
            "reason": reason,
            "fingerprint": sys_info.get("fingerprint"),
            "idme_sha256": idme_sha,
            "original_boot_sha256": orig_boot_sha,
            "padded_boot_sha256": sha(padded_new_boot),
            "build": build_manifest,
        }
        if boot_bb["bad"] > 0:
            plan_report["boot_bad_block_offsets"] = boot_bb["offsets"]
        plan_name = "ota-block-plan.json" if ota_only else "root-adb-plan.json"
        (work / plan_name).write_text(json.dumps(plan_report, indent=2) + "\n", encoding="utf-8")
        event(
            "plan-ready",
            target=target,
            switch_slot=switch_slot,
            transport=build_manifest["root_adb_transport"],
            amazon_ota_block_requested=block_ota,
            ota_overlays_configured=build_manifest["ota_overlays_configured"],
            ota_protection_runtime_verified=False,
            blocked_ota_files=build_manifest["blocked_ota_files"],
        )

        if not args.execute:
            return

        if not boot_bb["offsets"]:
            sess.shell(f"{mtd_helper_remote} check {boot_dev} 0 {BOOT_MAX_SIZE}")

        gpt_dirty = False
        bcb_dirty = False
        orig_bcb_sha256 = None
        orig_gpt_bytes = None
        orig_gpt_sha = None
        crumpet_bc_dirty = False
        orig_crumpet_boot0 = None
        orig_crumpet_boot0_sha = None
        orig_crumpet_tee1 = None
        orig_crumpet_tee1_sha = None
        tee1_good_offsets = None
        tee1_has_bad = False
        boot_dirty = False
        slot_dirty = False
        powered_off = False
        try:
            if not args.skip_bootchain:
                if board == "doebrite":
                    import doebrite_bootchain
                    mtd0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
                    if mtd0_entry["erase_size"] != BLOCK or mtd0_entry["size"] != doebrite_bootchain.BOOT0_SIZE:
                        raise ValueError(f"Unexpected Doebrite brhgptpl_0 geometry: {mtd0_entry}")
                    mtd0_dev = f"/dev/mtd/mtd{mtd0_entry['index']}"
                    orig_gpt_path = work / "original-brhgptpl_0.bin"
                    orig_gpt_sha = copy_partition(sess.adb, mtd0_dev, mtd0_entry["size"], orig_gpt_path)
                    orig_gpt_bytes = orig_gpt_path.read_bytes()
                    doebrite_bootchain.validate_boot0(orig_gpt_bytes)
                    event("bootchain-snapshot-verified", partition="brhgptpl_0", sha256=orig_gpt_sha)

                    def _mark_gpt_dirty() -> None:
                        nonlocal gpt_dirty
                        gpt_dirty = True

                    def _mark_bcb_dirty() -> None:
                        nonlocal bcb_dirty
                        bcb_dirty = True

                    def _record_bcb_snapshot(page_sha: str, _sa: int, _sb: int) -> None:
                        nonlocal orig_bcb_sha256
                        orig_bcb_sha256 = page_sha

                    doebrite_bootchain.install(SimpleNamespace(
                        adb=args.adb,
                        serial=args.serial,
                        work=work / "bootchain",
                        ensure=True,
                        execute=True,
                        yes=True,
                        helper=mtd_helper_remote,
                        on_bcb_snapshot=_record_bcb_snapshot,
                        on_before_bcb_write=_mark_bcb_dirty,
                        on_before_gpt_write=_mark_gpt_dirty,
                    ))
                else:
                    from firmware_profile import REQUIRED_PARTITIONS
                    mtd0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
                    tee1_entry = next(p for p in inventory if p["name"] == "tee1")
                    exp_boot0_size = REQUIRED_PARTITIONS["brhgptpl_0"][1]
                    exp_tee1_size = REQUIRED_PARTITIONS["tee1"][1]
                    if (mtd0_entry["erase_size"] != BLOCK or mtd0_entry["size"] != exp_boot0_size
                            or tee1_entry["erase_size"] != BLOCK or tee1_entry["size"] != exp_tee1_size):
                        raise ValueError(
                            f"Unexpected Crumpet bootchain geometry: brhgptpl_0={mtd0_entry}, tee1={tee1_entry}"
                        )
                    orig_boot0_path = work / "original-brhgptpl_0.bin"
                    orig_tee1_path = work / "original-tee1.bin"
                    tee1_dev = f"/dev/mtd/mtd{tee1_entry['index']}"
                    tee1_bb, tee1_good_offsets = scan_partition_bad_blocks(
                        sess.shell, mtd_helper_remote, tee1_dev, tee1_entry["size"], "tee1", min_good=12
                    )
                    tee1_has_bad = bool(tee1_bb["offsets"])
                    orig_crumpet_boot0_sha = copy_partition(
                        sess.adb, f"/dev/mtd/mtd{mtd0_entry['index']}", mtd0_entry["size"], orig_boot0_path
                    )
                    if tee1_bb["offsets"]:
                        orig_crumpet_tee1_sha = copy_partition_logical(
                            sess.adb, sess.shell, mtd_helper_remote, tee1_dev, tee1_entry["size"],
                            tee1_bb["offsets"], orig_tee1_path, f"{remote_dir}/orig-tee1.bin",
                        )
                    else:
                        orig_crumpet_tee1_sha = copy_partition(
                            sess.adb, tee1_dev, tee1_entry["size"], orig_tee1_path
                        )
                    orig_crumpet_boot0 = orig_boot0_path.read_bytes()
                    orig_crumpet_tee1 = orig_tee1_path.read_bytes()
                    event(
                        "bootchain-snapshot-verified",
                        boot0_sha256=orig_crumpet_boot0_sha,
                        tee1_sha256=orig_crumpet_tee1_sha,
                    )

                    def _mark_crumpet_bc_dirty() -> None:
                        nonlocal crumpet_bc_dirty
                        crumpet_bc_dirty = True

                    install_bootchain.install(SimpleNamespace(
                        adb=args.adb,
                        serial=args.serial,
                        work=work / "bootchain",
                        dummy_meid=True,
                        ensure=True,
                        execute=True,
                        yes=True,
                        button_fastboot=True,
                        donor_dir=args.donor_dir,
                        donor_ota=args.donor_ota,
                        download_donor=bool(args.download_donor),
                        on_before_write=_mark_crumpet_bc_dirty,
                    ))

            boot_dirty = True
            _write_mtd_blocks(
                sess, mtd_helper_remote, boot_dev,
                orig_boot_bytes, padded_new_boot,
                block_scratch, remote_dir, bind, event,
                limited=(board == "doebrite"),
                physical_offsets=boot_good_offsets,
                use_logical=bool(boot_bb["offsets"]),
            )
            if switch_slot:
                slot_dirty = True
                misc_entry = next(p for p in inventory if p["name"] == "misc")
                misc_dev = f"/dev/mtd/mtd{misc_entry['index']}"
                bind()
                if board == "doebrite":
                    import doebrite_bootchain
                    doebrite_bootchain.activate_slot_stable(sess.shell, mtd_helper_remote, misc_dev, target)
                else:
                    sess.shell(f"{mtd_helper_remote} bcb-activate {misc_dev} {target}")
                    if sess.shell("/sbin/crumpet-active-slot.sh") != target:
                        raise RuntimeError(f"Failed to activate slot {target}")
                event("slot-activated", active_slot=target)
            if not args.no_poweroff:
                finish_install.finish(sess.adb)
                powered_off = True
        except BaseException as err:
            if powered_off:
                raise
            event("write-failed", error=str(err))
            rb_errors = []
            if slot_dirty:
                try:
                    bind()
                    misc_entry = next(p for p in inventory if p["name"] == "misc")
                    misc_dev = f"/dev/mtd/mtd{misc_entry['index']}"
                    if sess.shell("/sbin/crumpet-active-slot.sh") != active:
                        sess.shell(f"{mtd_helper_remote} bcb-select {misc_dev} {active}")
                    if sess.shell("/sbin/crumpet-active-slot.sh") != active:
                        raise RuntimeError("Could not restore original active slot")
                    event("rollback-slot-verified", active_slot=active)
                except BaseException as rb_err:
                    rb_errors.append(f"slot: {rb_err}")
            if boot_dirty:
                try:
                    assert_live_bad_blocks(
                        sess.shell, mtd_helper_remote, boot_dev, boot_entry["size"],
                        boot_bb["offsets"], f"boot_{target}",
                    )
                    _write_mtd_blocks(
                        sess, mtd_helper_remote, boot_dev,
                        None, orig_boot_bytes,
                        block_scratch, remote_dir, bind, event,
                        limited=(board == "doebrite"),
                        physical_offsets=boot_good_offsets,
                        use_logical=bool(boot_bb["offsets"]),
                    )
                    event("rollback-boot-verified", partition=f"boot_{target}", sha256=orig_boot_sha)
                except BaseException as rb_err:
                    rb_errors.append(f"boot_{target}: {rb_err}")
            if gpt_dirty and orig_gpt_bytes is not None:
                try:
                    if not orig_gpt_sha or sha(orig_gpt_bytes) != orig_gpt_sha:
                        raise ValueError("Doebrite GPT rollback snapshot SHA-256 mismatch")
                    bind()
                    mtd0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
                    mtd0_dev = f"/dev/mtd/mtd{mtd0_entry['index']}"
                    gpt_src = work / "restore-brhgptpl_0.bin"
                    gpt_src.write_bytes(orig_gpt_bytes)
                    _upload_verified(sess, gpt_src, f"{remote_dir}/restore-gpt.bin", orig_gpt_sha)
                    sess.shell(f"{mtd_helper_remote} write {mtd0_dev} 0 {remote_dir}/restore-gpt.bin")
                    sess.shell(f"{mtd_helper_remote} read {mtd0_dev} 0 {len(orig_gpt_bytes)} {remote_dir}/restore-gpt-rb.bin")
                    if sess.shell("sha256sum " + shlex.quote(f"{remote_dir}/restore-gpt-rb.bin")).split()[0] != orig_gpt_sha:
                        raise RuntimeError("GPT rollback readback mismatch")
                    event("rollback-gpt-verified", sha256=orig_gpt_sha)
                except BaseException as rb_err:
                    rb_errors.append(f"brhgptpl_0: {rb_err}")
            if bcb_dirty:
                try:
                    bcb_src = work / "bootchain" / "original-bcb-page.bin"
                    if not bcb_src.is_file():
                        raise FileNotFoundError(f"Missing Doebrite BCB page snapshot: {bcb_src}")
                    if not orig_bcb_sha256:
                        raise ValueError("Missing persisted BCB snapshot SHA-256; refusing unverified BCB restore")
                    bcb_raw = bcb_src.read_bytes()
                    if len(bcb_raw) != 4096 or bcb_raw[0x360:0x365] != b"\x00ABB\x01":
                        raise ValueError("Invalid Doebrite BCB page snapshot")
                    if sha(bcb_raw) != orig_bcb_sha256:
                        raise ValueError("Doebrite BCB page snapshot SHA-256 mismatch")
                    bind()
                    misc_entry = next(p for p in inventory if p["name"] == "misc")
                    misc_dev = f"/dev/mtd/mtd{misc_entry['index']}"
                    _upload_verified(sess, bcb_src, f"{remote_dir}/restore-bcb-page.bin", orig_bcb_sha256)
                    sess.shell(f"{mtd_helper_remote} bcb-write-page {misc_dev} {remote_dir}/restore-bcb-page.bin")
                    sess.shell(f"{mtd_helper_remote} bcb-read-page {misc_dev} {remote_dir}/restore-bcb-rb.bin")
                    if sess.shell("sha256sum " + shlex.quote(f"{remote_dir}/restore-bcb-rb.bin")).split()[0] != orig_bcb_sha256:
                        raise RuntimeError("BCB page rollback full-page readback mismatch")
                    status = sess.shell(f"{mtd_helper_remote} bcb-status {misc_dev}")
                    exp_a, exp_b = f"slot_a={bcb_raw[0x365]:02x}", f"slot_b={bcb_raw[0x366]:02x}"
                    if exp_a not in status or exp_b not in status:
                        raise RuntimeError(f"BCB page rollback mismatch: {status!r}")
                    event("rollback-bcb-verified", sha256=orig_bcb_sha256)
                except BaseException as rb_err:
                    rb_errors.append(f"bcb: {rb_err}")
            if crumpet_bc_dirty and orig_crumpet_boot0 is not None and orig_crumpet_tee1 is not None:
                try:
                    if (not orig_crumpet_boot0_sha or sha(orig_crumpet_boot0) != orig_crumpet_boot0_sha
                            or not orig_crumpet_tee1_sha or sha(orig_crumpet_tee1) != orig_crumpet_tee1_sha):
                        raise ValueError("Crumpet bootchain rollback snapshot SHA-256 mismatch")
                    mtd0_entry = next(p for p in inventory if p["name"] == "brhgptpl_0")
                    tee1_entry = next(p for p in inventory if p["name"] == "tee1")
                    mtd0_dev = f"/dev/mtd/mtd{mtd0_entry['index']}"
                    tee1_dev = f"/dev/mtd/mtd{tee1_entry['index']}"
                    assert_live_bad_blocks(sess.shell, mtd_helper_remote, mtd0_dev, mtd0_entry["size"], [], "brhgptpl_0")
                    assert_live_bad_blocks(sess.shell, mtd_helper_remote, tee1_dev, tee1_entry["size"], tee1_bb["offsets"], "tee1")
                    _write_mtd_blocks(
                        sess, mtd_helper_remote, mtd0_dev,
                        None, orig_crumpet_boot0, block_scratch, remote_dir, bind, event,
                    )
                    _write_mtd_blocks(
                        sess, mtd_helper_remote, tee1_dev,
                        None, orig_crumpet_tee1, block_scratch, remote_dir, bind, event,
                        physical_offsets=tee1_good_offsets,
                        use_logical=tee1_has_bad,
                    )
                    event("rollback-bootchain-verified",
                          boot0_sha256=orig_crumpet_boot0_sha, tee1_sha256=orig_crumpet_tee1_sha)
                except BaseException as rb_err:
                    rb_errors.append(f"bootchain: {rb_err}")
            if rb_errors:
                raise RuntimeError(
                    f"{mode_label} installation failed ({err}) and ROLLBACK INCOMPLETE ({'; '.join(rb_errors)}). "
                    f"Keep RAM recovery powered!"
                ) from err
            raise RuntimeError(
                f"{mode_label} installation failed ({err}). Original boot_{target} and slot {active.upper()} were restored."
            ) from err

        event(
            "ota-block-complete" if ota_only else "root-adb-complete",
            target=target,
            switch_slot=switch_slot,
            transport=build_manifest["root_adb_transport"],
            amazon_ota_block_requested=block_ota,
            ota_overlays_configured=build_manifest["ota_overlays_configured"],
            ota_protection_runtime_verified=False,
            blocked_ota_files=build_manifest["blocked_ota_files"],
        )
    finally:
        try:
            sess.shell(
                f"rm -rf {remote_dir}; "
                f"[ -f {LOCK}/owner ] && [ \"$(cat {LOCK}/owner)\" = {token} ] && rm -f {LOCK}/owner && rmdir {LOCK}"
            )
        except (OSError, subprocess.SubprocessError):
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF")
    parser.add_argument("--work", type=Path, help="new private backup/output directory")
    parser.add_argument("--adb-public-key", type=Path, help="path to host adbkey.pub to authorize")
    parser.add_argument("--slot", default="auto", choices=("auto", "active", "inactive", "a", "b"))
    parser.add_argument("--expect-active-slot", choices=("a", "b"))
    parser.add_argument("--expect-target-slot", choices=("a", "b"), help="abort if target selection differs from the confirmed preview")
    parser.add_argument("--usb-only", action="store_true", help="disable WLAN tcp/5555 (default: USB + WLAN tcp/5555)")
    parser.add_argument("--no-block-ota", action="store_true", help="do not block Stock FireOS Amazon OTA services in the boot RAM overlay")
    parser.add_argument("--ota-block-only", action="store_true", help="install only the Stock FireOS Amazon OTA blocker RAM overlay (no Root-ADB)")
    parser.add_argument("--donor-dir", type=Path, help="directory containing verified NS6548 donor files")
    parser.add_argument("--donor-ota", type=Path, help="local Fire OS 6.5.4.8 (NS6548/3252) OTA file")
    parser.add_argument("--download-donor", action="store_true")
    parser.add_argument("--skip-bootchain", action="store_true", help="skip install_bootchain --ensure step")
    parser.add_argument("--no-poweroff", action="store_true", help="skip unmount/poweroff after writing")
    parser.add_argument("--check-assets", action="store_true", help="validate bundled Root-ADB/OTA-blocker assets (and optional --adb-public-key) offline")
    parser.add_argument("--inspect-json", action="store_true", help="inspect connected recovery slots and print JSON summary")
    parser.add_argument("--unknown-adbd-dir", type=Path, help="directory to save generic unknown Stock FireOS sbin/adbd files during --inspect-json")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args()

    if args.ota_block_only and args.no_block_ota:
        parser.error("--ota-block-only cannot be combined with --no-block-ota")
    if args.ota_block_only and args.usb_only:
        parser.error("--ota-block-only cannot be combined with --usb-only")

    if args.check_assets:
        manifest, _, _ = load_assets(ASSETS_DIR)
        if args.adb_public_key:
            validate_adb_public_key(args.adb_public_key.read_bytes())
        print(f"Root-ADB assets verified ({len(manifest['adbd_patches'])} adbd profile(s))")
        return

    if args.inspect_json:
        try:
            info = inspect_device(
                args.adb,
                args.serial,
                args.slot,
                ASSETS_DIR,
                ota_only=bool(args.ota_block_only),
                soft_status=bool(args.ota_block_only),
                unknown_adbd_dir=None if args.ota_block_only else (args.unknown_adbd_dir or ROOT / "private-backups"),
            )
        except ValueError as err:
            sys.exit(str(err))
        print(json.dumps(info, indent=2))
        return

    if not args.work:
        parser.error("--work is required")
    if not args.ota_block_only and not args.adb_public_key:
        parser.error("--adb-public-key is required unless --ota-block-only is set")
    if args.execute and not args.yes:
        parser.error("--execute requires --yes")
    install_live(args)


if __name__ == "__main__":
    main()
