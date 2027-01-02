#!/usr/bin/env python3
"""Read-only diagnostic report generator for Echo MT8167 devices."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import zlib
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from build_echo_fastboot import be32, cpio_entries, fdt_properties, newc_record  # noqa: E402
from firmware_formats import idme_records, serialize_fdt  # noqa: E402
import lk_profiles  # noqa: E402

SAFE_IDME_FIELDS = frozenset({
    "board_id",
    "product_name",
    "fos_flags",
    "dev_flags",
    "usr_flags",
    "bootmode",
    "postmode",
    "bootcount",
    "config_name",
    "model_name",
    "hw_rev",
})

# Factory-default IDME values compiled verbatim into stock LK images. Still zeroed in
# sanitized output, but not leak-search patterns: they would match every stock LK.
STOCK_IDME_DEFAULT_SHA256 = {
    "bt_mfg": "2eaf382c988e5e62bda33a3bd099bd1dc5b5fa24810ac3c9cd9f67632208e2d3",
    "wifi_mfg": "2894bb81ddc70e2d4cac394fa06004fede13c3b80728a531fcb6ab52b5f1873e",
    "charger_det": "7e071fd9b023ed8f18458a73613a0834f6220bd5cc50357ba3493c6040a9ea8c",  # "00000000"
}

SENSITIVE_KEY_TOKENS = (
    "serial",
    "mac",
    "dsn",
    "meid",
    "imei",
    "token",
    "secret",
    "unlock_code",
    "pass",
    "psk",
    "key",
    "device_type_id",
    "aladdin",
)

GENERIC_PLACEHOLDER_SERIALS = frozenset({
    "0123456789abcdef",
    "unknown",
    "none",
})

MTK_HEADER_MAGIC = 0x58881688
BOOT0_GPT_HEADER_OFF = 0x3000
BOOT0_GPT_MAX_END = 0x8000
BOOT0_GPT_ENTRY_STRIDE = 128

PRIVACY_SANITIZED_MARKER = b"ECHO_PRIVACY_SANITIZED_DO_NOT_FLASH"
SANBOOT_MAGIC = b"SANBOOT!"
DOEBRITE_PAYLOAD_OFFSET = 0x100000
DOEBRITE_STAGING_ADDR = 0x45000000

QUALIFIED_GETVAR_PREFIXES = frozenset({
    "partition-type",
    "partition-size",
    "has-slot",
    "slot-successful",
    "slot-unbootable",
    "slot-retry-count",
    "is-logical",
})

LK_BUILD_RE = re.compile(rb"[0-9a-fA-F]{7,12}-20[0-9]{6}_[0-9]{6}")
GENERIC_BUILD_TS_RE = re.compile(rb"20[12][0-9]{5}_[0-9]{6}")
MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
COMPACT_MAC_RE = re.compile(r"(?i)\b((?:bt_?|wifi_?|wlan_?|eth_?)?mac(?:_addr)?\s*[:=]\s*)([0-9a-f]{12})\b")
DSN_RE = re.compile(r"\bG0[0-9A-Z]{14}\b")
BIN_DSN_RE = re.compile(rb"(?<![0-9A-Za-z])G0[0-9A-Z]{14}(?![0-9A-Za-z])")
BIN_MAC_RE = re.compile(rb"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])")
BIN_COMPACT_MAC_RE = re.compile(rb"(?i)(?<![0-9a-z_])(?:bt_?|wifi_?|wlan_?|eth_?)?mac(?:_addr)?\s*[:=]\s*[0-9a-f]{12}(?![0-9a-f])")
PUBKEY_LEAK_RE = re.compile(r"(?:ssh-rsa\s+[A-Za-z0-9+/=]{20,}|QAAA[A-Za-z0-9+/=]{20,})")
BIN_PUBKEY_LEAK_RE = re.compile(rb"(?:ssh-rsa\s+[A-Za-z0-9+/=]{20,}|QAAA[A-Za-z0-9+/=]{20,})")
INITRD_RE = re.compile(r"\binitrd=(0x[0-9a-fA-F]+|\d+),(0x[0-9a-fA-F]+|\d+)\b")
CMDLINE_SERIAL_RE = re.compile(r'(androidboot\.serialno=)([^\s"]+)')
PROP_SERIAL_RE = re.compile(r"(\[(?:ro\.serialno|ro\.boot\.serialno|persist\.sys\.serialno)\]: \[)([^\]]*)(\])")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    return any(tok in low for tok in SENSITIVE_KEY_TOKENS)


def _decode_printable(raw: bytes) -> str:
    stripped = raw.rstrip(b"\x00")
    try:
        text = stripped.decode("ascii")
        if all(32 <= ord(ch) <= 126 for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    return "0x" + raw.hex()


def _add_secret_variants(target: Set[str], text: str) -> None:
    s = text.strip()
    if len(s) < 6 or s.lower() in GENERIC_PLACEHOLDER_SERIALS:
        return
    target.add(s)
    compact = re.sub(r"[:-]", "", s)
    if len(compact) == 12 and re.fullmatch(r"[0-9a-fA-F]{12}", compact):
        target.add(compact)
        target.add(":".join(compact[i:i + 2] for i in range(0, 12, 2)))
        target.add("-".join(compact[i:i + 2] for i in range(0, 12, 2)))


def collect_idme_secrets(idme_bytes: Optional[bytes]) -> Set[str]:
    """Extract sensitive literal strings from raw idme_nand so logs can be scrubbed."""
    secrets: Set[str] = set()
    if not idme_bytes:
        return secrets
    try:
        records = idme_records(idme_bytes)
    except Exception:
        return secrets
    for name, rec in records.items():
        if name in SAFE_IDME_FIELDS:
            continue
        raw = rec.get("value", b"").rstrip(b"\x00")
        if _sha256(raw) == STOCK_IDME_DEFAULT_SHA256.get(name):
            continue
        try:
            text = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            continue
        if len(text) >= 6 and all(32 <= ord(ch) <= 126 for ch in text):
            _add_secret_variants(secrets, text)
    return secrets


def scrub_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Redact serial numbers, MAC addresses, DSNs, and explicit secret literals from text."""
    out = text
    for secret in sorted({s for s in extra_secrets if s and len(s) >= 6}, key=len, reverse=True):
        if secret.lower() in GENERIC_PLACEHOLDER_SERIALS:
            continue
        out = re.sub(re.escape(secret), "<REDACTED>", out, flags=re.IGNORECASE)

    def _mask_cmdline(match: re.Match) -> str:
        val = match.group(2)
        if val.lower() in GENERIC_PLACEHOLDER_SERIALS:
            return match.group(0)
        return match.group(1) + "<REDACTED>"

    def _mask_prop(match: re.Match) -> str:
        val = match.group(2)
        if not val or val.lower() in GENERIC_PLACEHOLDER_SERIALS:
            return match.group(0)
        return match.group(1) + "<REDACTED>" + match.group(3)

    out = CMDLINE_SERIAL_RE.sub(_mask_cmdline, out)
    out = PROP_SERIAL_RE.sub(_mask_prop, out)
    out = MAC_RE.sub("<REDACTED_MAC>", out)
    out = COMPACT_MAC_RE.sub(r"\1<REDACTED_MAC>", out)
    out = DSN_RE.sub("<REDACTED_DSN>", out)
    return out


def parse_getvar_info_line(line: str) -> Tuple[Optional[str], Optional[str]]:
    """Split a Fastboot INFO line into (key, value), allowing colons in keys only for known prefixes."""
    body = line
    if body.startswith("(bootloader)"):
        body = body[len("(bootloader)"):].strip()
    if ":" not in body:
        return None, None
    first, rest = body.split(":", 1)
    first_s = first.strip()
    if first_s.lower() in QUALIFIED_GETVAR_PREFIXES and ":" in rest:
        sub, val = rest.split(":", 1)
        sub_s = sub.strip()
        if sub_s and not any(ch.isspace() for ch in sub_s):
            return f"{first_s}:{sub_s}", val.strip()
    return first_s, rest.strip()


def sanitize_fastboot(raw_fb: Optional[Dict[str, Any]], extra_secrets: Set[str]) -> Optional[Dict[str, Any]]:
    if not raw_fb:
        return None
    fb = raw_fb.get("fastboot") if isinstance(raw_fb.get("fastboot"), dict) else raw_fb
    local_secrets = set(extra_secrets)

    # Pass 1: collect ALL sensitive values first (independent of field order).
    for mapping in (fb.get("vars") or {}, fb.get("probed") or {}):
        for k, v in mapping.items():
            if _is_sensitive_key(str(k)):
                _add_secret_variants(local_secrets, str(v))
    for line in fb.get("getvar_all_lines") or []:
        k, v = parse_getvar_info_line(str(line))
        if k and v is not None and _is_sensitive_key(k):
            _add_secret_variants(local_secrets, v)

    extra_secrets.update(local_secrets)

    # Pass 2: sanitize every field using the complete secret set.
    def _clean_map(mapping: Dict[str, Any]) -> Dict[str, Any]:
        cleaned: Dict[str, Any] = {}
        for k, v in mapping.items():
            sval = str(v)
            if _is_sensitive_key(str(k)):
                cleaned[str(k)] = "<REDACTED>" if sval else ""
            else:
                cleaned[str(k)] = scrub_text(sval, local_secrets)
        return cleaned

    def _clean_opt(val: Any) -> Any:
        if isinstance(val, str):
            return scrub_text(val, local_secrets)
        return val

    vars_clean = _clean_map(fb.get("vars") or {})
    probed_clean = _clean_map(fb.get("probed") or {})
    lines_clean = []
    for line in fb.get("getvar_all_lines") or []:
        cleaned_line = str(line)
        prefix = "(bootloader) " if cleaned_line.startswith("(bootloader)") else ""
        k, _v = parse_getvar_info_line(cleaned_line)
        if k and _is_sensitive_key(k):
            cleaned_line = f"{prefix}{k}: <REDACTED>"
        else:
            cleaned_line = scrub_text(cleaned_line, local_secrets)
        lines_clean.append(cleaned_line)

    return {
        "getvar_all_status": _clean_opt(fb.get("getvar_all_status")),
        "desynced": bool(fb.get("desynced", False)),
        "product": _clean_opt(fb.get("product")),
        "lk_build_desc": _clean_opt(fb.get("lk_build_desc")),
        "unlock_status": _clean_opt(fb.get("unlock_status")),
        "board": fb.get("board"),
        "expected_lk_build": fb.get("expected_lk_build"),
        "ram_recovery_supported": fb.get("ram_recovery_supported"),
        "unsupported_reason": _clean_opt(fb.get("unsupported_reason")),
        "vars": vars_clean,
        "probed": probed_clean,
        "getvar_all_lines": lines_clean,
    }


def analyze_idme(idme_bytes: bytes) -> Dict[str, Any]:
    block_offsets: List[str] = []
    if len(idme_bytes) == 0x200000:
        for off in range(0, len(idme_bytes), 0x40000):
            if idme_bytes[off:off + 12] == b"beefdeed2.1\0":
                block_offsets.append(f"0x{off:06x}")
    elif idme_bytes[:12] == b"beefdeed2.1\0":
        block_offsets.append("0x000000")

    info: Dict[str, Any] = {
        "size_bytes": len(idme_bytes),
        "active_block_offsets": block_offsets,
    }
    try:
        records = idme_records(idme_bytes)
    except Exception as exc:
        info["parse_error"] = str(exc)
        return info

    safe_values: Dict[str, str] = {}
    field_summary: List[Dict[str, Any]] = []
    for name in sorted(records):
        rec = records[name]
        is_safe = name in SAFE_IDME_FIELDS
        if is_safe:
            safe_values[name] = _decode_printable(rec["value"])
        field_summary.append({
            "name": name,
            "bytes": rec["bytes"],
            "exported": rec["exported"],
            "permissions": oct(rec["permissions"]),
            "value": safe_values[name] if is_safe else "<REDACTED>",
        })
    info["record_count"] = len(records)
    info["safe_fields"] = safe_values
    info["fields"] = field_summary
    return info


def analyze_fdt(fdt_bytes: bytes, extra_secrets: Set[str]) -> Dict[str, Any]:
    info: Dict[str, Any] = {"size_bytes": len(fdt_bytes)}
    try:
        props = fdt_properties(fdt_bytes)
    except Exception as exc:
        info["parse_error"] = str(exc)
        return info

    root = props.get("/", {})
    compat = root.get("compatible", b"")
    if compat:
        info["compatible"] = [p.decode("ascii", "replace") for p in compat.split(b"\0") if p]
    model = root.get("model", b"")
    if model:
        info["model"] = _decode_printable(model)
    chosen = props.get("/chosen", {})
    if "bootargs" in chosen:
        info["bootargs"] = scrub_text(_decode_printable(chosen["bootargs"]), extra_secrets)
    idme_board = props.get("/idme/board_id", {}).get("value")
    if idme_board is None:
        idme_board = props.get("/idme", {}).get("board_id")
    if idme_board is not None:
        info["idme_board_id"] = _decode_printable(idme_board)
    return info


def _extract_build_strings(buf: bytes) -> List[str]:
    builds = sorted({m.group(0).decode("ascii") for m in LK_BUILD_RE.finditer(buf)})
    if not builds:
        builds = sorted({m.group(0).decode("ascii") for m in GENERIC_BUILD_TS_RE.finditer(buf)})
    return builds


def analyze_lk(lk_bytes: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "partition_size": len(lk_bytes),
        "partition_sha256": _sha256(lk_bytes),
    }
    search_buf = lk_bytes
    if len(lk_bytes) >= 0x200:
        magic, dsize = struct.unpack_from("<II", lk_bytes, 0)
        if magic == MTK_HEADER_MAGIC and 0 < dsize <= len(lk_bytes) - 0x200:
            name = lk_bytes[8:40].split(b"\0", 1)[0].decode("ascii", "replace")
            body = lk_bytes[0x200:0x200 + dsize]
            info["mtk_header"] = {
                "name": name,
                "dsize": dsize,
                "body_sha256": _sha256(body),
            }
            search_buf = body

    info["detected_build_strings"] = _extract_build_strings(search_buf)
    return info


def analyze_gpt(boot0_bytes: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "size_bytes": len(boot0_bytes),
        "sha256": _sha256(boot0_bytes),
    }
    if len(boot0_bytes) < BOOT0_GPT_MAX_END:
        info["parse_error"] = "brhgptpl_0 shorter than GPT region"
        return info
    header = boot0_bytes[BOOT0_GPT_HEADER_OFF:BOOT0_GPT_HEADER_OFF + 0x5C]
    if header[:8] != b"EFI PART":
        info["parse_error"] = "EFI PART signature not found at 0x3000"
        return info
    revision, header_size, stored_crc = struct.unpack_from("<III", header, 8)
    crc_ok = False
    if 92 <= header_size <= 4096 and BOOT0_GPT_HEADER_OFF + header_size <= BOOT0_GPT_MAX_END:
        check = bytearray(boot0_bytes[BOOT0_GPT_HEADER_OFF:BOOT0_GPT_HEADER_OFF + header_size])
        struct.pack_into("<I", check, 16, 0)
        crc_ok = (zlib.crc32(check) & 0xFFFFFFFF) == stored_crc
    entries_lba, count, stride, entries_crc = struct.unpack_from("<QIII", header, 72)
    entries_start = 0x2000 + entries_lba * 4096
    entries_end = entries_start + count * stride
    entries_crc_ok = False
    parts: List[Dict[str, Any]] = []
    if stride == BOOT0_GPT_ENTRY_STRIDE and 0 < count <= 128 and entries_end <= len(boot0_bytes):
        entries = boot0_bytes[entries_start:entries_end]
        entries_crc_ok = (zlib.crc32(entries) & 0xFFFFFFFF) == entries_crc
        for idx in range(count):
            rec = entries[idx * stride:(idx + 1) * stride]
            if rec[:16] == bytes(16):
                continue
            first, last = struct.unpack_from("<QQ", rec, 32)
            name = rec[56:128].decode("utf-16le", errors="replace").split("\0", 1)[0]
            parts.append({
                "name": name,
                "first_lba": f"0x{first:x}",
                "last_lba": f"0x{last:x}",
                "size_bytes": (last - first + 1) * 4096 if last >= first else 0,
            })
    info.update({
        "revision": f"0x{revision:x}",
        "header_crc_ok": crc_ok,
        "entries_crc_ok": entries_crc_ok,
        "partitions": parts,
    })
    by_name = {p["name"]: p for p in parts}
    if "boot_a" in by_name and "boot_b" in by_name:
        ba, bb = by_name["boot_a"], by_name["boot_b"]
        if ba["first_lba"] == bb["first_lba"]:
            info["boot_slot_layout"] = "shared-start"
        elif ba["size_bytes"] == 0x4000000 and bb["size_bytes"] == 0x4000000:
            info["boot_slot_layout"] = "expanded-64MiB"
        elif ba["size_bytes"] == 0xF40000 and bb["size_bytes"] == 0xF40000:
            info["boot_slot_layout"] = "stock-15.25MiB"
        else:
            info["boot_slot_layout"] = f"custom (boot_a={ba['size_bytes']}, boot_b={bb['size_bytes']})"
    return info


def analyze_boot_image(boot_bytes: bytes, extra_secrets: Set[str]) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "partition_size": len(boot_bytes),
        "partition_sha256": _sha256(boot_bytes),
    }
    if len(boot_bytes) < 0x800 or boot_bytes[:8] not in (b"ANDROID!", SANBOOT_MAGIC):
        info["format"] = "non-android-or-blank"
        return info
    if boot_bytes[:8] == SANBOOT_MAGIC:
        info["sanitized_diagnostic"] = True
    k_size, k_addr, r_size, r_addr, s_size, s_addr, tags_addr, page, _, os_ver = struct.unpack_from("<10I", boot_bytes, 8)
    cmdline = boot_bytes[64:576].split(b"\0", 1)[0].decode("ascii", "replace")
    info["format"] = "android-boot"
    info["page_size"] = page
    info["kernel_size"] = k_size
    info["ramdisk_size"] = r_size
    info["os_version"] = f"0x{os_ver:08x}"
    info["cmdline"] = scrub_text(cmdline, extra_secrets)
    if page == 2048 and len(boot_bytes) >= page + 512:
        info["has_mtk_kernel_header"] = (boot_bytes[page:page + 4] == bytes.fromhex("88168858"))
    elif page > 0x10000:
        info["format"] = "doebrite-stage2-container"
    return info


def analyze_tee(tee_bytes: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "partition_size": len(tee_bytes),
        "partition_sha256": _sha256(tee_bytes),
    }
    blocks: Dict[str, str] = {}
    for idx in (0, 1, 2, 3, 4, 11):
        start = idx * 0x40000
        if start + 0x40000 <= len(tee_bytes):
            blocks[f"block{idx}"] = _sha256(tee_bytes[start:start + 0x40000])
    if blocks:
        info["block_sha256"] = blocks
    return info


def _adb_capture(adb_prefix: List[str], *parts: str, timeout: int = 30) -> Optional[bytes]:
    try:
        proc = subprocess.run(adb_prefix + list(parts), capture_output=True, timeout=timeout, check=False)
        if proc.returncode == 0:
            return proc.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def probe_recovery_readonly(adb_path: str, serial: str, extra_secrets: Set[str]) -> Tuple[Dict[str, Any], Optional[bytes], Optional[bytes]]:
    """Collect read-only recovery diagnostics over ADB. Returns (info, idme_bytes, fdt_bytes)."""
    adb = [adb_path, "-s", serial]
    info: Dict[str, Any] = {}

    for key, cmd in (
        ("device", "getprop ro.product.device"),
        ("recovery_version", "getprop ro.echo.recovery"),
        ("readonly_mode", "getprop ro.echo.readonly"),
        ("active_slot", "/sbin/crumpet-active-slot.sh"),
        ("bcb_status", "/sbin/crumpet-bcb.sh status"),
        ("kernel", "uname -a"),
    ):
        raw = _adb_capture(adb, "shell", cmd)
        if raw is not None:
            info[key] = scrub_text(raw.decode("utf-8", "replace").strip(), extra_secrets)

    is_readonly = info.get("readonly_mode") == "1"
    cmdline_raw = _adb_capture(adb, "exec-out", "cat /proc/cmdline")
    if cmdline_raw:
        info["cmdline"] = scrub_text(cmdline_raw.decode("utf-8", "replace").strip(), extra_secrets)

    if not is_readonly and info:
        ubi_script = (
            "for v in /sys/class/ubi/ubi*_*; do "
            "[ -r \"$v/name\" ] || continue; "
            "n=$(cat \"$v/name\"); "
            "t=$(cat \"$v/type\" 2>/dev/null || true); "
            "s=$(cat \"$v/data_bytes\" 2>/dev/null || true); "
            "echo \"${v##*/}: name=$n type=$t data_bytes=$s\"; "
            "done"
        )
        ubi_raw = _adb_capture(adb, "exec-out", "sh -c " + shlex.quote(ubi_script))
        if ubi_raw:
            lines = [scrub_text(line.strip(), extra_secrets) for line in ubi_raw.decode("utf-8", "replace").splitlines() if line.strip()]
            if lines:
                info["ubi_volumes"] = lines

        # Read-only build.prop inspection for system_a / system_b without touching userdata/persist.
        slot_os: Dict[str, Any] = {}
        try:
            for slot in ("a", "b"):
                probe_script = (
                    f"blk=$(readlink -f /dev/block/crumpet/system_{slot} 2>/dev/null || true); "
                    "[ -b \"$blk\" ] || exit 0; "
                    "mp=$(mktemp -d /tmp/diag-sys.XXXXXX); "
                    "if mount -t squashfs -o ro \"$blk\" \"$mp\" 2>/dev/null; then "
                    "  for f in \"$mp/system/build.prop\" \"$mp/build.prop\" \"$mp/etc/os-release\"; do "
                    "    if [ -r \"$f\" ]; then "
                    "      echo \"FILE:$f\"; "
                    "      grep -E '^(ro\\.build\\.fingerprint|ro\\.build\\.version\\.incremental|ro\\.build\\.date|ro\\.product\\.device|ro\\.product\\.name|PRETTY_NAME|VERSION_ID|ID)=' \"$f\" 2>/dev/null || true; "
                    "    fi; "
                    "  done; "
                    "  umount \"$mp\" 2>/dev/null || true; "
                    "fi; "
                    "rmdir \"$mp\" 2>/dev/null || true"
                )
                raw = _adb_capture(adb, "exec-out", "sh -c " + shlex.quote(probe_script), timeout=20)
                if raw:
                    lines = [scrub_text(ln.strip(), extra_secrets) for ln in raw.decode("utf-8", "replace").splitlines() if ln.strip()]
                    if lines:
                        slot_os[f"system_{slot}"] = lines
        finally:
            cleanup_script = (
                "for mp in /tmp/diag-sys.*; do "
                "[ -d \"$mp\" ] || continue; "
                "umount \"$mp\" 2>/dev/null || true; "
                "rmdir \"$mp\" 2>/dev/null || true; "
                "done"
            )
            _adb_capture(adb, "exec-out", "sh -c " + shlex.quote(cleanup_script), timeout=15)
            mounts_raw = _adb_capture(adb, "exec-out", "cat /proc/mounts", timeout=15)
            mount_lines = [
                ln.split()
                for ln in (mounts_raw.decode("utf-8", "replace").splitlines() if mounts_raw else [])
                if ln.strip()
            ]
            if not mount_lines or not all(
                len(parts) == 6 and parts[1].startswith("/") and parts[4].isdigit() and parts[5].isdigit()
                for parts in mount_lines
            ):
                raise RuntimeError("Could not verify /proc/mounts cleanup after system slot diagnostics")
            if any(parts[1].startswith("/tmp/diag-sys.") for parts in mount_lines):
                raise RuntimeError("Diagnostic mountpoint /tmp/diag-sys.* remained mounted after system slot probe")
        if slot_os:
            info["system_slots"] = slot_os

    idme_bytes: Optional[bytes] = None
    mtd_raw = _adb_capture(adb, "exec-out", "cat /proc/mtd")
    if mtd_raw:
        mtd_text = mtd_raw.decode("utf-8", "replace")
        m = re.search(r'^mtd(\d+):\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+"idme_nand"', mtd_text, re.MULTILINE)
        if m:
            idme_bytes = _adb_capture(adb, "exec-out", f"cat /dev/mtd/mtd{m.group(1)}", timeout=60)

    fdt_bytes = _adb_capture(adb, "exec-out", "cat /sys/firmware/fdt", timeout=30)
    return info, idme_bytes, fdt_bytes


def _probe_adb_raw_idme(adb_path: str, serial: str) -> Optional[bytes]:
    """Read raw idme_nand in-memory over ADB without writing it to disk."""
    adb = [adb_path, "-s", serial]
    mtd_raw = _adb_capture(adb, "exec-out", "cat /proc/mtd")
    if not mtd_raw:
        return None
    mtd_text = mtd_raw.decode("utf-8", "replace")
    m = re.search(r'^mtd(\d+):\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+"idme_nand"', mtd_text, re.MULTILINE)
    if not m:
        return None
    return _adb_capture(adb, "exec-out", f"cat /dev/mtd/mtd{m.group(1)}", timeout=60)


def _scrub_bytes_inplace(buf: bytearray, extra_secrets: Iterable[str]) -> bool:
    """Zero any ASCII/case-insensitive occurrences of explicit secret literals in a binary buffer."""
    modified = False
    for secret in sorted({s for s in extra_secrets if s and len(s) >= 6}, key=len, reverse=True):
        if secret.lower() in GENERIC_PLACEHOLDER_SERIALS:
            continue
        pat = re.compile(re.escape(secret.encode("ascii", "ignore")), re.IGNORECASE)
        for m in pat.finditer(buf):
            buf[m.start():m.end()] = b"\x00" * (m.end() - m.start())
            modified = True
    return modified


def _is_private_fdt_prop(node: str, key: str) -> bool:
    """Return True if an FDT property holds private IDME or hardware-specific devinfo data."""
    if node == "/idme":
        return key not in SAFE_IDME_FIELDS
    if node.startswith("/idme/"):
        field = node[len("/idme/"):].split("/", 1)[0]
        return field not in SAFE_IDME_FIELDS and key != "permission"
    if node == "/chosen" and key in ("atag,devinfo", "echomuse,lk-device-data", "echomuse,preloader-atags"):
        return True
    return False


def _verify_fdt_sanitized(fdt_bytes: bytes) -> bool:
    """Re-parse a sanitized FDT and verify no non-zero private IDME or devinfo values remain."""
    try:
        nodes = fdt_properties(fdt_bytes)
    except Exception:
        return False
    for path, props in nodes.items():
        for key, val in props.items():
            if _is_private_fdt_prop(path, key) and any(b != 0 for b in val):
                return False
    return True


def _reconstruct_idme_block(records: Dict[str, Dict[str, Any]], block_size: int) -> bytes:
    """Rebuild a clean IDME v2.1 block with allowlisted values and zeroed private values (no slack data)."""
    ordered = sorted(records.items(), key=lambda kv: kv[1]["offset"])
    buf = bytearray()
    buf.extend(b"beefdeed2.1\0")
    buf.extend(struct.pack("<I", len(ordered)))
    for name, rec in ordered:
        val = rec["value"] if name in SAFE_IDME_FIELDS else (b"\x00" * rec["bytes"])
        if len(val) != rec["bytes"]:
            raise ValueError(f"IDME length mismatch for {name}")
        buf.extend(name.encode("ascii").ljust(16, b"\x00"))
        buf.extend(struct.pack("<III", rec["bytes"], rec["exported"], rec["permissions"]))
        buf.extend(val)
        pad = (-len(buf)) % 4
        buf.extend(bytes(pad))
    if len(buf) > block_size:
        raise ValueError("Reconstructed IDME block exceeds erase block size")
    return bytes(buf).ljust(block_size, b"\xff")


def sanitize_idme_bytes(idme_bytes: bytes) -> Tuple[bytes, bool]:
    """Reconstruct a clean, length-preserving sanitized idme_nand from validated active records only."""
    try:
        records = idme_records(idme_bytes)
    except Exception:
        return b"", False
    if len(idme_bytes) == 0x200000:
        active_offsets = [
            off for off in range(0, len(idme_bytes), 0x40000)
            if idme_bytes[off:off + 12] == b"beefdeed2.1\0"
        ]
        if not active_offsets:
            return b"", False
        out = bytearray(b"\xff" * len(idme_bytes))
        try:
            clean_block = _reconstruct_idme_block(records, 0x40000)
        except Exception:
            return b"", False
        for off in active_offsets:
            out[off:off + 0x40000] = clean_block
    else:
        try:
            out = bytearray(_reconstruct_idme_block(records, len(idme_bytes)))
        except Exception:
            return b"", False
    if len(out) >= 0x40000 and out[-64:] == b"\xff" * 64:
        out[-64:] = PRIVACY_SANITIZED_MARKER.ljust(64, b"\x00")
    result = bytes(out)
    try:
        recheck = idme_records(result)
    except Exception:
        return b"", False
    for name, rec in recheck.items():
        if name not in SAFE_IDME_FIELDS and any(b != 0 for b in rec["value"]):
            return b"", False
    return result, True


def sanitize_fdt_bytes(fdt_bytes: bytes, extra_secrets: Iterable[str] = ()) -> Tuple[bytes, bool]:
    """Return a valid sanitized FDT with private /idme/** values & atag,devinfo zeroed and bootargs scrubbed."""
    try:
        nodes = fdt_properties(fdt_bytes)
    except Exception:
        return b"", False
    secrets = list(extra_secrets)
    for path, props in nodes.items():
        for key, val in list(props.items()):
            if _is_private_fdt_prop(path, key):
                props[key] = b"\x00" * len(val)
            elif path == "/chosen" and key == "bootargs":
                cleaned = scrub_text(val.rstrip(b"\x00").decode("ascii", "replace"), secrets)
                props[key] = cleaned.encode("ascii", "replace") + b"\x00"
            elif secrets:
                buf = bytearray(val)
                if _scrub_bytes_inplace(buf, secrets):
                    props[key] = bytes(buf)
    try:
        rebuilt = serialize_fdt(fdt_bytes, nodes)
    except Exception:
        return b"", False
    if not _verify_fdt_sanitized(rebuilt):
        return b"", False
    return rebuilt, True


def _sanitize_fdt_inplace(buf: bytearray, fdt_off: int, fdt_size: int, extra_secrets: Iterable[str]) -> Tuple[bool, bool]:
    """Zero private /idme/** properties, atag,devinfo & scrub bootargs in-place. Returns (ok, modified)."""
    fdt = bytes(buf[fdt_off:fdt_off + fdt_size])
    if len(fdt) < 40 or fdt[:4] != b"\xd0\x0d\xfe\xed" or be32(fdt, 4) != fdt_size:
        return False, False
    try:
        fdt_properties(fdt)
    except Exception:
        return False, False
    struct_off, strings_off = be32(fdt, 8), be32(fdt, 12)
    struct_size, strings_size = be32(fdt, 36), be32(fdt, 32)
    if struct_off + struct_size > fdt_size or strings_off + strings_size > fdt_size:
        return False, False
    path: List[str] = []
    offset = struct_off
    end_struct = struct_off + struct_size
    modified = False
    saw_end = False
    secrets = list(extra_secrets)
    while offset + 4 <= end_struct:
        token = be32(fdt, offset)
        offset += 4
        if token == 1:
            end = fdt.find(b"\0", offset, end_struct)
            if end < 0:
                return False, False
            name = fdt[offset:end].decode("utf-8", "replace")
            offset = (end + 4) & ~3
            if name:
                path.append(name)
        elif token == 2:
            if path:
                path.pop()
        elif token == 3:
            if offset + 8 > end_struct:
                return False, False
            length, nameoff = be32(fdt, offset), be32(fdt, offset + 4)
            offset += 8
            if nameoff >= strings_size or offset + length > end_struct:
                return False, False
            end = fdt.find(b"\0", strings_off + nameoff, strings_off + strings_size)
            if end < 0:
                return False, False
            key = fdt[strings_off + nameoff:end].decode("utf-8", "replace")
            node = "/" + "/".join(path)
            val_abs = fdt_off + offset
            if _is_private_fdt_prop(node, key):
                if any(b != 0 for b in buf[val_abs:val_abs + length]):
                    buf[val_abs:val_abs + length] = b"\x00" * length
                    modified = True
            elif node == "/chosen" and key == "bootargs":
                raw_txt = bytes(buf[val_abs:val_abs + length]).rstrip(b"\x00").decode("ascii", "replace")
                cleaned = scrub_text(raw_txt, secrets).encode("ascii", "replace")
                if cleaned != raw_txt.encode("ascii", "replace"):
                    fitted = cleaned[:max(0, length - 1)].ljust(length, b"\x00")
                    buf[val_abs:val_abs + length] = fitted
                    modified = True
            elif secrets and length > 0:
                slice_buf = bytearray(buf[val_abs:val_abs + length])
                if _scrub_bytes_inplace(slice_buf, secrets):
                    buf[val_abs:val_abs + length] = slice_buf
                    modified = True
            offset = (offset + length + 3) & ~3
        elif token == 4:
            pass
        elif token == 9:
            saw_end = True
            break
        else:
            return False, False
    if not saw_end or not _verify_fdt_sanitized(bytes(buf[fdt_off:fdt_off + fdt_size])):
        return False, False
    return True, modified


def _sanitize_embedded_fdts(buf: bytearray, start: int, end: int, extra_secrets: Iterable[str]) -> Tuple[bool, bool]:
    """Scan [start:end] for embedded FDT blobs and sanitize them in-place. Fails closed on malformed FDT."""
    modified = False
    search_pos = start
    while search_pos < end:
        idx = buf.find(b"\xd0\x0d\xfe\xed", search_pos, end)
        if idx < 0:
            break
        if idx + 40 <= end:
            totalsize = be32(buf, idx + 4)
            version = be32(buf, idx + 20)
            last_comp = be32(buf, idx + 24)
            if version in (16, 17) and last_comp == 16:
                if not (0x40 <= totalsize <= end - idx):
                    return False, False
                ok, fdt_mod = _sanitize_fdt_inplace(buf, idx, totalsize, extra_secrets)
                if not ok:
                    return False, False
                if fdt_mod:
                    modified = True
                search_pos = idx + ((totalsize + 3) & ~3)
                continue
        search_pos = idx + 4
    return True, modified


def sanitize_tee1_bytes(tee1_bytes: bytes, extra_secrets: Iterable[str] = ()) -> Tuple[bytes, bool, bool]:
    """Sanitize any embedded /idme/** FDT, atag,devinfo, or secret literals in tee1. Fails closed on parse errors."""
    out = bytearray(tee1_bytes)
    ok, modified = _sanitize_embedded_fdts(out, 0, len(out), extra_secrets)
    if not ok:
        return b"", False, False
    if _scrub_bytes_inplace(out, extra_secrets):
        modified = True
    if modified and len(out) >= 0x1000 and out[-64:] in (b"\xff" * 64, b"\x00" * 64):
        out[-64:] = PRIVACY_SANITIZED_MARKER.ljust(64, b"\x00")
    return bytes(out), True, modified


def _is_sensitive_cpio_entry(name: str) -> bool:
    low = name.lstrip("./").lower()
    return (
        low == "root-adb/host-adb.pub"
        or low.endswith("/host-adb.pub")
        or low == "adb_keys"
        or low.endswith("/adb_keys")
        or low.endswith(".pub")
    )


def _sanitize_gzip_ramdisk(gz_bytes: bytes, extra_secrets: Iterable[str]) -> Tuple[bytes, bool, bool]:
    """Decompress, sanitize, repack, and independently verify a gzip newc CPIO ramdisk. Fails closed."""
    secrets = [s for s in {x.strip() for x in extra_secrets if x and len(x.strip()) >= 6}
               if s.lower() not in GENERIC_PLACEHOLDER_SERIALS]
    try:
        raw_cpio = gzip.decompress(gz_bytes)
        entries = list(cpio_entries(raw_cpio))
    except Exception:
        return b"", False, False
    if not entries:
        return b"", False, False

    needs_rebuild = False
    for name, data_off, data_len in entries:
        if _is_sensitive_cpio_entry(name):
            needs_rebuild = True
            break
        data = raw_cpio[data_off:data_off + data_len]
        if any(re.search(re.escape(s.encode("ascii", "ignore")), data, re.IGNORECASE) for s in secrets):
            needs_rebuild = True
            break

    out_gz = gz_bytes
    if needs_rebuild:
        try:
            rebuilt = bytearray()
            for name, data_off, data_len in entries:
                name_enc = name.encode("utf-8") + b"\0"
                hdr_off = data_off - ((110 + len(name_enc) + 3) & ~3)
                mode = int(raw_cpio[hdr_off + 14:hdr_off + 22].decode("ascii"), 16)
                data = raw_cpio[data_off:data_off + data_len]
                if _is_sensitive_cpio_entry(name):
                    data = b"<REDACTED_HOST_ADB_PUB>\n"
                elif secrets:
                    dbuf = bytearray(data)
                    if _scrub_bytes_inplace(dbuf, secrets):
                        data = bytes(dbuf)
                rebuilt.extend(newc_record(name, data, mode))
            rebuilt.extend(newc_record("TRAILER!!!", b"", 0))
            out_gz = gzip.compress(bytes(rebuilt), compresslevel=9, mtime=0)
        except Exception:
            return b"", False, False

    # Independent verification: decompress & inspect every entry of the final ramdisk.
    try:
        verify_cpio = gzip.decompress(out_gz)
        verify_entries = list(cpio_entries(verify_cpio))
    except Exception:
        return b"", False, False
    if not verify_entries:
        return b"", False, False
    for name, data_off, data_len in verify_entries:
        data = verify_cpio[data_off:data_off + data_len]
        if _is_sensitive_cpio_entry(name) and data != b"<REDACTED_HOST_ADB_PUB>\n":
            return b"", False, False
        if BIN_DSN_RE.search(data) or BIN_PUBKEY_LEAK_RE.search(data):
            return b"", False, False
        for s in secrets:
            if re.search(re.escape(s.encode("ascii", "ignore")), data, re.IGNORECASE):
                return b"", False, False
    return out_gz, True, needs_rebuild


def _mark_sanitized_boot(out: bytearray) -> None:
    """Replace ANDROID! magic with SANBOOT! and embed non-restorable diagnostic marker in header."""
    if len(out) >= 0x800 and out[:8] == b"ANDROID!":
        out[:8] = SANBOOT_MAGIC
        marker = PRIVACY_SANITIZED_MARKER + b"\x00"
        out[608:608 + len(marker)] = marker


def _sanitize_android_boot(
    boot_bytes: bytes, extra_secrets: Iterable[str], *, require_recognized: bool = False
) -> Tuple[bytes, bool, bool]:
    """Sanitize a single Android boot image (cmdline, embedded DTB, and gzip ramdisk). Fails closed."""
    if len(boot_bytes) < 0x800 or boot_bytes[:8] != b"ANDROID!":
        if all(b in (0x00, 0xFF) for b in boot_bytes):
            return boot_bytes, True, False
        if require_recognized:
            return b"", False, False
        out = bytearray(boot_bytes)
        mod = _scrub_bytes_inplace(out, extra_secrets)
        return bytes(out), True, mod

    ks, _ka, rs, _ra, _ss, _sa, _ta, page = struct.unpack_from("<8I", boot_bytes, 8)
    if page != 2048:
        return b"", False, False
    align = lambda n: ((n + page - 1) // page) * page
    if page + align(ks) > len(boot_bytes):
        return b"", False, False

    out = bytearray(boot_bytes)
    modified = False

    # 1. Scrub Android boot header cmdline (offset 64..576).
    raw_cmd = bytes(out[64:576]).split(b"\0", 1)[0].decode("ascii", "replace")
    clean_cmd = scrub_text(raw_cmd, extra_secrets)
    if clean_cmd != raw_cmd:
        enc = clean_cmd.encode("ascii", "replace")[:511]
        out[64:576] = enc.ljust(512, b"\0")
        modified = True

    # 2. Sanitize any DTB appended to the kernel section.
    fdt_ok, fdt_mod = _sanitize_embedded_fdts(out, page, page + ks, extra_secrets)
    if not fdt_ok:
        return b"", False, False
    if fdt_mod:
        modified = True

    # 3. Decompress, sanitize, and verify the gzip/newc ramdisk (plain or 512-byte MTK-wrapped).
    actual_rs = rs
    if rs > 0:
        rd_off = page + align(ks)
        old_rd_span = align(rs)
        if rd_off + rs > len(out) or rd_off + old_rd_span > len(out):
            return b"", False, False
        if not all(b in (0x00, 0xFF) for b in out[page + ks:rd_off]):
            out[page + ks:rd_off] = b"\x00" * (rd_off - (page + ks))
            modified = True
        mtk_hdr_len = 0
        gz_off = rd_off
        gz_len = rs
        if rs > 512 and out[rd_off:rd_off + 4] == bytes.fromhex("88168858") and out[rd_off + 512:rd_off + 514] == b"\x1f\x8b":
            mtk_hdr_len = 512
            gz_off = rd_off + 512
            gz_len = rs - 512
        elif out[rd_off:rd_off + 2] != b"\x1f\x8b":
            return b"", False, False

        new_gz, rd_ok, rd_mod = _sanitize_gzip_ramdisk(bytes(out[gz_off:gz_off + gz_len]), extra_secrets)
        if not rd_ok:
            return b"", False, False
        if rd_mod:
            new_rs = mtk_hdr_len + len(new_gz)
            if new_rs > old_rd_span:
                return b"", False, False
            if mtk_hdr_len == 512:
                struct.pack_into("<I", out, rd_off + 4, len(new_gz))
            out[gz_off:rd_off + old_rd_span] = new_gz.ljust(old_rd_span - mtk_hdr_len, b"\0")
            struct.pack_into("<I", out, 16, new_rs)
            actual_rs = new_rs
            modified = True

    # Wipe any non-erased trailing slack past the exact declared boot payload (including page padding).
    payload_end = (rd_off + actual_rs) if rs > 0 else (page + ks)
    if payload_end < len(out) and not all(b in (0x00, 0xFF) for b in out[payload_end:]):
        out[payload_end:] = b"\xff" * (len(out) - payload_end)
        modified = True

    if _scrub_bytes_inplace(out, extra_secrets):
        modified = True
    if modified:
        _mark_sanitized_boot(out)
    return bytes(out), True, modified


def sanitize_boot_image_bytes(
    boot_bytes: bytes, extra_secrets: Iterable[str] = (), *, require_recognized: bool = False
) -> Tuple[bytes, bool, bool]:
    """Sanitize stock, Root-ADB, or Doebrite-wrapped boot partition bytes. Fails closed on unparseable layouts."""
    if len(boot_bytes) > DOEBRITE_PAYLOAD_OFFSET + 0x800 and boot_bytes[:8] == b"ANDROID!" and struct.unpack_from("<I", boot_bytes, 36)[0] > 0x10000:
        # Legacy inner-ANDROID! container at 0x100000.
        if boot_bytes[DOEBRITE_PAYLOAD_OFFSET:DOEBRITE_PAYLOAD_OFFSET + 8] == b"ANDROID!":
            inner, ok, inner_mod = _sanitize_android_boot(boot_bytes[DOEBRITE_PAYLOAD_OFFSET:], extra_secrets)
            if not ok:
                return b"", False, False
            out = bytearray(boot_bytes[:DOEBRITE_PAYLOAD_OFFSET] + inner)
            outer_mod = _scrub_bytes_inplace(out, extra_secrets)
            modified = inner_mod or outer_mod
            if modified:
                _mark_sanitized_boot(out)
            return bytes(out), True, modified

        # Real Doebrite Stage-2 container (doebrite_bootchain.wrap_boot_image layout):
        # payload at 0x100000 = kernel + 8B-aligned patched DTB + 4K-aligned gzip ramdisk,
        # with staging address & ramdisk length recorded in outer cmdline initrd=START,LEN.
        out = bytearray(boot_bytes)
        raw_cmd = bytes(out[64:576]).split(b"\0", 1)[0].decode("ascii", "replace")
        m_initrd = INITRD_RE.search(raw_cmd)
        if not m_initrd:
            return b"", False, False
        stg_ramdisk = int(m_initrd.group(1), 0)
        rd_len = int(m_initrd.group(2), 0)
        if stg_ramdisk < DOEBRITE_STAGING_ADDR or rd_len <= 0:
            return b"", False, False
        ram_abs = DOEBRITE_PAYLOAD_OFFSET + (stg_ramdisk - DOEBRITE_STAGING_ADDR)
        if ram_abs < DOEBRITE_PAYLOAD_OFFSET or ram_abs + rd_len > len(out):
            return b"", False, False
        if out[ram_abs:ram_abs + 2] != b"\x1f\x8b":
            return b"", False, False

        new_gz, rd_ok, rd_mod = _sanitize_gzip_ramdisk(bytes(out[ram_abs:ram_abs + rd_len]), extra_secrets)
        if not rd_ok:
            return b"", False, False
        modified = False
        updated_cmd = raw_cmd
        if rd_mod:
            if len(new_gz) > rd_len:
                return b"", False, False
            out[ram_abs:ram_abs + rd_len] = new_gz.ljust(rd_len, b"\x00")
            updated_cmd = INITRD_RE.sub(f"initrd=0x{stg_ramdisk:x},0x{len(new_gz):x}", updated_cmd, count=1)
            modified = True

        # Sanitize embedded patched DTB in payload[0x100000:ram_abs].
        fdt_ok, fdt_mod = _sanitize_embedded_fdts(out, DOEBRITE_PAYLOAD_OFFSET, ram_abs, extra_secrets)
        if not fdt_ok:
            return b"", False, False
        if fdt_mod:
            modified = True

        # Scrub outer cmdline.
        clean_cmd = scrub_text(updated_cmd, extra_secrets)
        if clean_cmd != raw_cmd:
            enc = clean_cmd.encode("ascii", "replace")[:511]
            out[64:576] = enc.ljust(512, b"\0")
            modified = True

        # Wipe any non-erased trailing bytes past the declared Stage-2 ramdisk.
        tail_start = ram_abs + rd_len
        if tail_start < len(out) and not all(b in (0x00, 0xFF) for b in out[tail_start:]):
            out[tail_start:] = b"\xff" * (len(out) - tail_start)
            modified = True

        if _scrub_bytes_inplace(out, extra_secrets):
            modified = True
        if modified:
            _mark_sanitized_boot(out)
        return bytes(out), True, modified

    return _sanitize_android_boot(boot_bytes, extra_secrets, require_recognized=require_recognized)


def verify_no_leaks(directory: Path, secrets: Iterable[str]) -> None:
    """Fail-closed scan over every file in a privacy backup directory for any leaked secret bytes."""
    raw_secrets = [s for s in {x.strip() for x in secrets if x and len(x.strip()) >= 6}
                   if s.lower() not in GENERIC_PLACEHOLDER_SERIALS]
    byte_patterns = [(s, re.compile(re.escape(s.encode("ascii", "ignore")), re.IGNORECASE))
                     for s in raw_secrets]
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        blob = path.read_bytes()
        for _label, pat in byte_patterns:
            if pat.search(blob):
                raise RuntimeError(f"Privacy verification failed: sensitive value found in {path.name}")
        if BIN_DSN_RE.search(blob):
            raise RuntimeError(f"Privacy verification failed: DSN pattern found in {path.name}")
        if path.suffix in (".txt", ".json"):
            text = blob.decode("utf-8", "replace")
            if DSN_RE.search(text) or MAC_RE.search(text) or COMPACT_MAC_RE.search(text) or PUBKEY_LEAK_RE.search(text):
                raise RuntimeError(f"Privacy verification failed: DSN/MAC/pubkey pattern found in {path.name}")


def _find_partition_file(backup_dir: Path, name: str) -> Optional[Path]:
    for pattern in (f"mtd*-{name}.bin", f"mtd*-{name}.sanitized.bin"):
        matches = sorted(backup_dir.glob(pattern))
        if matches:
            return matches[0]
    return None


def _strip_known_bad_blocks(raw: bytes, part_meta: Optional[Dict[str, Any]]) -> bytes:
    """Return logical good-block bytes if raw is a full physical dump with known bad_block_offsets."""
    if not part_meta:
        return raw
    offsets = part_meta.get("bad_block_offsets")
    size = part_meta.get("size")
    erase_size = part_meta.get("erase_size") or 262144
    if not offsets or size is None or len(raw) != size or len(raw) % erase_size != 0:
        return raw
    bad_set = set(offsets)
    return b"".join(raw[off:off + erase_size] for off in range(0, len(raw), erase_size) if off not in bad_set)


def _check_firmware_support(
    output_dir: Path,
    board: str,
    active_slot: Optional[str],
    lk_info: Dict[str, Any],
    part_meta_by_name: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, str]]:
    """List backed-up LK / Crumpet preloader / TEE2 images that match no qualified profile."""
    if board not in ("crumpet", "doebrite"):
        return []
    part_meta_by_name = part_meta_by_name or {}
    findings: List[Dict[str, str]] = []

    def _add(component: str, reason: str, file: str, detail: str) -> None:
        findings.append({"component": component, "reason": reason, "file": file,
                         "summary": f"{component}: {reason} ({detail}) [{file}]"})

    for slot in ("lk_a", "lk_b"):
        item = lk_info.get(slot)
        # An erased inactive slot has neither an MTK header nor a build string.
        if not item or not (item.get("mtk_header") or item["detected_build_strings"]):
            continue
        path = _find_partition_file(output_dir, slot)
        lk_meta = part_meta_by_name.get(slot) or {}
        lk_raw_disk = path.read_bytes()
        lk_bad = lk_meta.get("bad_block_offsets") or []
        lk_erase = lk_meta.get("erase_size") or 262144
        if lk_bad and len(lk_raw_disk) == lk_profiles.LK_PARTITION_SIZE:
            lk_check = _strip_known_bad_blocks(lk_raw_disk, lk_meta)
            lk_expected = lk_profiles.LK_PARTITION_SIZE - len(lk_bad) * lk_erase
        else:
            lk_check = lk_raw_disk
            lk_expected = lk_profiles.LK_PARTITION_SIZE
        if lk_profiles.find_profile_for_lk(lk_check, board=board, expected_size=lk_expected) is None:
            builds = ", ".join(item["detected_build_strings"]) or "no build string"
            digest = (item.get("mtk_header") or {}).get("body_sha256") or item["partition_sha256"]
            _add(slot, "unknown LK build", path.name, f"{builds}, sha256={digest[:12]}, active slot: {active_slot or 'unknown'}")

    boot0_file = _find_partition_file(output_dir, "brhgptpl_0")
    tee2_file = _find_partition_file(output_dir, "tee2")
    if board != "crumpet" or not boot0_file or not tee2_file:
        return findings

    from firmware_profile import BLOCK, STOCK_REF, canonical_boot0_after_donor, canonical_boot0_tail, get_stock_profiles
    from install_bootchain import match_tee2_profiles
    profiles = get_stock_profiles()
    boot0 = boot0_file.read_bytes()
    tee2_meta = part_meta_by_name.get("tee2") or {}
    tee2_raw_disk = tee2_file.read_bytes()
    tee2_bad = tee2_meta.get("bad_block_offsets") or []
    tee2_erase = tee2_meta.get("erase_size") or BLOCK
    if tee2_bad and len(tee2_raw_disk) == STOCK_REF["tee2_size"]:
        tee2 = _strip_known_bad_blocks(tee2_raw_disk, tee2_meta)
        tee2_expected = STOCK_REF["tee2_size"] - len(tee2_bad) * tee2_erase
    else:
        tee2 = tee2_raw_disk
        tee2_expected = STOCK_REF["tee2_size"]
    boot0_names: Set[str] = set()
    brlyt_sha = _sha256(boot0[:0x2000])
    if len(boot0) == BLOCK and boot0[0x8000:0x8004] == b"MMM\x01":
        tail_sha = _sha256(canonical_boot0_tail(boot0))
        if brlyt_sha == STOCK_REF["boot0_brlyt_sha256"]:
            boot0_names = {p["name"] for p in profiles if p["boot0_tail_sha256"] == tail_sha}
            # EchoMuse-installed units: NS6548 donor preloader followed by the original preloader's tail.
            donor = next(p for p in profiles if p["name"] == "ns6548")
            end = donor["boot0_gfh_end"]
            if _sha256(boot0[0x8000:end] + bytes(BLOCK - end)) == donor["boot0_tail_sha256"]:
                boot0_names |= {p["name"] for p in profiles
                                if _sha256(canonical_boot0_after_donor(boot0, end, p.get("boot0_gfh_end"))) == p["boot0_after_donor_sha256"]}
    else:
        tail_sha = _sha256(boot0)
    if not boot0_names:
        builds = ", ".join(_extract_build_strings(boot0[0x8000:])) or "no build string"
        _add("brhgptpl_0", "unknown preloader", boot0_file.name, f"{builds}, sha256={tail_sha[:12]}, brlyt={brlyt_sha[:12]}")
    try:
        tee2_names = {p["name"] for p, _ in match_tee2_profiles(tee2, expected_size=tee2_expected)}
    except ValueError:
        _add("tee2", "unknown TEE2", tee2_file.name, f"sha256={_sha256(tee2)[:12]}")
    else:
        if boot0_names and not boot0_names & tee2_names:
            _add("brhgptpl_0+tee2", "unknown preloader/TEE2 combination", f"{boot0_file.name}, {tee2_file.name}",
                 f"preloader={'/'.join(sorted(boot0_names))}, tee2={'/'.join(sorted(tee2_names))}")
    return findings


UNKNOWN_FIRMWARE_CONTACT = (
    "opening an issue at https://github.com/Devily0204/echo-mt8167-installer/issues "
    "or emailing echomt8167installer@gmail.com"
)


def _unknown_firmware_guidance(report: Dict[str, Any]) -> str:
    bkp = report.get("backup") or {}
    if bkp.get("backup_type") == "privacy" and bkp.get("state") == "complete":
        return f"Please consider {UNKNOWN_FIRMWARE_CONTACT} (this privacy backup is already sanitized)."
    return f"Please consider creating a sanitized privacy backup (Mode 0) and {UNKNOWN_FIRMWARE_CONTACT}."


def build_report(
    output_dir: Path,
    *,
    fastboot_data: Optional[Dict[str, Any]] = None,
    adb_path: Optional[str] = None,
    serial: Optional[str] = None,
    privacy: bool = False,
) -> Dict[str, Any]:
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    extra_secrets: Set[str] = set()
    idme_bytes: Optional[bytes] = None
    fdt_bytes: Optional[bytes] = None
    have_raw_idme = False

    if serial and serial.lower() not in GENERIC_PLACEHOLDER_SERIALS:
        _add_secret_variants(extra_secrets, serial)

    # Collect Fastboot secrets first so subsequent probes/redaction know all Fastboot secrets.
    fb_sanitized = sanitize_fastboot(fastboot_data, extra_secrets)

    # Collect raw IDME first (disk raw dump preferred; otherwise in-memory over ADB when available,
    # even if a .sanitized.bin IDME file already exists on disk, so redaction retains the original secrets).
    raw_idme_matches = sorted(output_dir.glob("mtd*-idme_nand.bin"))
    san_idme_matches = sorted(output_dir.glob("mtd*-idme_nand.sanitized.bin"))
    if raw_idme_matches:
        idme_bytes = raw_idme_matches[0].read_bytes()
        have_raw_idme = True
    elif adb_path and serial:
        adb_raw_idme = _probe_adb_raw_idme(adb_path, serial)
        if adb_raw_idme:
            idme_bytes = adb_raw_idme
            have_raw_idme = True
    if idme_bytes is None and san_idme_matches:
        idme_bytes = san_idme_matches[0].read_bytes()

    if have_raw_idme and idme_bytes:
        extra_secrets.update(collect_idme_secrets(idme_bytes))
        # Re-sanitize Fastboot with the combined IDME + Fastboot secret set.
        fb_sanitized = sanitize_fastboot(fastboot_data, extra_secrets)

    fdt_file = output_dir / "recovery.dtb"
    if not fdt_file.is_file():
        fdt_file = output_dir / "recovery.sanitized.dtb"
    if fdt_file.is_file():
        fdt_bytes = fdt_file.read_bytes()

    recovery_info: Optional[Dict[str, Any]] = None
    if adb_path and serial:
        recovery_info, adb_idme, adb_fdt = probe_recovery_readonly(adb_path, serial, extra_secrets)
        if not have_raw_idme and adb_idme:
            idme_bytes = adb_idme
            have_raw_idme = True
            extra_secrets.update(collect_idme_secrets(idme_bytes))
            fb_sanitized = sanitize_fastboot(fastboot_data, extra_secrets)
            recovery_info = json.loads(scrub_text(json.dumps(recovery_info), extra_secrets))
        if fdt_bytes is None and adb_fdt:
            fdt_bytes = adb_fdt

    manifest_path = output_dir / "manifest.json"
    backup_manifest: Optional[Dict[str, Any]] = None
    part_meta_by_name: Dict[str, Dict[str, Any]] = {}
    if manifest_path.is_file():
        try:
            raw_m = json.loads(manifest_path.read_text(encoding="utf-8"))
            parsed_parts: List[Dict[str, Any]] = []
            for p in raw_m.get("partitions", []):
                bb_conflict = bool(p.get("bad_blocks_conflict"))
                bb_count = p.get("bad_blocks")
                if not bb_conflict and bb_count is None:
                    m_bb = re.search(r"(?m)^bad_blocks=(\d+)\s*$", p.get("sysfs") or "")
                    if m_bb:
                        bb_count = int(m_bb.group(1))
                entry: Dict[str, Any] = {
                    "name": p.get("name"),
                    "index": p.get("index"),
                    "size": p.get("size"),
                    "erase_size": p.get("erase_size"),
                    "raw_size": p.get("raw_size"),
                    "sha256": "<REDACTED>" if p.get("name") in ("idme_nand", "persist", "userdata") else p.get("sha256"),
                }
                if bb_conflict:
                    entry["bad_blocks_conflict"] = True
                    entry["helper_bad_blocks"] = p.get("helper_bad_blocks")
                    entry["sysfs_bad_blocks"] = p.get("sysfs_bad_blocks")
                elif bb_count is not None:
                    entry["bad_blocks"] = bb_count
                if "bad_block_offsets" in p:
                    entry["bad_block_offsets"] = p["bad_block_offsets"]
                parsed_parts.append(entry)
                if entry.get("name"):
                    part_meta_by_name[entry["name"]] = entry
            backup_manifest = {
                "state": raw_m.get("state"),
                "backup_type": raw_m.get("backup_type", "privacy" if privacy else "full"),
                "created_utc": raw_m.get("created_utc"),
                "partition_bytes": raw_m.get("partition_bytes"),
                "excluded_partitions": raw_m.get("excluded_partitions", []),
                "partitions": parsed_parts,
            }
        except (OSError, ValueError):
            backup_manifest = None

    proc_mtd_path = output_dir / "proc-mtd.txt"
    proc_mtd = proc_mtd_path.read_text(encoding="utf-8", errors="replace").strip() if proc_mtd_path.is_file() else None

    lk_info: Dict[str, Any] = {}
    for slot in ("lk_a", "lk_b"):
        p = _find_partition_file(output_dir, slot)
        if p and p.is_file():
            lk_info[slot] = analyze_lk(_strip_known_bad_blocks(p.read_bytes(), part_meta_by_name.get(slot)))
    if "lk_a" in lk_info and "lk_b" in lk_info:
        lk_info["lk_a_equals_lk_b"] = (lk_info["lk_a"]["partition_sha256"] == lk_info["lk_b"]["partition_sha256"])

    gpt_info: Optional[Dict[str, Any]] = None
    boot0_file = _find_partition_file(output_dir, "brhgptpl_0")
    if boot0_file and boot0_file.is_file():
        gpt_info = analyze_gpt(boot0_file.read_bytes())

    tee_info: Dict[str, Any] = {}
    for name in ("tee1", "tee2"):
        p = _find_partition_file(output_dir, name)
        if p and p.is_file():
            tee_info[name] = analyze_tee(_strip_known_bad_blocks(p.read_bytes(), part_meta_by_name.get(name)))

    boot_info: Dict[str, Any] = {}
    for name in ("boot_a", "boot_b"):
        p = _find_partition_file(output_dir, name)
        if p and p.is_file():
            boot_info[name] = analyze_boot_image(_strip_known_bad_blocks(p.read_bytes(), part_meta_by_name.get(name)), extra_secrets)

    idme_analyzed = analyze_idme(idme_bytes) if idme_bytes else None
    idme_parse_failed = bool(idme_analyzed and idme_analyzed.get("parse_error"))
    idme_secrets_missing = idme_parse_failed or (privacy and not have_raw_idme)
    fdt_analyzed = analyze_fdt(fdt_bytes, extra_secrets) if fdt_bytes else None
    if idme_secrets_missing:
        # Fail closed: omit free-form cmdline/bootargs when raw IDME secrets could not be extracted.
        omit_reason = "<OMITTED: IDME parse error>" if idme_parse_failed else "<OMITTED: raw IDME unavailable>"
        if recovery_info and "cmdline" in recovery_info:
            recovery_info["cmdline"] = omit_reason
        if recovery_info and "system_slots" in recovery_info:
            recovery_info["system_slots"] = {}
        if fdt_analyzed and "bootargs" in fdt_analyzed:
            fdt_analyzed["bootargs"] = omit_reason
        for bitem in boot_info.values():
            if "cmdline" in bitem:
                bitem["cmdline"] = omit_reason

    board = str((recovery_info or {}).get("device") or (fb_sanitized or {}).get("product") or "").lower()
    active_slot = (recovery_info or {}).get("active_slot")
    report: Dict[str, Any] = {
        "format": "echo-mt8167-device-report-v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "privacy_redacted": True,
        "backup_type": "privacy" if privacy else ("full" if backup_manifest else "fastboot-only"),
        "fastboot": fb_sanitized,
        "recovery": recovery_info,
        "idme": idme_analyzed,
        "fdt": fdt_analyzed,
        "lk": lk_info or None,
        "gpt": gpt_info,
        "tee": tee_info or None,
        "boot_slots": boot_info or None,
        "proc_mtd": proc_mtd,
        "backup": backup_manifest,
        "unknown_firmware": _check_firmware_support(output_dir, board, active_slot, lk_info, part_meta_by_name),
    }

    report_json_path = output_dir / "device-report.json"
    report_txt_path = output_dir / "device-report.txt"
    report_json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    report_txt_path.write_text(format_report_text(report), encoding="utf-8")
    if privacy:
        try:
            verify_no_leaks(output_dir, extra_secrets)
        except BaseException:
            report_json_path.unlink(missing_ok=True)
            report_txt_path.unlink(missing_ok=True)
            raise
    return report


def format_report_text(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# Echo MT8167 Device Diagnostics Report")
    lines.append(f"Created (UTC): {report.get('created_utc')}")
    lines.append(f"Backup type:   {report.get('backup_type')}")
    lines.append("Privacy note:  Serial numbers, MAC addresses, and private IDME values are redacted.")
    lines.append("")

    fb = report.get("fastboot")
    lines.append("## 1. Fastboot (getvar all)")
    if not fb:
        lines.append("Not captured.")
    else:
        lines.append(f"- Product:                {fb.get('product') or '<unknown>'}")
        lines.append(f"- Detected board:         {fb.get('board') or '<unsupported>'}")
        lines.append(f"- LK build (lk_build_desc): {fb.get('lk_build_desc') or '<unavailable>'}")
        lines.append(f"- Expected LK build:      {fb.get('expected_lk_build') or '<n/a>'}")
        lines.append(f"- Unlock status:          {fb.get('unlock_status') or '<unavailable>'}")
        lines.append(f"- RAM recovery supported: {fb.get('ram_recovery_supported')}")
        if fb.get("unsupported_reason"):
            lines.append(f"- Unsupported reason:     {fb.get('unsupported_reason')}")
        lines.append(f"- getvar:all status:      {fb.get('getvar_all_status')}")
        if fb.get("vars"):
            lines.append("")
            lines.append("### Fastboot variables")
            for k in sorted(fb["vars"]):
                lines.append(f"  {k}: {fb['vars'][k]}")
        if fb.get("getvar_all_lines"):
            lines.append("")
            lines.append("### Raw getvar:all lines (redacted)")
            for ln in fb["getvar_all_lines"]:
                lines.append(f"  {ln}")
    lines.append("")

    rec = report.get("recovery")
    if rec:
        lines.append("## 2. RAM Recovery & Active Slot")
        for key in ("device", "recovery_version", "active_slot", "bcb_status", "kernel", "cmdline"):
            if key in rec:
                lines.append(f"- {key}: {rec[key]}")
        if rec.get("system_slots"):
            lines.append("")
            lines.append("### Installed OS (system_a / system_b, read-only)")
            for slot_name, props in rec["system_slots"].items():
                lines.append(f"  [{slot_name}]")
                for prop in props:
                    lines.append(f"    {prop}")
        if rec.get("ubi_volumes"):
            lines.append("")
            lines.append("### UBI Volumes")
            for vol in rec["ubi_volumes"]:
                lines.append(f"  {vol}")
        lines.append("")

    idme = report.get("idme")
    if idme:
        lines.append("## 3. IDME (non-private fields only)")
        lines.append(f"- Active erase-block offset(s): {', '.join(idme.get('active_block_offsets') or ['none'])}")
        if idme.get("parse_error"):
            lines.append(f"- Parse error: {idme['parse_error']}")
        else:
            lines.append(f"- Record count: {idme.get('record_count')}")
            for k, v in sorted((idme.get("safe_fields") or {}).items()):
                lines.append(f"  {k}: {v}")
            redacted_names = [f["name"] for f in idme.get("fields", []) if f["value"] == "<REDACTED>"]
            if redacted_names:
                lines.append(f"- Redacted IDME fields ({len(redacted_names)}): {', '.join(redacted_names)}")
        lines.append("")

    fdt = report.get("fdt")
    if fdt:
        lines.append("## 4. Device Tree (FDT)")
        if fdt.get("parse_error"):
            lines.append(f"- Parse error: {fdt['parse_error']}")
        else:
            if fdt.get("compatible"):
                lines.append(f"- compatible: {', '.join(fdt['compatible'])}")
            if fdt.get("model"):
                lines.append(f"- model: {fdt['model']}")
            if fdt.get("idme_board_id"):
                lines.append(f"- /idme/board_id: {fdt['idme_board_id']}")
        lines.append("")

    lk = report.get("lk")
    if lk:
        lines.append("## 5. Bootloader (LK)")
        if "lk_a_equals_lk_b" in lk:
            lines.append(f"- lk_a == lk_b: {lk['lk_a_equals_lk_b']}")
        for slot in ("lk_a", "lk_b"):
            if slot not in lk:
                continue
            item = lk[slot]
            lines.append(f"- {slot}: size={item['partition_size']} sha256={item['partition_sha256']}")
            if item.get("mtk_header"):
                mh = item["mtk_header"]
                lines.append(f"  MTK header: name={mh['name']} dsize={mh['dsize']} body_sha256={mh['body_sha256']}")
            if item.get("detected_build_strings"):
                lines.append(f"  Build strings: {', '.join(item['detected_build_strings'])}")
        lines.append("")

    gpt = report.get("gpt")
    if gpt:
        lines.append("## 6. GPT (brhgptpl_0)")
        lines.append(f"- sha256: {gpt.get('sha256')}")
        if gpt.get("parse_error"):
            lines.append(f"- Parse error: {gpt['parse_error']}")
        else:
            lines.append(f"- Header CRC OK: {gpt.get('header_crc_ok')}, Entries CRC OK: {gpt.get('entries_crc_ok')}")
            if gpt.get("boot_slot_layout"):
                lines.append(f"- Boot slot layout: {gpt['boot_slot_layout']}")
            for p in gpt.get("partitions", []):
                lines.append(f"  {p['name']:12s} {p['first_lba']:>8s}..{p['last_lba']:<8s} ({p['size_bytes']} bytes)")
        lines.append("")

    tee = report.get("tee")
    if tee:
        lines.append("## 7. TEE Partitions")
        for name, item in tee.items():
            lines.append(f"- {name}: size={item['partition_size']} sha256={item['partition_sha256']}")
            for blk, h in (item.get("block_sha256") or {}).items():
                lines.append(f"  {blk}: {h}")
        lines.append("")

    boots = report.get("boot_slots")
    if boots:
        lines.append("## 8. Boot Partitions")
        for name, item in boots.items():
            lines.append(f"- {name}: format={item.get('format')} size={item['partition_size']} sha256={item['partition_sha256']}")
            if item.get("format") == "android-boot":
                lines.append(
                    f"  page={item.get('page_size')} kernel={item.get('kernel_size')} "
                    f"ramdisk={item.get('ramdisk_size')} os_version={item.get('os_version')} "
                    f"mtk_hdr={item.get('has_mtk_kernel_header')}"
                )
        lines.append("")

    if report.get("proc_mtd"):
        lines.append("## 9. /proc/mtd")
        for ln in report["proc_mtd"].splitlines():
            lines.append(f"  {ln}")
        lines.append("")

    bkp = report.get("backup")
    if bkp:
        lines.append("## 10. Backup Summary")
        lines.append(f"- State: {bkp.get('state')}")
        lines.append(f"- Type:  {bkp.get('backup_type')}")
        if bkp.get("excluded_partitions"):
            lines.append(f"- Excluded (privacy): {', '.join(bkp['excluded_partitions'])}")
        parts = bkp.get("partitions") or []
        lines.append(f"- Partition count backed up: {len(parts)}")
        bb_parts = [p for p in parts if (p.get("bad_blocks") or 0) > 0]
        conflict_parts = [p for p in parts if p.get("bad_blocks_conflict")]
        if bb_parts or conflict_parts:
            lines.append("- NAND bad blocks:")
            for p in bb_parts:
                erase = p.get("erase_size") or 262144
                offs = p.get("bad_block_offsets")
                if offs:
                    blks = ", ".join(str(o // erase) for o in offs)
                    hexs = ", ".join(hex(o) for o in offs)
                    detail = f" (blocks: {blks}; offsets: {hexs})"
                else:
                    detail = ""
                lines.append(f"  - {p.get('name')} (mtd{p.get('index')}): {p['bad_blocks']} bad block(s){detail}")
            for p in conflict_parts:
                lines.append(
                    f"  - {p.get('name')} (mtd{p.get('index')}): CONFLICT "
                    f"(helper={p.get('helper_bad_blocks')}, sysfs={p.get('sysfs_bad_blocks')})"
                )
        elif any("bad_blocks" in p for p in parts):
            lines.append("- NAND bad blocks: none detected across backed-up partitions")
        lines.append("")

    if report.get("unknown_firmware"):
        lines.append("## 11. Unknown Firmware")
        lines.extend(f"- {item['summary']}" for item in report["unknown_firmware"])
        lines.append(_unknown_firmware_guidance(report))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Directory containing backup (or target for report)")
    parser.add_argument("--fastboot-json", type=Path, help="Optional JSON file from run_echo_fastboot.py --getvar-all")
    parser.add_argument("--fastboot-stdin", action="store_true", help="Read Fastboot JSON from stdin (avoids temporary files)")
    parser.add_argument("--fastboot-summary-stdin", action="store_true", help="Read Fastboot JSON from stdin and print a redacted JSON summary")
    parser.add_argument("--adb", help="Optional adb executable for read-only recovery probes")
    parser.add_argument("--serial", help="Optional ADB serial for read-only recovery probes")
    parser.add_argument("--privacy", action="store_true", help="Mark report as privacy backup")
    args = parser.parse_args(argv)

    if args.fastboot_summary_stdin:
        raw_stdin = sys.stdin.read().strip()
        data = json.loads(raw_stdin)
        if not isinstance(data, dict) or not isinstance(data.get("fastboot"), dict):
            raise SystemExit("Invalid Fastboot diagnostics payload")
        fb_clean = sanitize_fastboot(data, set()) or {}
        print(json.dumps({
            "product": fb_clean.get("product") or "",
            "lk_build_desc": fb_clean.get("lk_build_desc") or "",
            "board": fb_clean.get("board") or "",
            "ram_recovery_supported": bool(fb_clean.get("ram_recovery_supported", False)),
            "unsupported_reason": fb_clean.get("unsupported_reason") or "",
        }))
        return 0

    if args.output is None:
        parser.error("--output is required unless --fastboot-summary-stdin is specified")

    fb_data = None
    if args.fastboot_stdin:
        raw_stdin = sys.stdin.read().strip()
        if raw_stdin:
            fb_data = json.loads(raw_stdin)
    elif args.fastboot_json and args.fastboot_json.is_file():
        fb_data = json.loads(args.fastboot_json.read_text(encoding="utf-8-sig"))

    report = build_report(
        args.output,
        fastboot_data=fb_data,
        adb_path=args.adb,
        serial=args.serial,
        privacy=args.privacy,
    )
    print(f"Diagnostics report written: {(args.output.resolve() / 'device-report.txt')}")
    fb = report.get("fastboot") or {}
    idme = (report.get("idme") or {}).get("safe_fields") or {}
    if fb.get("product") or fb.get("lk_build_desc"):
        print(f"  Fastboot: product={fb.get('product') or '?'} lk={fb.get('lk_build_desc') or '?'} supported={fb.get('ram_recovery_supported')}")
    if idme.get("board_id"):
        print(f"  IDME board_id: {idme['board_id']}")
    if report["unknown_firmware"]:
        print("\nNOTE: Unknown firmware version detected in this backup:")
        for item in report["unknown_firmware"]:
            print(f"  - {item['summary']}")
        print("  " + _unknown_firmware_guidance(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
