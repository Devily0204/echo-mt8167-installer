"""Install bootchain support through RAM recovery."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

BLOCK = 0x40000
ROOT = Path(__file__).resolve().parents[1]
BACKEND = "/sbin/crumpet-bootchain"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_boot_layout(image, extra=None):
    from firmware_profile import REQUIRED_PARTITIONS
    if len(image) != BLOCK:
        raise ValueError("wrong Boot0 size")
    header_size = struct.unpack_from("<I", image, 0x300c)[0]
    if not 92 <= header_size <= 4096:
        raise ValueError("invalid GPT header size")
    gpt = bytearray(image[0x3000:0x3000 + header_size])
    crc = struct.unpack_from("<I", gpt, 16)[0]
    struct.pack_into("<I", gpt, 16, 0)
    entries_lba, count, stride, entries_crc = struct.unpack_from("<QIII", gpt, 72)
    start = 0x2000 + entries_lba * 4096
    end = start + count * stride
    if (gpt[:8] != b"EFI PART" or struct.unpack_from("<I", gpt, 8)[0] != 0x10000
            or zlib.crc32(gpt) != crc or stride != 128 or count == 0
            or not 0x4000 <= start < end <= 0x8000):
        raise ValueError("invalid original GPT structure/CRC")
    entries = image[start:end]
    if zlib.crc32(entries) != entries_crc:
        raise ValueError("invalid original GPT CRC")
    ranges = []
    for offset in range(0, len(entries), stride):
        record = entries[offset:offset + stride]
        if record[:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", record, 32)
        if first > last:
            raise ValueError("invalid GPT partition bounds")
        name = record[56:128].decode("utf-16le", errors="replace").split("\0", 1)[0]
        ranges.append((name, first * 4096, (last + 1) * 4096))
    for name, (address, size) in (REQUIRED_PARTITIONS | (extra or {})).items():
        if [(first, last) for label, first, last in ranges if label == name] != [(address, address + size)]:
            raise ValueError("unexpected GPT range: " + name)
        if any(label != name and first < address + size and last > address
               for label, first, last in ranges):
            raise ValueError("GPT partition overlaps required range: " + name)


def match_tee2_profiles(tee2, *, expected_size=None):
    from firmware_profile import STOCK_REF, get_stock_profiles
    target_size = STOCK_REF["tee2_size"] if expected_size is None else expected_size
    if len(tee2) != target_size:
        raise ValueError(f"unexpected TEE2 size: got {len(tee2):#x}, expected {target_size:#x}")
    if len(tee2) < 0x200:
        raise ValueError("TEE2 atf container exceeds partition size")
    atf_magic, atf_dsize, atf_raw_name = struct.unpack_from("<II32s", tee2, 0)
    atf_name = atf_raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace")
    if atf_magic != 0x58881688 or atf_name != "atf":
        raise ValueError(
            f"unexpected TEE2 atf header at 0x0: magic={atf_magic:#x}, name={atf_name!r}"
        )
    tee_offset = 0x200 + atf_dsize
    if tee_offset + 0x200 > len(tee2):
        raise ValueError("TEE2 atf container exceeds partition size")
    tee_magic, tee_dsize, tee_raw_name = struct.unpack_from("<II32s", tee2, tee_offset)
    tee_name = tee_raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace")
    if tee_magic != 0x58881688 or tee_name != "tee":
        raise ValueError(
            f"unexpected TEE2 tee header at {tee_offset:#x}: magic={tee_magic:#x}, name={tee_name!r}"
        )
    tee_end = tee_offset + 0x200 + tee_dsize
    if tee_end > len(tee2):
        raise ValueError("TEE2 tee container exceeds partition size")

    profiles = get_stock_profiles()
    size_matches = [
        p for p in profiles
        if p["tee2_atf_offset"] == 0
        and p["tee2_atf_size"] == atf_dsize
        and p["tee2_tee_offset"] == tee_offset
        and p["tee2_tee_size"] == tee_dsize
    ]
    if not size_matches:
        supported = ", ".join(sorted({f"{p['tee2_atf_size']:#x}/{p['tee2_tee_size']:#x}" for p in profiles}))
        raise ValueError(
            f"unsupported TEE2 container sizes atf={atf_dsize:#x} tee={tee_dsize:#x} "
            f"(supported: {supported}; firmware era mismatch — update Stock Fire OS to a qualified "
            f"release via Amazon OTA before installing; refusing bootchain writes)"
        )

    actual_atf_sha = sha(tee2[0:tee_offset])
    actual_tee_sha = sha(tee2[tee_offset:tee_end])
    atf_matches = [p for p in size_matches if p["tee2_atf_sha256"] == actual_atf_sha]
    if not atf_matches:
        raise ValueError(
            f"unsupported TEE2 atf container hash {actual_atf_sha} "
            f"(firmware era mismatch; update Stock Fire OS to a qualified release via Amazon OTA "
            f"before installing; refusing bootchain writes)"
        )
    matched = []
    for prof in atf_matches:
        if prof["tee2_tee_sha256"] == actual_tee_sha:
            report = {
                "tee2_verified": True,
                "tee2_profile": prof["name"],
                "tee2_atf_size": prof["tee2_atf_size"],
                "tee2_tee_offset": prof["tee2_tee_offset"],
                "tee2_tee_size": prof["tee2_tee_size"],
                "tee2_atf_sha256": prof["tee2_atf_sha256"],
                "tee2_tee_sha256": prof["tee2_tee_sha256"],
            }
            matched.append((prof, report))
    if matched:
        return matched
    raise ValueError(
        f"unsupported TEE2 tee container hash {actual_tee_sha} "
        f"(expected {atf_matches[0]['tee2_tee_sha256']}; refusing bootchain writes)"
    )


def match_tee2_profile(tee2):
    return match_tee2_profiles(tee2)[0]


def select_stock_profile(current, tee1, tee2, donor=None, *, allow_patched=False):
    """Select the unique qualified stock profile matching TEE2, Boot0, and TEE1.

    Multiple qualified profiles can share the same TEE2 image (for example NS6565
    pairs the NS6566/NS6571 preloader with the NS6561 TEE1/TEE2). Disambiguate
    strictly against Boot0 and TEE1 (stock, or already-patched under --ensure).
    """
    from firmware_profile import canonical_boot0_tail, get_stock_profiles
    candidates = match_tee2_profiles(tee2)
    validate_boot_layout(current)
    stock_matches = [
        (prof, rep) for prof, rep in candidates
        if is_stock_bootchain(current, tee1, profile=prof)
    ]
    if len(stock_matches) == 1:
        return stock_matches[0]
    if len(stock_matches) > 1:
        names = "/".join(p["name"] for p, _ in stock_matches)
        raise ValueError(f"ambiguous stock bootchain profile match ({names}); refusing writes")

    if allow_patched:
        patched_matches = []
        for prof, rep in candidates:
            try:
                device_preloader(current, tee1, donor=donor, allow_patched=True, profile=prof)
                extract_oem_code(current, tee1, allow_patched=True, profile=prof)
            except ValueError:
                continue
            patched_matches.append((prof, rep))
        if len(patched_matches) == 1:
            return patched_matches[0]
        if len(patched_matches) > 1:
            names = "/".join(p["name"] for p, _ in patched_matches)
            raise ValueError(f"ambiguous patched bootchain profile match ({names}); refusing writes")

    tee2_names = "/".join(p["name"] for p, _ in candidates)
    tail_sha = sha(canonical_boot0_tail(current))
    pl_names = [p["name"] for p in get_stock_profiles() if p["boot0_tail_sha256"] == tail_sha]
    if pl_names:
        raise ValueError(
            f"installation requires the qualified stock preloader and TEE1 "
            f"(TEE2 matches {tee2_names}, preloader matches {'/'.join(pl_names)}, "
            f"but this combination or TEE1 state is not qualified)"
        )
    raise ValueError("installation requires the qualified stock preloader and TEE1")


def validate_tee2(tee2):
    _, report = match_tee2_profile(tee2)
    return report


_EXPECTED_DTB_RESERVATIONS = b"".join(
    struct.pack(">QQ", addr, size) for addr, size in (
        (0x46C00000, 0x40000), (0x4E000000, 0x20000), (0x4FE00000, 0x200000),
        (0x40000000, 0x8000), (0x40C0F000, 0x1000),
        (0x42000000, 0x200000), (0x4F7C0000, 0x640000),
    )
) + bytes(16)


def _find_fdt_initrd_end_offset(dtb):
    """Return the byte offset of /chosen/linux,initrd-end value in a parsed FDT, or None."""
    if len(dtb) < 40:
        return None
    _, total, off_struct, off_strings, *_ = struct.unpack_from(">10I", dtb)
    if total != len(dtb) or not (40 <= off_struct < off_strings <= total):
        return None
    strings = dtb[off_strings:]
    pos, path = off_struct, []
    while pos + 4 <= off_strings:
        token = struct.unpack_from(">I", dtb, pos)[0]
        if token == 1:
            end = dtb.find(0, pos + 4, off_strings)
            if end < 0:
                return None
            path.append(dtb[pos + 4:end].decode("ascii", errors="strict"))
            pos = (end + 1 + 3) & ~3
        elif token == 2:
            if not path:
                return None
            path.pop()
            pos += 4
        elif token == 3:
            if pos + 12 > off_strings:
                return None
            length, nameoff = struct.unpack_from(">II", dtb, pos + 4)
            end_name = strings.find(0, nameoff)
            if end_name < 0:
                return None
            name = strings[nameoff:end_name]
            if path == ["", "chosen"] and name == b"linux,initrd-end" and length == 4:
                return pos + 12
            pos = (pos + 12 + length + 3) & ~3
        elif token == 4:
            pos += 4
        elif token == 9:
            break
        else:
            return None
    return None


def _validate_block11_structure(block11):
    """Validate structural, DTB, MEID, OEM-code, and ATAG invariants of a 256 KiB slot_loader stage.

    Returns (serial_text, dtb, initrd_end_offset, oem_code, fastboot_args) or None.
    """
    import firmware_dtb
    import lk_bootargs
    from firmware_formats import fdt_properties
    from firmware_profile import STOCK_REF, get_stock_profiles

    if len(block11) != BLOCK or block11[0x2000:0x2008] != b"CRPNLD01":
        return None

    # 1. Embedded Flattened Device Tree (0x2400..0x14000): full structural + reservation validation
    fdt_magic, fdt_size, off_struct, off_strings, off_rsv = struct.unpack_from(">5I", block11, 0x2400)
    if fdt_magic != 0xD00DFEED or not (0x100 <= fdt_size <= 0x14000 - 0x2400):
        return None
    dtb = block11[0x2400:0x2400 + fdt_size]
    if block11[0x2400 + fdt_size:0x14000] != b"\xff" * (0x14000 - (0x2400 + fdt_size)):
        return None
    if not (40 <= off_rsv <= off_struct < off_strings <= fdt_size):
        return None
    if dtb[off_rsv:off_struct] != _EXPECTED_DTB_RESERVATIONS:
        return None
    try:
        nodes = fdt_properties(dtb)
        initrd_end_offset = _find_fdt_initrd_end_offset(dtb)
    except (ValueError, KeyError, UnicodeDecodeError, struct.error):
        return None
    if initrd_end_offset is None:
        return None

    # Board compatibility, required functional nodes (/psci, mediatek,mtee), bootargs & serial consistency
    root_compat = [c for c in nodes.get("/", {}).get("compatible", b"").split(b"\0") if c]
    if len([c for c in firmware_dtb.SUPPORTED_COMPATIBLES if c in root_compat]) != 1:
        return None
    psci_node = nodes.get("/psci", {})
    if not psci_node.get("compatible", b"").startswith(b"arm,psci") or psci_node.get("method") != b"smc\0":
        return None
    has_mtee_node = any(
        path != "/" and b"mediatek,mtee" in [c for c in props.get("compatible", b"").split(b"\0") if c]
        for path, props in nodes.items()
    )
    if not has_mtee_node:
        return None

    serial_raw = nodes.get("/idme/serial", {}).get("value", b"").rstrip(b"\0")
    try:
        serial_text = serial_raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not serial_text or any(ch.isspace() for ch in serial_text):
        return None
    chosen = nodes.get("/chosen", {})
    if (chosen.get("linux,initrd-start") != struct.pack(">I", 0x44000000)
            or chosen.get("linux,initrd-end") != struct.pack(">I", 0x44000000)):
        return None
    bootargs = chosen.get("bootargs", b"")
    try:
        bootargs_text = bootargs.rstrip(b"\0").decode("ascii")
    except UnicodeDecodeError:
        return None
    tokens = bootargs_text.split()
    serial_tokens = [tok for tok in tokens if tok.startswith("androidboot.serialno=")]
    if (tokens.count("androidboot.slot_suffix=_a") != 1
            or tokens.count("ubi.block=1,0") != 1
            or bootargs.count(b"ubiblock1_0") != 1
            or serial_tokens != [f"androidboot.serialno={serial_text}"]):
        return None

    # 2. Exact software dummy MEID (0x15100..0x15110) and verified stock OEM code (0x16000..)
    if block11[0x15100:0x15110] != b"EchoMuseDummyID1":
        return None
    oem_size = STOCK_REF["oem_code_size"]
    oem_end = 0x16000 + oem_size
    oem_code = block11[0x16000:oem_end]
    known_oem_shas = {p["oem_code_sha256"] for p in get_stock_profiles()}
    if sha(oem_code) not in known_oem_shas:
        return None

    # 3. Tail (0x3B000..0x40000): either unused 0xFF or valid prepared MTK ATAGs
    tail = block11[0x3B000:BLOCK]
    fastboot_args = None
    if tail != b"\xff" * (BLOCK - 0x3B000):
        raw_atags = block11[0x3B000:0x3B400]
        try:
            if lk_bootargs.prepare(raw_atags) != raw_atags:
                return None
        except ValueError:
            return None
        fastboot_args = raw_atags

    return serial_text, dtb, initrd_end_offset, oem_code, fastboot_args


def _extract_leftover_block11_serial(tee1, *, donor=None):
    """Structurally and cryptographically verify that TEE1 block 11 holds an exact
    256 KiB prior echo-mt8167-installer slot_loader stage (e.g. after an Amazon OTA
    rewrote brhgptpl_0 and TEE1 blocks 0..8 back to stock while leaving block 11
    untouched), returning the embedded DTB serial string or None if invalid.
    """
    import donor_ota
    import slot_loader
    from firmware_profile import STOCK_REF, get_stock_profiles, select_firmware_bridge

    if len(tee1) != STOCK_REF["tee1_size"]:
        return None
    block11 = tee1[11 * BLOCK:12 * BLOCK]
    parsed = _validate_block11_structure(block11)
    if parsed is None:
        return None
    serial_text, dtb, initrd_end_offset, oem_code, fastboot_args = parsed

    # 4. Full 256 KiB exact provenance check: reconstruct the entire slot_loader stage
    # (executable code 0x0000..0x1800, guard, UART helper, CRPNLD01 frame, OPS, entry stub,
    # DTB, bridge, MEID, OEM code, ATAGs, fastboot stub, and every padding byte) via slot_loader.build.
    if donor is None:
        try:
            donor, _ = donor_ota.load_donor_pair()
        except (FileNotFoundError, ValueError):
            return None
    oem_sha = sha(oem_code)
    matching_profiles = [p for p in get_stock_profiles() if p["oem_code_sha256"] == oem_sha]
    if not matching_profiles:
        return None
    size_pairs = sorted({(p["tee2_atf_size"], p["tee2_tee_size"]) for p in matching_profiles})
    import lk_profiles
    lk_options = ([(233532, 0x100000)] if fastboot_args is None else [
        (profile.body_size, offset)
        for profile in lk_profiles.PROFILES.values()
        for offset in lk_profiles.LK_PARTITION_OFFSETS.values()
    ])
    for atf_size, tee_size in size_pairs:
        try:
            bridge = select_firmware_bridge(atf_size, tee_size, oem_code_sha256=oem_sha)
        except ValueError:
            continue
        for lk_body_size, lk_offset in dict.fromkeys(lk_options):
            cfg = {
                "dtb": dtb,
                "initrd_end_offset": initrd_end_offset,
                "bridge": bytes(bridge),
                "oem": oem_code,
                "meid": b"EchoMuseDummyID1",
                "donor": donor,
                "atf_size": atf_size,
                "tee_size": tee_size,
            }
            if fastboot_args is not None:
                cfg["fastboot_args"] = fastboot_args
            for legacy_linear in (False, True):
                try:
                    rebuilt = slot_loader.build(firmware=cfg, uart=True,
                                                lk_body_size=lk_body_size, lk_offset=lk_offset,
                                                legacy_linear=legacy_linear)
                except (AssertionError, ValueError):
                    continue
                if rebuilt == block11:
                    return serial_text
    return None


def is_prior_patched_bootchain(
    current, tee1, preloader, new_tee1, expected_serial, profile, *,
    donor=None, expected_stage_offset=0x10C0000,
):
    """Return True iff (current, tee1) is a cryptographically verified prior-version
    echo-mt8167-installer patch for this exact device (allowing safe in-place upgrade
    of TEE1 block 11 and block 4 when slot_loader changes between releases).
    """
    if current != preloader or len(tee1) != len(new_tee1) or len(tee1) < 12 * BLOCK:
        return False
    # Blocks 0..3 must match our exact donor ATF + zero blocks.
    if tee1[0:4 * BLOCK] != new_tee1[0:4 * BLOCK]:
        return False
    old_b4 = tee1[4 * BLOCK:5 * BLOCK]
    new_b4 = new_tee1[4 * BLOCK:5 * BLOCK]
    old_b11 = tee1[11 * BLOCK:12 * BLOCK]
    new_b11 = new_tee1[11 * BLOCK:12 * BLOCK]
    # Block 4 must match everywhere except the 32-byte block11 SHA-256 (0x11000..0x11020),
    # and its stage pointer (0x10C38) must pin the exact physical offset of logical block 11.
    if (old_b4[:0x10C38] != new_b4[:0x10C38]
            or struct.unpack_from("<I", old_b4, 0x10C38)[0] != expected_stage_offset
            or old_b4[0x10C3C:0x11000] != new_b4[0x10C3C:0x11000]
            or old_b4[0x11020:] != new_b4[0x11020:]):
        return False
    if old_b4[0x11000:0x11020] != hashlib.sha256(old_b11).digest():
        return False
    # Pin device-specific DTB (0x2400..0x14000) and ATAGs (0x3B000..0x40000, if present)
    # against the freshly built trusted candidate so modified DTB/ATAG content cannot pass.
    if old_b11[0x2400:0x14000] != new_b11[0x2400:0x14000]:
        return False
    if old_b11[0x3B000:] != b"\xff" * (BLOCK - 0x3B000) and old_b11[0x3B000:] != new_b11[0x3B000:]:
        return False
    from firmware_profile import STOCK_REF
    oem_size = STOCK_REF["oem_code_size"]
    if sha(old_b11[0x16000:0x16000 + oem_size]) != profile["oem_code_sha256"]:
        return False
    # Require exact 256 KiB reconstruction of a qualified release slot_loader stage.
    return _extract_leftover_block11_serial(tee1, donor=donor) == expected_serial


def has_leftover_patched_tee1_block11(tee1, *, expected_serial=None, donor=None):
    serial = _extract_leftover_block11_serial(tee1, donor=donor)
    if serial is None:
        return False
    if expected_serial is not None and serial != expected_serial:
        return False
    return True


def is_stock_with_leftover_block11(current, tee1, *, profile=None, expected_serial=None, donor=None):
    """Return True iff Boot0 and TEE1 blocks 0..4 match a qualified stock profile
    and ONLY TEE1 block 11 holds a verified leftover slot_loader stage.
    """
    from firmware_profile import STOCK_REF, canonical_boot0_tail, get_stock_profiles
    validate_boot_layout(current)
    prof = profile if profile is not None else get_stock_profiles()[0]
    if (sha(current[:0x2000]) != STOCK_REF["boot0_brlyt_sha256"]
            or sha(canonical_boot0_tail(current)) != prof["boot0_tail_sha256"]
            or len(tee1) != STOCK_REF["tee1_size"]):
        return False
    block_hashes = prof["tee1_blocks_sha256"]
    if not all(sha(tee1[n * BLOCK:(n + 1) * BLOCK]) == block_hashes[str(n)] for n in (0, 1, 2, 3, 4)):
        return False
    if sha(tee1[11 * BLOCK:12 * BLOCK]) == block_hashes["11"]:
        return False
    return has_leftover_patched_tee1_block11(tee1, expected_serial=expected_serial, donor=donor)


def is_stock_bootchain(current, tee1, *, profile=None):
    from firmware_profile import STOCK_REF, TEE1_BLOCKS, canonical_boot0_tail, get_stock_profiles
    validate_boot_layout(current)
    prof = profile if profile is not None else get_stock_profiles()[0]
    if (sha(current[:0x2000]) != STOCK_REF["boot0_brlyt_sha256"]
            or sha(canonical_boot0_tail(current)) != prof["boot0_tail_sha256"]
            or len(tee1) != STOCK_REF["tee1_size"]):
        return False
    block_hashes = prof["tee1_blocks_sha256"]
    return all(sha(tee1[n * BLOCK:(n + 1) * BLOCK]) == block_hashes[str(n)] for n in TEE1_BLOCKS)


def device_preloader(current, tee1, donor=None, *, allow_patched=False, profile=None):
    import donor_ota
    from firmware_profile import STOCK_REF, canonical_boot0_after_donor, get_stock_profiles
    validate_boot_layout(current)
    prof = profile if profile is not None else get_stock_profiles()[0]
    if donor is None:
        donor, _ = donor_ota.load_donor_pair()
    if len(tee1) != STOCK_REF["tee1_size"] or sha(current[:0x2000]) != STOCK_REF["boot0_brlyt_sha256"]:
        raise ValueError("installation requires the qualified stock preloader and TEE1")
    end = 0x8000 + struct.unpack_from("<I", donor, 0x8020)[0]
    if not 0x8300 < end <= len(donor) <= BLOCK:
        raise ValueError("invalid donor GFH length")
    if is_stock_bootchain(current, tee1, profile=prof) or (
        allow_patched and is_stock_with_leftover_block11(current, tee1, profile=prof, donor=donor)
    ):
        return current[:0x8000] + donor[0x8000:end] + current[end:]
    if (allow_patched
            and current[0x8000:end] == donor[0x8000:end]
            and (sha(current[end:]) == prof["boot0_after_donor_sha256"]
                 or sha(canonical_boot0_after_donor(current, end, prof.get("boot0_gfh_end"))) == prof["boot0_after_donor_sha256"])):
        return current[:0x8000] + donor[0x8000:end] + current[end:]
    raise ValueError("installation requires the qualified stock preloader and TEE1")


def extract_oem_code(current, tee1, *, allow_patched=False, profile=None):
    from firmware_profile import (
        canonical_boot0_tail,
        extract_oem_code_from_boot0,
        extract_oem_code_from_patched_tee1,
        get_stock_profiles,
    )
    prof = profile if profile is not None else get_stock_profiles()[0]
    if sha(canonical_boot0_tail(current)) == prof["boot0_tail_sha256"]:
        return extract_oem_code_from_boot0(current, expected_sha=prof["oem_code_sha256"])
    if allow_patched:
        return extract_oem_code_from_patched_tee1(tee1, expected_sha=prof["oem_code_sha256"])
    raise ValueError("installation requires the qualified stock preloader and TEE1")


def _read_mtd_logical(adb, shell, device, size, bad_offsets, remote_tmp):
    if not bad_offsets or shell is None:
        return adb("exec-out", "cat", device), size
    good_len = size - len(bad_offsets) * BLOCK
    shell(BACKEND, "read-logical", device, good_len, remote_tmp)
    try:
        return adb("exec-out", "cat", remote_tmp), good_len
    finally:
        try:
            shell("rm", "-f", remote_tmp)
        except Exception:
            pass


def button_fastboot_lk(adb, table, slots=("lk_a", "lk_b"), *, shell=None, bad_blocks=None):
    """Pick the qualified stock LK image (lk_a preferred, else lk_b) for button Fastboot.

    Returns immediately when lk_a qualifies so an unreadable secondary lk_b
    partition cannot block installation. Only full-length physical reads (or exact
    logical good-block reads when bad blocks exist in LK) pass qualification. If
    an ADB read raises CalledProcessError or TimeoutExpired on lk_a, falls back
    to lk_b; if neither qualifies and a read failed, re-raises fail-closed.
    """
    import lk_profiles
    from backup_device import scan_partition_bad_blocks
    from firmware_formats import mtd_partition
    read_errors = []
    bad_blocks = bad_blocks if bad_blocks is not None else {}
    for slot in slots:
        offset = lk_profiles.LK_PARTITION_OFFSETS[slot]
        try:
            device = mtd_partition(table, slot, lk_profiles.LK_PARTITION_SIZE)
        except ValueError:
            continue
        bb = bad_blocks.get(slot)
        if bb is None and shell is not None:
            try:
                bb, _ = scan_partition_bad_blocks(
                    lambda cmd: shell(*shlex.split(cmd)), BACKEND, device,
                    lk_profiles.LK_PARTITION_SIZE, slot,
                )
                bad_blocks[slot] = bb
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError) as exc:
                read_errors.append((slot, exc))
                continue
        bad_offs = bb["offsets"] if bb else []
        if bad_offs and len(bad_offs) * BLOCK >= lk_profiles.LK_PARTITION_SIZE:
            continue
        try:
            image, expected_len = _read_mtd_logical(
                adb, shell, device, lk_profiles.LK_PARTITION_SIZE, bad_offs, f"/tmp/crumpet-bc-{slot}.bin"
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            read_errors.append((slot, exc))
            continue
        if len(image) != expected_len:
            continue
        profile = lk_profiles.find_profile_for_lk(image, "crumpet", expected_size=expected_len)
        if profile is not None:
            return slot, offset, profile, image
    if read_errors:
        failed = ", ".join(slot for slot, _ in read_errors)
        raise RuntimeError(f"failed to read LK partition ({failed}) while checking button Fastboot") from read_errors[0][1]
    raise ValueError("button Fastboot requires a qualified original LK in lk_a or lk_b")


def bootchain_status(current, is_stock, candidate):
    if is_stock:
        return "stock"
    if current == candidate:
        return "already-installed"
    raise ValueError("bootchain is neither qualified stock nor this unit's exact generated patch; refusing writes")


def apply_regions(plan, write, read, event, verify_final=lambda: None, prepare=None, on_before_write=None):
    attempted = []
    notified = False
    try:
        for item in plan:
            if prepare is not None:
                prepare(item, "new")
            event("write", region=item["name"])
            if not notified and on_before_write is not None:
                notified = True
                on_before_write()
            attempted.append(item)
            write(item, "new")
            if read(item) != item["new"]:
                raise RuntimeError("readback mismatch: " + item["name"])
            event("verified", region=item["name"])
        verify_final()
    except BaseException:
        errors = []
        for item in reversed(attempted):
            try:
                if prepare is not None:
                    prepare(item, "old")
                write(item, "old")
                if read(item) != item["old"]:
                    raise RuntimeError("rollback readback mismatch")
                event("rollback-verified", region=item["name"])
            except BaseException as error:
                errors.append(item["name"] + ": " + str(error))
        if errors:
            raise RuntimeError("ROLLBACK FAILED; keep RAM recovery powered: " + "; ".join(errors))
        raise


def install(args):
    import donor_ota
    from backup_device import scan_partition_bad_blocks
    from device_data import collect, load_device_data, DUMMY_MEID
    from firmware_profile import DEFAULT_DONOR_CACHE, REQUIRED_PARTITIONS, STOCK_REF
    from firmware_formats import mtd_partition
    from build_bootchain import write_candidate

    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    log = work / "events.jsonl"

    def event(kind, **values):
        line = json.dumps(dict(event=kind, **values))
        with log.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")
        print(line, flush=True)

    def adb(*parts):
        return subprocess.run([args.adb, "-s", args.serial, *map(str, parts)],
                              check=True, capture_output=True, timeout=180).stdout

    def shell(*parts):
        return adb("shell", shlex.join(map(str, parts)))

    donor_preloader, donor_atf = donor_ota.load_donor_pair(
        donor_dir=getattr(args, "donor_dir", None),
        donor_ota=getattr(args, "donor_ota", None),
        download=bool(getattr(args, "download_donor", False)),
        cache_dir=DEFAULT_DONOR_CACHE,
    )

    metadata = json.loads((ROOT / "recovery-tools.json").read_text())
    if sha(adb("exec-out", "cat", BACKEND)) != metadata["crumpet-bootchain_sha256"]:
        raise ValueError("RAM recovery bootchain helper differs from this VM bundle")
    collect(work / "device-data", args.adb, args.serial)
    data = load_device_data(work / "device-data")
    data.update(meid=DUMMY_MEID, meid_source="explicit software dummy EchoMuseDummyID1")
    table = adb("shell", "cat /proc/mtd").decode()
    devices = {name: mtd_partition(table, name, size)
               for name, (_, size) in REQUIRED_PARTITIONS.items()}

    # Preflight bad-block scan across all boot-relevant partitions before any writes.
    min_good_blocks = {"brhgptpl_0": 1, "tee1": 12, "tee2": 10, "misc": 2, "boot_a": 1, "boot_b": 1}
    bad_blocks: dict[str, dict] = {}
    good_offsets: dict[str, list[int]] = {}
    shell_str = lambda cmd: shell(*shlex.split(cmd))
    for name, need in min_good_blocks.items():
        size = REQUIRED_PARTITIONS[name][1]
        bad_blocks[name], good_offsets[name] = scan_partition_bad_blocks(
            shell_str, BACKEND, devices[name], size, name,
            min_good=need, allow_bad=(name != "brhgptpl_0"),
        )

    def read_logical_partition(name):
        device, size = devices[name], REQUIRED_PARTITIONS[name][1]
        logical, expected_len = _read_mtd_logical(
            adb, shell, device, size, bad_blocks[name]["offsets"], f"/tmp/crumpet-bc-{name}.bin"
        )
        if len(logical) != expected_len:
            raise ValueError("short NAND backup")
        return logical, (logical if len(logical) == size else logical.ljust(size, b"\xff"))

    backups = {}
    logical_raw = {}
    for name in ("brhgptpl_0", "tee1", "tee2"):
        device, size = devices[name], REQUIRED_PARTITIONS[name][1]
        info = shell(BACKEND, "info", device).decode()
        if not all(re.search(r"\b" + key + "=" + str(value) + r"\b", info)
                   for key, value in (("size", size), ("erasesize", BLOCK), ("writesize", 4096))):
            raise ValueError("unexpected NAND geometry")
        raw_good, padded = read_logical_partition(name)
        (work / f"original-{name}.bin").write_bytes(raw_good)
        logical_raw[name] = raw_good
        backups[name] = padded
    ensure = bool(getattr(args, "ensure", False))
    stock_profile, tee2_report = select_stock_profile(
        backups["brhgptpl_0"], backups["tee1"], backups["tee2"],
        donor=donor_preloader, allow_patched=ensure,
    )
    stock = is_stock_bootchain(backups["brhgptpl_0"], backups["tee1"], profile=stock_profile)
    post_ota_leftover = (
        ensure
        and not stock
        and is_stock_with_leftover_block11(
            backups["brhgptpl_0"], backups["tee1"],
            profile=stock_profile, expected_serial=data["serial"], donor=donor_preloader,
        )
    )
    if post_ota_leftover:
        event("post-ota-leftover-block11", profile=stock_profile["name"])
    elif ensure and not stock and is_stock_with_leftover_block11(
        backups["brhgptpl_0"], backups["tee1"], profile=stock_profile, donor=donor_preloader
    ):
        raise ValueError("TEE1 block 11 belongs to a different device serial; refusing writes")
    preloader = device_preloader(backups["brhgptpl_0"], backups["tee1"],
                                 donor=donor_preloader, allow_patched=ensure, profile=stock_profile)
    oem_code = extract_oem_code(backups["brhgptpl_0"], backups["tee1"],
                                allow_patched=ensure, profile=stock_profile)
    stage_offset = REQUIRED_PARTITIONS["tee1"][0] + good_offsets["tee1"][11]
    if getattr(args, "button_fastboot", False):
        from lk_bootargs import prepare
        if "preloader_atags" not in data:
            raise ValueError("original ATAG capture missing; start RAM recovery with the updated Fastboot bundle")
        fastboot_args = prepare(data["preloader_atags"])
        validate_boot_layout(backups["brhgptpl_0"])
        slot, lk_offset, lk_profile, lk = button_fastboot_lk(
            adb, table, shell=shell, bad_blocks=bad_blocks
        )
        (work / f"original-{slot}.bin").write_bytes(lk)
        def build_for_lk(offset, profile, out_dir=None):
            dest = out_dir if out_dir is not None else work / "firmware"
            built = write_candidate(
                dest, data, tee1=backups["tee1"], fastboot_args=fastboot_args,
                donor_preloader=donor_preloader, donor_atf=donor_atf, oem_code=oem_code,
                donor_dir=getattr(args, "donor_dir", None),
                tee2_atf_size=stock_profile["tee2_atf_size"], tee2_tee_size=stock_profile["tee2_tee_size"],
                lk_body_size=profile.body_size, lk_offset=offset, stage_offset=stage_offset,
            )
            return built, (dest / "tee1_firmware_candidate.bin").read_bytes()
        manifest, new_tee1 = build_for_lk(lk_offset, lk_profile)
        if (
            not stock
            and not post_ota_leftover
            and slot == "lk_a"
            and (backups["brhgptpl_0"], backups["tee1"]) != (preloader, new_tee1)
        ):
            try:
                alt_slot, alt_offset, alt_profile, alt_lk = button_fastboot_lk(
                    adb, table, slots=("lk_b",), shell=shell, bad_blocks=bad_blocks
                )
            except (RuntimeError, ValueError):
                alt_slot = None
            if alt_slot is not None:
                alt_dir = work / "firmware-alt"
                alt_manifest, alt_tee1 = build_for_lk(alt_offset, alt_profile, out_dir=alt_dir)
                if (backups["brhgptpl_0"], backups["tee1"]) == (preloader, alt_tee1):
                    shutil.rmtree(work / "firmware")
                    alt_dir.rename(work / "firmware")
                    slot, lk_offset, lk_profile, lk = alt_slot, alt_offset, alt_profile, alt_lk
                    manifest, new_tee1 = alt_manifest, alt_tee1
                    (work / f"original-{slot}.bin").write_bytes(lk)
                else:
                    shutil.rmtree(alt_dir, ignore_errors=True)
    else:
        manifest = write_candidate(
            work / "firmware", data, tee1=backups["tee1"],
            donor_preloader=donor_preloader, donor_atf=donor_atf, oem_code=oem_code,
            donor_dir=getattr(args, "donor_dir", None),
            tee2_atf_size=stock_profile["tee2_atf_size"], tee2_tee_size=stock_profile["tee2_tee_size"],
            stage_offset=stage_offset,
        )
        new_tee1 = (work / "firmware/tee1_firmware_candidate.bin").read_bytes()
    if post_ota_leftover:
        old_b11 = backups["tee1"][11 * BLOCK:12 * BLOCK]
        new_b11 = new_tee1[11 * BLOCK:12 * BLOCK]
        if (old_b11[0x2400:0x14000] != new_b11[0x2400:0x14000]
                or (old_b11[0x3B000:] != b"\xff" * (BLOCK - 0x3B000)
                    and old_b11[0x3B000:] != new_b11[0x3B000:])):
            raise ValueError(
                "leftover TEE1 block 11 DTB or ATAG data does not match this unit's trusted firmware; refusing writes"
            )
        state = "stock-after-ota"
    elif (ensure and not stock
          and (backups["brhgptpl_0"], backups["tee1"]) != (preloader, new_tee1)
          and is_prior_patched_bootchain(
              backups["brhgptpl_0"], backups["tee1"], preloader, new_tee1,
              data["serial"], stock_profile,
              donor=donor_preloader, expected_stage_offset=stage_offset,
          )):
        state = "upgrade-installed"
        event("upgrade-bootchain", profile=stock_profile["name"])
    else:
        state = bootchain_status((backups["brhgptpl_0"], backups["tee1"]), stock, (preloader, new_tee1))
    bad_block_summary = {n: bb["offsets"] for n, bb in bad_blocks.items() if bb["bad"] > 0}
    if state == "already-installed":
        if adb("exec-out", "cat", devices["idme_nand"]) != data["idme"]:
            raise ValueError("device identity changed")
        plan_doc = dict(
            device_serial=data["serial"], idme_sha256=sha(data["idme"]),
            bootchain_state=state, dummy_meid=True, firmware=manifest,
            **tee2_report,
            regions=[], ubi_writes=0, efuse_writes=0, boot_image_writes=0)
        if bad_block_summary:
            plan_doc["bad_blocks"] = bad_block_summary
        (work / "install-plan.json").write_text(json.dumps(plan_doc, indent=2) + "\n")
        event("already-installed", execute=args.execute, writes=0)
        return
    plan = []
    for name, block in [("tee1", n) for n in (11, 4, 3, 2, 1, 0)] + [("brhgptpl_0", 0)]:
        logical_offset = block * BLOCK
        phys_offset = 0 if name == "brhgptpl_0" else good_offsets["tee1"][block]
        new = preloader if name == "brhgptpl_0" else new_tee1[logical_offset:logical_offset + BLOCK]
        old = backups[name][logical_offset:logical_offset + BLOCK]
        if len(new) != BLOCK:
            raise ValueError("wrong candidate block length")
        if new == old:
            continue
        item = dict(name=f"{name}-block{block}", device=devices[name],
                    offset=phys_offset, new=new, old=old)
        if name == "tee1" and phys_offset != logical_offset:
            item["logical_block"] = block
        shell(BACKEND, "check", item["device"], phys_offset, BLOCK)
        for kind in ("new", "old"):
            (work / f'{item["name"]}-{kind}.bin').write_bytes(item[kind])
        plan.append(item)
    report = dict(device_serial=data["serial"], idme_sha256=sha(data["idme"]), bootchain_state=state,
                  dummy_meid=True, firmware=manifest,
                  **tee2_report,
                  regions=[{k: v for k, v in item.items() if k not in ("new", "old")} |
                           dict(new_sha256=sha(item["new"]), old_sha256=sha(item["old"])) for item in plan],
                  ubi_writes=0, efuse_writes=0, boot_image_writes=0)
    if bad_block_summary:
        report["bad_blocks"] = bad_block_summary
    (work / "install-plan.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    event("plan-ready", path=str(work / "install-plan.json"), execute=args.execute)
    if not args.execute:
        return
    if adb("exec-out", "cat", devices["idme_nand"]) != data["idme"]:
        raise ValueError("device identity changed")
    for name in ("brhgptpl_0", "tee1", "tee2"):
        cur_raw, _ = read_logical_partition(name)
        if cur_raw != logical_raw[name]:
            raise ValueError("source NAND changed while preparing plan")

    remote_write = "/tmp/crumpet-bootchain-install.bin"

    def prepare(item, kind):
        if adb("exec-out", "cat", devices["idme_nand"]) != data["idme"]:
            raise ValueError("physical device changed; refusing write/rollback on another unit")
        path = work / f'{item["name"]}-{kind}.bin'
        if path.read_bytes() != item[kind]:
            raise ValueError("local candidate/backup changed")
        adb("push", path, remote_write)
        if sha(adb("exec-out", "cat", remote_write)) != sha(item[kind]):
            raise ValueError("ADB upload changed")

    def write(item, kind):
        shell(BACKEND, "write", item["device"], item["offset"], remote_write)

    def read(item):
        remote = "/tmp/crumpet-bootchain-readback.bin"
        shell(BACKEND, "read", item["device"], item["offset"], BLOCK, remote)
        return adb("exec-out", "cat", remote)

    expected = bytearray(logical_raw["tee1"])
    phys_to_logical = {off: idx * BLOCK for idx, off in enumerate(good_offsets["tee1"])}
    for item in plan:
        if item["device"] == devices["tee1"]:
            log_off = phys_to_logical[item["offset"]]
            expected[log_off:log_off + BLOCK] = item["new"]

    def verify_final():
        cur_boot0, _ = read_logical_partition("brhgptpl_0")
        cur_tee1, _ = read_logical_partition("tee1")
        if cur_boot0 != preloader or cur_tee1 != expected:
            raise RuntimeError("full partition readback mismatch")

    on_before_write = getattr(args, "on_before_write", None)
    apply_regions(plan, write, read, event, verify_final, prepare=prepare, on_before_write=on_before_write)
    event("install-complete", reboot=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF", help="ADB transport serial")
    parser.add_argument("--work", required=True, type=Path, help="new private backup/output directory")
    parser.add_argument("--dummy-meid", action="store_true", help="explicit software dummy ID")
    parser.add_argument("--no-button-fastboot", dest="button_fastboot", action="store_false", default=True,
                        help="omit the action-button LK path (compatibility with old recovery captures)")
    parser.add_argument("--donor-dir", type=Path, help="directory containing verified NS6548 donor files")
    parser.add_argument("--donor-ota", type=Path, help="local Fire OS 6.5.4.8 (NS6548/3252) OTA .bin/.zip")
    parser.add_argument("--download-donor", action="store_true",
                        help="download required NS6548 donor byte ranges (~2.2 MiB) from Amazon's official OTA URL")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--ensure", action="store_true", help="accept the exact per-device patch as already installed")
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args()
    if not args.dummy_meid:
        parser.error("original MEID capture is unqualified; this installer requires --dummy-meid")
    if args.execute and not args.yes:
        parser.error("--execute requires --yes")
    install(args)


if __name__ == "__main__":
    main()
