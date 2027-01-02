"""Doebrite and Pascal bootchain support."""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import shlex
import struct
import subprocess
import uuid
import zlib
from pathlib import Path

import build_echo_fastboot as fastboot

HERE = Path(__file__).resolve().parent
STAGE2_SOURCE = HERE / "doebrite_stage2.S"

BLOCK = 0x40000
BOOT0_SIZE = 0x40000
BOOT_SLOT_PHYSICAL_SIZE = 0xF40000
BOOT_SLOT_CHAINB_SIZE = 0x4000000
GPT_HEADER_OFF = 0x3000
GPT_ENTRIES_OFF = 0x4000
GPT_ENTRY_COUNT = 32
GPT_ENTRY_STRIDE = 128
GPT_MAX_END = 0x8000

BOOT_A_START_LBA = 0x1300
BOOT_A_STOCK_END_LBA = 0x223F
BOOT_A_64M_END_LBA = 0x52FF
BOOT_B_START_LBA = 0x2740
BOOT_B_STOCK_END_LBA = 0x367F
BOOT_B_64M_END_LBA = 0x673F

EXPECTED_PARTITIONS = {
    "brhgptpl_0": (0x0, 0x3F),
    "reserve0": (0x40, 0xFF),
    "lk_a": (0x100, 0x27F),
    "lk_b": (0x280, 0x3FF),
    "brhgptpl_1": (0x400, 0x43F),
    "reserve1": (0x440, 0x5FF),
    "idme_nand": (0x600, 0x7FF),
    "brhgptpl_2": (0x800, 0x83F),
    "reserve2": (0x840, 0x9FF),
    "misc": (0xA00, 0xBFF),
    "brhgptpl_3": (0xC00, 0xC3F),
    "reserve3": (0xC40, 0xDFF),
    "tee1": (0xE00, 0x12FF),
    "tee2": (0x2240, 0x273F),
    "persist": (0x3680, 0x3E7F),
    "userdata": (0x3E80, 0x1FDFF),
}
BOOT_A_PARTITION = "boot_a"
BOOT_B_PARTITION = "boot_b"
BOOT_SLOT_NAMES = (BOOT_A_PARTITION, BOOT_B_PARTITION)

LK_MAGIC = 0x58881688
LK_DSIZE = 233532
LK_BODY_SHA256 = "0a78a3b4cdf525bdd7cf9b3cd0bb73a9a594d32ce89e8938702969c43e04142c"
LK_REGION_OFFSET = 0x200
LK_REGION_SIZE = 0x1080

PAGE_SIZE = 0x03293368
KERNEL_PAGES = 79
RAMDISK_PAGES = 0
COPY_BASE = 0x45000000
MASK32 = 0xFFFFFFFF
KERNEL_SIZE = (KERNEL_PAGES - 1) * PAGE_SIZE + 1
HASH_LENGTH = ((KERNEL_PAGES + RAMDISK_PAGES + 1) * PAGE_SIZE) & MASK32
COPY_LENGTH = ((KERNEL_PAGES + RAMDISK_PAGES + 2) * PAGE_SIZE) & MASK32
COPY_DEST = (COPY_BASE - PAGE_SIZE) & MASK32
AUTH_ENTRY_VA = 0x41E00F58
LK_BASE_VA = 0x41E00000
LK_IMAGE_OFFSET = 0x93368
HOOK_OFFSET = AUTH_ENTRY_VA - COPY_DEST
STAGE2_OFFSET = 0x1000
STAGE2_VA = COPY_DEST + STAGE2_OFFSET
NAME_OFFSET = 0x1800
NAME_VA = COPY_DEST + NAME_OFFSET
PAYLOAD_OFFSET = Q = 0x100000
KERNEL_ADDR = 0x40008000
RAMDISK_ADDR = 0x44000000
SECOND_ADDR = 0x40F00000
TAG_ADDR = 0x4E000000
OS_VERSION = 0x0E0411A3
STAGING = 0x45000000
KERNEL_LIMIT = 0x1000000
FDT_MAGIC = bytes.fromhex("d00dfeed")

NAND_READ = 0x41E19B8C
PRINTF = 0x41E1FE0C
G1_SLOT = 0x41E38F00
G2_SLOT = 0x41E38E28
G3_SLOT = 0x41E38E24
# Pascal's GPT, boot-slot layout and LK restore region geometry are Doebrite's.
# Its LK is the same source commit, with printf 4 bytes lower and .data 0x60 lower.
PASCAL_LK_DSIZE = 233436
PASCAL_LK_BODY_SHA256 = "fbdf6fed7e9f6f5a5efcc417ba864c3d4a19e535da91aeb303b01f83407bfc0d"
PASCAL_STAGE2_MOVED = {
    PRINTF: 0x41E1FE08,
    G1_SLOT: 0x41E38EA0,
    G2_SLOT: 0x41E38DC8,
    G3_SLOT: 0x41E38DC4,
}
BOARDS = ("doebrite", "pascal")
EXPECTED_STAGE2_LITERALS = (
    STAGING, None, NAME_VA, Q,
    G2_SLOT, None, None,
    G1_SLOT, None,
    G3_SLOT, None,
    None, None,
)

ACTIVE_SLOT_SCRIPT = "/sbin/crumpet-active-slot.sh"
DEFAULT_MTD_HELPER = "/sbin/crumpet-rollback-mtd"
SHARED_GPT_REBOOT_MARKER = "/tmp/doebrite-gpt-reboot-required"
BCB_MASK_SUCCESS = 0x80


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def _parse_gpt(image: bytes) -> dict:
    _require(len(image) == BOOT0_SIZE, "Unexpected brhgptpl_0 size")
    header = image[GPT_HEADER_OFF:GPT_HEADER_OFF + 0x5C]
    _require(header[:8] == b"EFI PART", "GPT header signature missing")
    _require(struct.unpack_from("<I", header, 8)[0] == 0x10000, "Unsupported GPT revision")
    header_size = struct.unpack_from("<I", header, 12)[0]
    _require(92 <= header_size <= 4096 and GPT_HEADER_OFF + header_size <= GPT_MAX_END,
             "Invalid GPT header size")
    stored_crc = struct.unpack_from("<I", header, 16)[0]
    check = bytearray(image[GPT_HEADER_OFF:GPT_HEADER_OFF + header_size])
    struct.pack_into("<I", check, 16, 0)
    _require(zlib.crc32(check) & MASK32 == stored_crc, "Invalid GPT header CRC32")
    entries_lba, count, stride, entries_crc = struct.unpack_from("<QIII", header, 72)
    entries_start = 0x2000 + entries_lba * 4096
    entries_end = entries_start + count * stride
    _require(stride == GPT_ENTRY_STRIDE and count > 0 and count <= 128,
             "Invalid GPT entry geometry")
    _require(GPT_ENTRIES_OFF <= entries_start < entries_end <= GPT_MAX_END,
             "GPT entry array outside brhgptpl_0 header region")
    entries = image[entries_start:entries_end]
    _require(zlib.crc32(entries) & MASK32 == entries_crc, "Invalid GPT entry array CRC32")
    partitions = {}
    guids = set()
    for index in range(count):
        record = entries[index * stride:(index + 1) * stride]
        if record[:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", record, 32)
        _require(first <= last, "Invalid GPT partition bounds")
        name = record[56:128].decode("utf-16le", errors="strict").split("\0", 1)[0]
        _require(name and name not in partitions, "Duplicate or empty GPT partition name")
        _require(last < 0x20000, "Unexpected GPT partition range")
        partitions[name] = (first, last)
        guids.add(record[16:32])
    return {
        "header": bytes(image[GPT_HEADER_OFF:GPT_HEADER_OFF + header_size]),
        "header_size": header_size,
        "disk_guid": image[GPT_HEADER_OFF + 56:GPT_HEADER_OFF + 72],
        "entries_start": entries_start,
        "entries_size": count * stride,
        "partitions": partitions,
        "guids": guids,
    }


def validate_boot0(image: bytes) -> dict:
    gpt = _parse_gpt(image)
    partitions = gpt["partitions"]
    _require(set(partitions) == set(EXPECTED_PARTITIONS) | set(BOOT_SLOT_NAMES),
             "Unexpected Doebrite GPT partition set")
    for name, (first, last) in EXPECTED_PARTITIONS.items():
        _require(partitions.get(name) == (first, last),
                 f"Unexpected GPT range: {name}")
    a_start, a_end = partitions[BOOT_A_PARTITION]
    b_start, b_end = partitions[BOOT_B_PARTITION]
    _require(a_start == BOOT_A_START_LBA, "Unexpected boot_a start LBA")
    _require(a_end in (BOOT_A_STOCK_END_LBA, BOOT_A_64M_END_LBA),
             "Unexpected boot_a end LBA")
    shared_layout = (b_start, b_end) == (BOOT_A_START_LBA, BOOT_A_64M_END_LBA)
    _require(b_start == BOOT_B_START_LBA or shared_layout,
             "Unexpected boot_b start LBA")
    _require(b_end in (BOOT_B_STOCK_END_LBA, BOOT_B_64M_END_LBA) or shared_layout,
             "Unexpected boot_b end LBA")
    _require((a_end == BOOT_A_STOCK_END_LBA) == (b_end == BOOT_B_STOCK_END_LBA) or shared_layout,
             "Mixed boot-slot GPT layout")
    return gpt


def is_shared_gpt(image: bytes) -> bool:
    try:
        gpt = validate_boot0(image)
    except ValueError:
        return False
    return gpt["partitions"][BOOT_B_PARTITION] == (BOOT_A_START_LBA, BOOT_A_64M_END_LBA)


def has_stale_shared_gpt_session(shell_fn) -> bool:
    """Return True if this live RAM recovery session upgraded a shared-slot GPT
    and therefore still holds the stale boot_b->boot_a MTD mapping in kernel memory.
    Requires confirmed ENOENT absence to return False; raises ValueError on
    filesystem errors, empty output, or ambiguous responses (fail closed).
    """
    quoted = shlex.quote(SHARED_GPT_REBOOT_MARKER)
    res = shell_fn(
        f"if [ -e {quoted} ]; then echo stale; "
        f"else err=$(ls -d {quoted} 2>&1 >/dev/null); "
        f"case \"$err\" in *'No such file or directory'*) echo clean ;; "
        f"*) echo \"error:$err\" ;; esac; fi"
    ).strip()
    if res == "stale":
        return True
    if res == "clean":
        return False
    raise ValueError(
        f"Unrecognized Doebrite shared-GPT session marker probe response: {res!r}"
    )


def classify_boot_slot_safety(image: bytes, shell_fn) -> str:
    """Validate Boot0 GPT and the live recovery session marker (fail closed).

    Returns:
      - ``"shared_gpt"`` if Boot0 has the legacy shared-slot GPT (boot_b aliases boot_a).
      - ``"stale_session"`` if Boot0 is independent but this recovery session upgraded a shared GPT.
      - ``"independent"`` only when Boot0 passes ``validate_boot0()`` with separate boot_a/boot_b
        AND the session marker probe explicitly confirms ``"clean"``.

    Raises ValueError if Boot0 is truncated/invalid or the session marker probe is ambiguous.
    """
    gpt = validate_boot0(image)
    if gpt["partitions"][BOOT_B_PARTITION] == (BOOT_A_START_LBA, BOOT_A_64M_END_LBA):
        return "shared_gpt"
    if has_stale_shared_gpt_session(shell_fn):
        return "stale_session"
    return "independent"


def is_gpt_64m(image: bytes) -> bool:
    try:
        gpt = validate_boot0(image)
    except ValueError:
        return False
    return (gpt["partitions"][BOOT_A_PARTITION] == (BOOT_A_START_LBA, BOOT_A_64M_END_LBA)
            and gpt["partitions"][BOOT_B_PARTITION] == (BOOT_B_START_LBA, BOOT_B_64M_END_LBA))


def patch_gpt_64m(image: bytes) -> bytes:
    gpt = validate_boot0(image)
    out = bytearray(image)
    entries_start = gpt["entries_start"]
    stride = GPT_ENTRY_STRIDE
    targets = {
        BOOT_A_PARTITION: (BOOT_A_START_LBA, BOOT_A_64M_END_LBA),
        BOOT_B_PARTITION: (BOOT_B_START_LBA, BOOT_B_64M_END_LBA),
    }
    seen = set()
    for index in range(gpt["entries_size"] // stride):
        offset = entries_start + index * stride
        record = out[offset:offset + stride]
        if record[:16] == bytes(16):
            continue
        name = record[56:128].decode("utf-16le").split("\0", 1)[0]
        if name in targets:
            struct.pack_into("<QQ", out, offset + 32, *targets[name])
            seen.add(name)
    _require(seen == set(targets), "Boot slot partition missing from GPT")
    entries = out[entries_start:entries_start + gpt["entries_size"]]
    struct.pack_into("<I", out, GPT_HEADER_OFF + 88, zlib.crc32(entries) & MASK32)
    header_size = gpt["header_size"]
    struct.pack_into("<I", out, GPT_HEADER_OFF + 16, 0)
    struct.pack_into("<I", out, GPT_HEADER_OFF + 16,
                     zlib.crc32(out[GPT_HEADER_OFF:GPT_HEADER_OFF + header_size]) & MASK32)
    result = bytes(out)
    _require(result[:0x2000] == image[:0x2000], "GPT patch changed Boot0 header area")
    _require(result[0x8000:] == image[0x8000:], "GPT patch changed stock preloader")
    patched = validate_boot0(result)
    _require(patched["disk_guid"] == gpt["disk_guid"], "GPT patch changed disk GUID")
    _require(patched["guids"] == gpt["guids"], "GPT patch changed partition GUIDs")
    _require(is_gpt_64m(result), "Boot-slot GPT verification failed")
    return result


def _require_board(board: str) -> None:
    _require(board in BOARDS, f"Unsupported bootchain board: {board!r}")


def _lk_reference(board: str) -> tuple[int, str]:
    _require_board(board)
    if board == "pascal":
        return PASCAL_LK_DSIZE, PASCAL_LK_BODY_SHA256
    return LK_DSIZE, LK_BODY_SHA256


def validate_lk(lk: bytes, board: str = "doebrite") -> bytes:
    want_dsize, want_sha256 = _lk_reference(board)
    _require(len(lk) >= LK_REGION_OFFSET + want_dsize, "LK partition too short")
    magic, dsize = struct.unpack_from("<II", lk, 0)
    _require(magic == LK_MAGIC, f"Unexpected LK header magic {magic:#x}")
    _require(dsize == want_dsize, f"Unexpected LK body size {dsize}")
    body = lk[LK_REGION_OFFSET:LK_REGION_OFFSET + dsize]
    _require(_sha(body) == want_sha256,
             f"Connected LK does not match the qualified {board.capitalize()} LK build")
    return body


def lk_restore_region(lk: bytes, board: str = "doebrite") -> bytes:
    validate_lk(lk, board)
    region = lk[LK_REGION_OFFSET:LK_REGION_OFFSET + LK_REGION_SIZE]
    _require(len(region) == LK_REGION_SIZE, "Short LK restore region")
    return region


def parse_boot_image(image: bytes) -> dict:
    _require(len(image) >= 0x800 and image[:8] == b"ANDROID!",
             "Source boot partition does not start with ANDROID! header")
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, second_addr, tags_addr, page = \
        struct.unpack_from("<8I", image, 8)
    _require(page in (0x800, 0x1000, 0x2000, 0x4000), f"Unsupported boot page size {page}")
    _require(second_size == 0, "Boot images with a second stage are not supported")
    _require(kernel_size > 0 and page + kernel_size <= len(image),
             "Invalid boot kernel geometry")
    section = image[page:page + kernel_size]
    if section[:4] == bytes.fromhex("88168858"):
        dsize = struct.unpack_from("<I", section, 4)[0]
        _require(0x200 + dsize <= len(section), "Invalid MTK kernel header size")
        kernel = section[0x200:0x200 + dsize]
        kernel_name = section[8:32].split(b"\0", 1)[0]
    else:
        kernel = section
        kernel_name = b""
    _require(len(kernel) >= 0x28 and kernel[0x24:0x28] == bytes.fromhex("18286f01"),
             "Boot kernel is not an ARM zImage")
    align = lambda n: ((n + page - 1) // page) * page
    ramdisk_offset = page + align(kernel_size)
    _require(ramdisk_size > 0 and ramdisk_offset + ramdisk_size <= len(image),
             "Invalid boot ramdisk geometry")
    ramdisk = image[ramdisk_offset:ramdisk_offset + ramdisk_size]
    _require(ramdisk[:3] == b"\x1f\x8b\x08", "Boot ramdisk is not gzip")
    try:
        gzip.decompress(ramdisk)
    except OSError as error:
        raise ValueError(f"Invalid gzip boot ramdisk: {error}") from None
    raw_cmdline = image[64:576].split(b"\0", 1)[0]
    try:
        cmdline = raw_cmdline.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("Boot command line is not ASCII") from None
    return {
        "kernel": kernel,
        "ramdisk": ramdisk,
        "cmdline": cmdline,
        "kernel_addr": kernel_addr,
        "ramdisk_addr": ramdisk_addr,
        "tags_addr": tags_addr,
        "second_addr": second_addr,
        "kernel_name": kernel_name,
        "page_size": page,
    }


def _build_cmdline(source_cmdline: str, initrd_addr: int, ramdisk_len: int, slot: str) -> bytes:
    tokens = source_cmdline.split()
    rest = [token for token in tokens
            if not token.startswith("bootopt=")
            and not token.startswith("initrd=")
            and not token.startswith("androidboot.slot_suffix=")]
    parts = [
        "bootopt=64S3,32N2,32N2",
        f"initrd={initrd_addr:#x},{ramdisk_len:#x}",
        f"androidboot.slot_suffix=_{slot}",
        *rest,
    ]
    cmdline = " ".join(parts).encode("ascii") + b"\0"
    _require(len(cmdline) <= 512, "Boot command line exceeds the 512-byte header field")
    return cmdline


def _select_dtb(kernel: bytes, board: str = "doebrite") -> bytes:
    _require_board(board)
    _, dtb = fastboot.recovery_dtb(kernel, board=board)
    _require(len(dtb) <= 0x100000, f"{board.capitalize()} DTB exceeds the LK 1 MiB backward scan window")
    return dtb


def _patch_dtb(dtb: bytes, cmdline: bytes) -> bytes:
    patched = fastboot.patch_bootargs(dtb, cmdline)
    out = bytearray(patched)
    search = 1
    while True:
        embedded = out.find(FDT_MAGIC, search)
        if embedded < 0:
            break
        out[embedded + 3] ^= 0x01
        search = embedded + 4
    _require(out[:4] == FDT_MAGIC and struct.unpack_from(">I", out, 4)[0] == len(out),
             "Patched DTB header became invalid")
    _require(out.find(FDT_MAGIC, 1) < 0, "Embedded FDT magic still present")
    return bytes(out)


def _stage2_source(board: str = "doebrite") -> str:
    """Stage-2 source with the LK addresses of ``board``."""
    _require_board(board)
    source = STAGE2_SOURCE.read_text(encoding="utf-8")
    if board == "pascal":
        for old, new in PASCAL_STAGE2_MOVED.items():
            literal = f"0x{old:08X}"
            _require(source.count(literal) >= 1, f"Stage-2 source must contain {literal}")
            source = source.replace(literal, f"0x{new:08X}")
    return source


def _assemble_stage2(pay_len: int, klen: int, ram_len: int, stg_ramdisk: int,
                     board: str = "doebrite") -> bytes:
    source = _stage2_source(board)
    values = {
        "__PAY_LEN__": f"{pay_len:#x}",
        "__KLEN__": f"{klen:#x}",
        "__RAM_LEN__": f"{ram_len:#x}",
        "__STG_RAMDISK__": f"{stg_ramdisk:#x}",
    }
    for marker, value in values.items():
        _require(source.count(marker) >= 1, f"Stage-2 source must contain {marker}")
        source = source.replace(marker, value)
    _require(not re.search(r"__[A-Z_]+__", source), "Unfilled Stage-2 placeholder remains")
    from keystone import KS_ARCH_ARM, KS_MODE_THUMB, Ks
    assembler = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    encoded, count = assembler.asm(source, STAGE2_VA)
    _require(count > 0 and len(encoded) > 0, "Stage-2 payload did not assemble")
    blob = bytes(encoded)
    _require(len(blob) <= NAME_OFFSET - STAGE2_OFFSET, "Stage-2 payload overlaps name field")
    _require(b"M3OK\r\n" in blob and b"M3E%d\r\n" in blob, "Stage-2 UART markers missing")
    return blob


def _assemble_hook() -> bytes:
    from keystone import KS_ARCH_ARM, KS_MODE_THUMB, Ks
    encoded, count = Ks(KS_ARCH_ARM, KS_MODE_THUMB).asm(
        f"b.w {STAGE2_VA:#x}", AUTH_ENTRY_VA)
    _require(count == 1 and len(encoded) == 4, "Auth-entry hook must be exactly 4 bytes")
    return bytes(encoded)


def wrap_boot_image(boot_img: bytes, lk_bytes: bytes, slot: str, board: str = "doebrite"):
    _require(slot in ("a", "b"), f"Invalid slot: {slot!r}")
    lk_region = lk_restore_region(lk_bytes, board)
    parts = parse_boot_image(boot_img)
    kernel = parts["kernel"]
    ramdisk = parts["ramdisk"]
    dtb = _select_dtb(kernel, board)

    kernel_dtb_offset = (len(kernel) + 7) & ~7
    klen_guess = kernel_dtb_offset + len(dtb)
    ram_off_guess = (klen_guess + 0xFFF) & ~0xFFF
    initrd_guess = STAGING + ram_off_guess
    patched_dtb = None
    cmdline = b""
    for _ in range(4):
        candidate_cmdline = _build_cmdline(parts["cmdline"], initrd_guess, len(ramdisk), slot)
        patched_dtb = _patch_dtb(dtb, candidate_cmdline)
        klen = kernel_dtb_offset + len(patched_dtb)
        ram_off = (klen + 0xFFF) & ~0xFFF
        stg_ramdisk = STAGING + ram_off
        if stg_ramdisk == initrd_guess:
            cmdline = candidate_cmdline
            break
        initrd_guess = stg_ramdisk
    else:
        raise ValueError("Could not converge initrd address for the boot container")
    _require(stg_ramdisk == initrd_guess, "Unstable initrd address")
    _require(klen <= KERNEL_LIMIT, "Kernel+DTB payload exceeds limit")
    payload_len = ram_off + len(ramdisk)
    _require(PAYLOAD_OFFSET + payload_len <= BOOT_SLOT_PHYSICAL_SIZE,
             f"Boot payload ({PAYLOAD_OFFSET + payload_len:#x}) exceeds the physical slot")
    payload = (
        kernel + bytes(kernel_dtb_offset - len(kernel)) + patched_dtb
        + bytes(ram_off - klen) + ramdisk
    )
    _require(len(payload) == payload_len, "Payload layout mismatch")
    _require(payload[:0x28] == kernel[:0x28], "Kernel does not start the payload")
    _require(payload[kernel_dtb_offset:kernel_dtb_offset + 4] == FDT_MAGIC,
             "DTB not placed after kernel")
    _require(payload[ram_off:ram_off + len(ramdisk)] == ramdisk,
             "Ramdisk not placed at align4k(klen)")

    stage2 = _assemble_stage2(payload_len, klen, len(ramdisk), stg_ramdisk, board)
    hook = _assemble_hook()
    _require(HOOK_OFFSET + len(hook) <= LK_IMAGE_OFFSET + LK_REGION_SIZE,
             "Hook lies outside LK restore region")

    image = bytearray(BOOT_SLOT_PHYSICAL_SIZE)
    image[:8] = b"ANDROID!"
    struct.pack_into("<8I", image, 8, KERNEL_SIZE, KERNEL_ADDR, 0, RAMDISK_ADDR,
                     0, SECOND_ADDR, TAG_ADDR, PAGE_SIZE)
    struct.pack_into("<II", image, 40, 0, OS_VERSION)
    image[64:64 + 512] = cmdline.ljust(512, b"\0")
    image[LK_IMAGE_OFFSET:LK_IMAGE_OFFSET + LK_REGION_SIZE] = lk_region
    image[HOOK_OFFSET:HOOK_OFFSET + len(hook)] = hook
    image[STAGE2_OFFSET:STAGE2_OFFSET + len(stage2)] = stage2
    image[NAME_OFFSET:NAME_OFFSET + 8] = (f"boot_{slot}".encode("ascii") + b"\0").ljust(8, b"\0")
    image[PAYLOAD_OFFSET:PAYLOAD_OFFSET + payload_len] = payload

    _require(image[:8] == b"ANDROID!", "Container magic missing")
    _require(struct.unpack_from("<I", image, 0x24)[0] == PAGE_SIZE, "Container page size differs")
    _require(image[HOOK_OFFSET:HOOK_OFFSET + 4] == hook, "Auth-entry hook missing")
    _require(image[LK_IMAGE_OFFSET:LK_IMAGE_OFFSET + 0xF58]
             == lk_region[:0xF58], "LK restore region differs before hook")
    _require(image[LK_IMAGE_OFFSET + 0xF5C:LK_IMAGE_OFFSET + LK_REGION_SIZE]
             == lk_region[0xF5C:], "LK restore region differs after hook")
    _require(struct.unpack_from("<I", image, 0x24)[0] == 0x03293368, "Geometry changed")
    geometry = (
        HASH_LENGTH == 0xFCE01080,
        COPY_LENGTH == 0x943E8,
        COPY_DEST == 0x41D6CC98,
        HOOK_OFFSET == 0x942C0,
        COPY_DEST + COPY_LENGTH == 0x41E01080,
        KERNEL_SIZE == 0xF68DA9B1,
    )
    _require(all(geometry), "H1 geometry constants changed")

    manifest = {
        "board": board,
        "slot": slot,
        "image_bytes": len(image),
        "image_sha256": _sha(image),
        "kernel_bytes": len(kernel),
        "kernel_sha256": _sha(kernel),
        "ramdisk_bytes": len(ramdisk),
        "ramdisk_sha256": _sha(ramdisk),
        "dtb_bytes": len(patched_dtb),
        "dtb_sha256": _sha(patched_dtb),
        "cmdline": cmdline.rstrip(b"\0").decode("ascii"),
        "payload_offset": hex(PAYLOAD_OFFSET),
        "kernel_dtb_offset": hex(kernel_dtb_offset),
        "kernel_dtb_bytes": klen,
        "ramdisk_offset": hex(ram_off),
        "staging_ramdisk": hex(stg_ramdisk),
        "payload_bytes": payload_len,
        "payload_end": hex(PAYLOAD_OFFSET + payload_len),
        "stage2_offset": hex(STAGE2_OFFSET),
        "stage2_va": hex(STAGE2_VA),
        "stage2_bytes": len(stage2),
        "stage2_sha256": _sha(stage2),
        "hook_offset": hex(HOOK_OFFSET),
        "hook_hex": hook.hex(),
        "name_va": hex(NAME_VA),
        "name": f"boot_{slot}",
        "lk_region_sha256": _sha(lk_region),
        "geometry": {
            "P": hex(PAGE_SIZE), "K": KERNEL_PAGES, "R": RAMDISK_PAGES,
            "kernel_size": hex(KERNEL_SIZE), "A": hex(HASH_LENGTH),
            "L": hex(COPY_LENGTH), "dest": hex(COPY_DEST),
            "hook": hex(AUTH_ENTRY_VA), "partition_bytes": hex(BOOT_SLOT_PHYSICAL_SIZE),
        },
    }
    return bytes(image), manifest


def parse_bcb_status(text: str) -> tuple[int, int]:
    match = re.search(r"\bslot_a=([0-9a-fA-F]{2})\s+slot_b=([0-9a-fA-F]{2})\b", text)
    if not match:
        raise ValueError(f"Could not parse BCB status: {text!r}")
    return int(match.group(1), 16), int(match.group(2), 16)


def ensure_bcb_success(shell, helper: str, misc_device: str, on_before_write=None) -> tuple[int, int]:
    slot_a, slot_b = parse_bcb_status(shell(f"{helper} bcb-status {misc_device}"))
    if not (slot_a & BCB_MASK_SUCCESS and slot_b & BCB_MASK_SUCCESS):
        if on_before_write is not None:
            on_before_write()
        for slot in ("a", "b"):
            shell(f"{helper} bcb-success {misc_device} {slot}")
        slot_a, slot_b = parse_bcb_status(shell(f"{helper} bcb-status {misc_device}"))
        if not (slot_a & BCB_MASK_SUCCESS and slot_b & BCB_MASK_SUCCESS):
            raise RuntimeError("Could not mark both BCB slots Successful=1")
    return slot_a, slot_b


def activate_slot_stable(shell, helper: str, misc_device: str, target: str,
                         active_script: str = ACTIVE_SLOT_SCRIPT) -> str:
    if target not in ("a", "b"):
        raise ValueError(f"Invalid slot: {target!r}")
    other = "a" if target == "b" else "b"
    output = [shell(f"{helper} bcb-activate {misc_device} {target}")]
    output.append(shell(f"{helper} bcb-success {misc_device} {target}"))
    output.append(shell(f"{helper} bcb-success {misc_device} {other}"))
    slot_a, slot_b = parse_bcb_status(shell(f"{helper} bcb-status {misc_device}"))
    if not (slot_a & BCB_MASK_SUCCESS and slot_b & BCB_MASK_SUCCESS):
        raise RuntimeError("BCB Successful=1 not set after slot activation")
    if shell(active_script) != target:
        raise RuntimeError("Target slot was not activated")
    return "\n".join(part for part in output if part)


def _adb_capture(adb: list[str], *parts: str, timeout: int = 300) -> bytes:
    return subprocess.run(adb + list(parts), check=True, capture_output=True,
                          timeout=timeout).stdout


def install(args) -> None:
    from backup_device import partitions
    from install_bootchain import apply_regions

    board = getattr(args, "board", None) or "doebrite"
    _require_board(board)

    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    log = work / "events.jsonl"
    adb = [args.adb, "-s", args.serial]
    helper = getattr(args, "helper", None) or DEFAULT_MTD_HELPER
    remote_token = uuid.uuid4().hex
    remote_dir = f"/tmp/doebrite-bootchain-{remote_token}"
    remote_new = f"{remote_dir}/gpt64.bin"
    remote_rb = f"{remote_dir}/gpt-rb.bin"
    remote_bcb_orig = f"{remote_dir}/bcb-orig.bin"

    def event(kind: str, **values) -> None:
        line = json.dumps(dict(event=kind, **values))
        with log.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")
        print(line, flush=True)

    def shell(command: str) -> str:
        return _adb_capture(adb, "shell", "-T", command).decode().strip()

    if (_adb_capture(adb, "get-state").strip() != b"recovery"
            or shell("getprop ro.product.device") != board
            or not shell("getprop ro.echo.recovery")
            or shell("id -u") != "0"):
        raise ValueError(f"Rooted {board.capitalize()} RAM recovery is required; keep the device powered")
    shell(f"test -x {shlex.quote(helper)}")
    shell(f"mkdir -p {remote_dir} && chmod 0700 {remote_dir}")
    try:
        table = _adb_capture(adb, "exec-out", "cat /proc/mtd").decode()
        inventory = partitions(table)
        devices = {item["name"]: f"/dev/mtd/mtd{item['index']}" for item in inventory}
        for required in ("idme_nand", "brhgptpl_0", "lk_a", "misc", "boot_a", "boot_b"):
            if required not in devices:
                raise ValueError(f"Required partition missing: {required}")
        idme_dev = devices["idme_nand"]
        boot0_dev = devices["brhgptpl_0"]
        lk_dev = devices["lk_a"]
        misc_dev = devices["misc"]

        idme_sha = _sha(_adb_capture(adb, "exec-out", "cat " + idme_dev))
        original = _adb_capture(adb, "exec-out", "cat " + boot0_dev)
        if len(original) != BOOT0_SIZE:
            raise ValueError("Short brhgptpl_0 backup")
        validate_boot0(original)
        lk_bytes = _adb_capture(adb, "exec-out", "cat " + lk_dev)
        validate_lk(lk_bytes, board)
        (work / "original-brhgptpl_0.bin").write_bytes(original)
        (work / "original-lk_a.bin").write_bytes(lk_bytes)
        event("backup-verified", idme_sha256=idme_sha, boot0_sha256=_sha(original),
              lk_sha256=_sha(lk_bytes), lk_region_sha256=_sha(lk_restore_region(lk_bytes, board)))

        slot_a, slot_b = parse_bcb_status(shell(f"{helper} bcb-status {misc_dev}"))
        bcb_needs_repair = not (slot_a & BCB_MASK_SUCCESS and slot_b & BCB_MASK_SUCCESS)
        shared_gpt = is_shared_gpt(original)
        already_64m = is_gpt_64m(original)
        event("bcb-inspected", slot_a=f"{slot_a:02x}", slot_b=f"{slot_b:02x}",
              needs_repair=bcb_needs_repair)

        execute = bool(getattr(args, "execute", False))

        def bind_device(expect_original_boot0: bool) -> None:
            if shell("getprop ro.product.device") != board:
                raise ValueError("Physical device changed; refusing write/rollback")
            if _sha(_adb_capture(adb, "exec-out", "cat " + idme_dev)) != idme_sha:
                raise ValueError("Device identity (idme_nand) changed; refusing write/rollback")
            if _adb_capture(adb, "exec-out", "cat " + lk_dev) != lk_bytes:
                raise ValueError("LK partition changed; refusing write/rollback")
            if expect_original_boot0 and _adb_capture(adb, "exec-out", "cat " + boot0_dev) != original:
                raise ValueError("brhgptpl_0 changed while preparing plan")

        if already_64m and not bcb_needs_repair:
            report = dict(
                board=board, idme_sha256=idme_sha, bootchain_state="already-installed",
                bootchain_sha256=_sha(original), lk_sha256=_sha(lk_bytes),
                lk_region_sha256=_sha(lk_restore_region(lk_bytes, board)),
                bcb=dict(slot_a=f"{slot_a:02x}", slot_b=f"{slot_b:02x}", repaired=False),
                shared_gpt_normalized=False, writes=0, regions=[],
            )
            (work / "install-plan.json").write_text(json.dumps(report, indent=2) + "\n")
            event("already-installed", execute=execute, writes=0)
            return

        patched = original if already_64m else patch_gpt_64m(original)
        if not already_64m:
            (work / "gpt64-brhgptpl_0.bin").write_bytes(patched)
        planned_regions = [] if already_64m else [dict(
            name="brhgptpl_0", device=boot0_dev, offset=0, size=BOOT0_SIZE,
            old_sha256=_sha(original), new_sha256=_sha(patched),
        )]
        event("plan-ready", execute=execute, old_sha256=_sha(original), new_sha256=_sha(patched),
              gpt64=is_gpt_64m(patched), bcb_needs_repair=bcb_needs_repair,
              shared_gpt=shared_gpt, path=str(work / "install-plan.json"))
        report = dict(
            board=board, idme_sha256=idme_sha,
            bootchain_state=("already-installed" if already_64m else ("shared-gpt" if shared_gpt else "stock")),
            old_sha256=_sha(original), new_sha256=_sha(patched),
            lk_sha256=_sha(lk_bytes), lk_region_sha256=_sha(lk_restore_region(lk_bytes, board)),
            bcb=dict(slot_a=f"{slot_a:02x}", slot_b=f"{slot_b:02x}", needs_repair=bcb_needs_repair),
            shared_gpt_normalized=shared_gpt,
            regions=planned_regions,
            ubi_writes=0, tee_writes=0, lk_writes=0, preloader_tail_writes=0,
        )
        (work / "install-plan.json").write_text(json.dumps(report, indent=2) + "\n")
        if not execute:
            return

        if not already_64m:
            shell(f"{helper} check {boot0_dev} 0 {BOOT0_SIZE}")
        bcb_snapshot_bytes = None
        bcb_snapshot_sha = None
        if bcb_needs_repair:
            shell(f"{helper} bcb-read-page {misc_dev} {remote_bcb_orig}")
            bcb_snapshot_bytes = _adb_capture(adb, "exec-out", "cat " + remote_bcb_orig)
            _require(len(bcb_snapshot_bytes) == 4096,
                     f"Unexpected BCB page snapshot size: {len(bcb_snapshot_bytes)} (expected 4096)")
            _require(bcb_snapshot_bytes[0x360:0x365] == b"\x00ABB\x01",
                     "BCB page snapshot failed Amazon RR signature check")
            _require(bcb_snapshot_bytes[0x365] == slot_a and bcb_snapshot_bytes[0x366] == slot_b,
                     "BCB page snapshot slot bytes disagree with bcb-status")
            (work / "original-bcb-page.bin").write_bytes(bcb_snapshot_bytes)
            bcb_snapshot_sha = _sha(bcb_snapshot_bytes)
            report["bcb"]["original_page_sha256"] = bcb_snapshot_sha
            (work / "install-plan.json").write_text(json.dumps(report, indent=2) + "\n")
            on_bcb_snapshot = getattr(args, "on_bcb_snapshot", None)
            if on_bcb_snapshot is not None:
                on_bcb_snapshot(bcb_snapshot_sha, slot_a, slot_b)
            event("bcb-snapshot-verified", sha256=bcb_snapshot_sha,
                  slot_a=f"{slot_a:02x}", slot_b=f"{slot_b:02x}")
        shell("sync")

        def restore_bcb() -> None:
            if bcb_snapshot_bytes is None or bcb_snapshot_sha is None:
                return
            bind_device(expect_original_boot0=False)
            local_bcb = work / "original-bcb-page.bin"
            local_raw = local_bcb.read_bytes()
            if len(local_raw) != 4096 or _sha(local_raw) != bcb_snapshot_sha:
                raise ValueError("Local original-bcb-page.bin changed or corrupted before rollback")
            shell(f"rm -f {shlex.quote(remote_bcb_orig)}")
            subprocess.run(adb + ["push", str(local_bcb), remote_bcb_orig],
                           check=True, capture_output=True, timeout=120)
            if _sha(_adb_capture(adb, "exec-out", "cat " + remote_bcb_orig)) != bcb_snapshot_sha:
                raise ValueError("BCB restore upload readback mismatch")
            shell(f"{helper} bcb-write-page {misc_dev} {remote_bcb_orig}")
            remote_bcb_rb = f"{remote_dir}/bcb-rb.bin"
            shell(f"{helper} bcb-read-page {misc_dev} {remote_bcb_rb}")
            rb_bytes = _adb_capture(adb, "exec-out", "cat " + remote_bcb_rb)
            if _sha(rb_bytes) != bcb_snapshot_sha:
                raise RuntimeError("BCB page restore full-page readback mismatch")
            cur_a, cur_b = parse_bcb_status(shell(f"{helper} bcb-status {misc_dev}"))
            if (cur_a, cur_b) != (slot_a, slot_b):
                raise RuntimeError(
                    f"BCB restore verification mismatch: got ({cur_a:#04x}, {cur_b:#04x}), "
                    f"expected ({slot_a:#04x}, {slot_b:#04x})"
                )
            event("rollback-bcb-verified", sha256=bcb_snapshot_sha,
                  slot_a=f"{cur_a:02x}", slot_b=f"{cur_b:02x}")

        prepared_new_gpt_sha = None

        def prepare(item: dict, kind: str) -> None:
            nonlocal prepared_new_gpt_sha
            bind_device(expect_original_boot0=(kind == "new"))
            data = item[kind]
            expected_sha = _sha(data)
            if kind == "new" and prepared_new_gpt_sha == expected_sha:
                if _sha(_adb_capture(adb, "exec-out", "cat " + remote_new)) == expected_sha:
                    return
            local = work / f"brhgptpl_0-{kind}.bin"
            local.write_bytes(data)
            shell(f"rm -f {shlex.quote(remote_new)}")
            subprocess.run(adb + ["push", str(local), remote_new],
                           check=True, capture_output=True, timeout=300)
            if _sha(_adb_capture(adb, "exec-out", "cat " + remote_new)) != expected_sha:
                raise ValueError("ADB upload readback mismatch")
            if kind == "new":
                prepared_new_gpt_sha = expected_sha

        def write(item: dict, kind: str) -> None:
            shell(f"{helper} write {boot0_dev} 0 {remote_new}")

        def read(item: dict) -> bytes:
            shell(f"{helper} read {boot0_dev} 0 {BOOT0_SIZE} {remote_rb}")
            return _adb_capture(adb, "exec-out", "cat " + remote_rb)

        bcb_attempted = False
        bcb_repaired = False
        slot_a_final, slot_b_final = slot_a, slot_b
        on_before_write = getattr(args, "on_before_write", None)
        on_before_bcb_write = getattr(args, "on_before_bcb_write", None)
        on_before_gpt_write = getattr(args, "on_before_gpt_write", None)
        write_notified = False

        def notify_bcb_write() -> None:
            nonlocal write_notified
            if on_before_bcb_write is not None:
                on_before_bcb_write()
            elif not write_notified and on_before_write is not None:
                write_notified = True
                on_before_write()

        def notify_gpt_write() -> None:
            nonlocal write_notified
            if on_before_gpt_write is not None:
                on_before_gpt_write()
            elif not write_notified and on_before_write is not None:
                write_notified = True
                on_before_write()

        gpt_item = None if already_64m else dict(name="brhgptpl_0", old=original, new=patched)
        # Stage and verify the new GPT image BEFORE any BCB NAND write so an
        # upload/readback failure never mutates NAND or triggers BCB rollback.
        if gpt_item is not None:
            prepare(gpt_item, "new")

        try:
            if bcb_needs_repair:
                bind_device(expect_original_boot0=(not already_64m))

                def _before_bcb_nand_write() -> None:
                    nonlocal bcb_attempted
                    notify_bcb_write()
                    bcb_attempted = True

                slot_a_after, slot_b_after = ensure_bcb_success(
                    shell, helper, misc_dev, on_before_write=_before_bcb_nand_write
                )
                bcb_repaired = True
                slot_a_final, slot_b_final = slot_a_after, slot_b_after
                event("bcb-verified", slot_a=f"{slot_a_after:02x}", slot_b=f"{slot_b_after:02x}", repaired=True)
            if gpt_item is not None:
                if shared_gpt:
                    quoted_marker = shlex.quote(SHARED_GPT_REBOOT_MARKER)
                    shell(f": > {quoted_marker} && [ -e {quoted_marker} ]")
                    if not has_stale_shared_gpt_session(shell):
                        raise RuntimeError("Failed to verify Doebrite shared-GPT reboot marker before GPT write")
                try:
                    apply_regions(
                        [gpt_item],
                        write,
                        read,
                        event,
                        lambda: (
                            _require(_sha(_adb_capture(adb, "exec-out", "cat " + boot0_dev)) == _sha(patched),
                                     "Full brhgptpl_0 readback mismatch"),
                            _require(_adb_capture(adb, "exec-out", "cat " + lk_dev) == lk_bytes,
                                     "LK partition changed during install"),
                        ),
                        prepare=prepare,
                        on_before_write=notify_gpt_write,
                    )
                except BaseException:
                    if shared_gpt:
                        try:
                            cur_after = _adb_capture(adb, "exec-out", "cat " + boot0_dev)
                            if _sha(cur_after) == _sha(original):
                                shell(f"rm -f {shlex.quote(SHARED_GPT_REBOOT_MARKER)}")
                        except Exception:
                            pass
                    raise
                finally:
                    try:
                        current = _adb_capture(adb, "exec-out", "cat " + boot0_dev)
                        (work / "final-brhgptpl_0.bin").write_bytes(current)
                    except Exception:
                        pass
                final = (work / "final-brhgptpl_0.bin").read_bytes() if (work / "final-brhgptpl_0.bin").exists() else b""
                if _sha(final) != _sha(patched) or not is_gpt_64m(final):
                    raise RuntimeError("Final brhgptpl_0 verification failed")
                (work / "brhgptpl_0-old.bin").write_bytes(original)
                (work / "brhgptpl_0-new.bin").write_bytes(patched)
        except BaseException:
            if bcb_attempted:
                try:
                    restore_bcb()
                except Exception as rb_err:
                    event("rollback-bcb-failed", error=str(rb_err))
            raise

        report["bootchain_state"] = "already-installed" if already_64m else "installed"
        report["bootchain_sha256"] = _sha(patched)
        report["bcb"] = dict(slot_a=f"{slot_a_final:02x}", slot_b=f"{slot_b_final:02x}", repaired=bcb_repaired)
        (work / "install-plan.json").write_text(json.dumps(report, indent=2) + "\n")
        event("install-complete", sha256=_sha(patched), reboot=shared_gpt)
    finally:
        try:
            shell(f"rm -rf {shlex.quote(remote_dir)}")
        except (OSError, subprocess.SubprocessError):
            pass


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="0123456789ABCDEF")
    parser.add_argument("--board", choices=BOARDS, default="doebrite")
    parser.add_argument("--work", required=True, type=Path, help="new private backup/output directory")
    parser.add_argument("--helper", help="device path of crumpet-rollback-mtd (default /sbin/crumpet-rollback-mtd)")
    parser.add_argument("--ensure", action="store_true", help="accept an already configured device")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args(argv)
    if args.execute and not args.yes:
        parser.error("--execute requires --yes")
    try:
        install(args)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{args.board.capitalize()} bootchain failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
