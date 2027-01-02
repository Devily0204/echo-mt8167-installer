"""Device firmware profile helpers."""
from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ASSETS = ROOT / "assets/bootchain"
DEFAULT_DONOR_CACHE = ROOT / "donor-cache"
PROFILE = json.loads((ASSETS / "profile.json").read_text(encoding="utf-8"))
DERIVED = PROFILE["derived_hashes"]
STOCK_REF = PROFILE["stock_reference"]
STOCK_PROFILES = PROFILE.get("stock_profiles", [])
DONOR_OTA = PROFILE["donor_ota"]
RECOVERY_KERNEL_OTA = PROFILE["recovery_kernel_ota"]
DONOR_SHA = DONOR_OTA["preloader_sha256"]
DONOR_ATF_SHA = DONOR_OTA["atf_sha256"]

CONTEXT = 0x42000080
CTRL = 0x21500d
READ = 0x213b95
ISBAD = 0x213677
READ_COMMANDS = (0, 5, 0x30, 0x70, 0x90, 0xe0, 0xec, 0xee, 0xff)
REQUIRED_PARTITIONS = {
    "brhgptpl_0": (0, 0x40000),
    "lk_a": (0x100000, 0x180000),
    "lk_b": (0x280000, 0x180000),
    "idme_nand": (0x600000, 0x200000),
    "misc": (0xa00000, 0x200000),
    "tee1": (0xe00000, 0x500000),
    "boot_a": (0x1300000, 0xf40000),
    "tee2": (0x2240000, 0x500000),
    "boot_b": (0x2740000, 0xf40000),
}
TEE1_BLOCKS = (0, 1, 2, 3, 4, 11)
BLOCK = 0x40000


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def asset(name):
    data = (ASSETS / name).read_bytes()
    if _sha(data) != PROFILE["hashes"][name]:
        raise ValueError("changed firmware asset: " + name)
    return data


def build_carrier_lk_header() -> bytes:
    header = struct.pack(
        "<II32s10I",
        0x58881688,
        0x00103580,
        b"lk",
        0xFFFFFFFF,
        0,
        0x58891689,
        0x200,
        1,
        0,
        0,
        0x10,
        0,
        0,
    )
    return header + b"\xff" * (0x200 - len(header))


def build_tee1_block0(donor_atf: bytes) -> bytes:
    if len(donor_atf) != DONOR_OTA["atf_size"] or _sha(donor_atf) != DONOR_ATF_SHA:
        raise ValueError("unexpected donor ATF input for TEE1 block 0")
    block = donor_atf + build_carrier_lk_header() + bytes(BLOCK - len(donor_atf) - 0x200)
    if _sha(block) != DERIVED["tee1_block0.bin"]:
        raise ValueError("constructed TEE1 block 0 hash mismatch")
    return block


def tee1_zero_block() -> bytes:
    block = bytes(BLOCK)
    if _sha(block) != DERIVED["tee1_zero_block"]:
        raise ValueError("zero block hash mismatch")
    return block


def build_block4_bootstrap(donor_preloader: bytes) -> bytes:
    if len(donor_preloader) != DONOR_OTA["preloader_size"] or _sha(donor_preloader) != DONOR_SHA:
        raise ValueError("unexpected donor preloader input for block 4 bootstrap")
    patch = bytearray(asset("block4_bootstrap_patch.bin"))
    if len(patch) != 0x11F80 - 0xFA00:
        raise ValueError("unexpected block4_bootstrap_patch.bin length")
    patch[0x10700 - 0xFA00 : 0x10784 - 0xFA00] = donor_preloader[0x1E70C : 0x1E70C + 132]
    patch[0x10784 - 0xFA00 : 0x107D8 - 0xFA00] = donor_preloader[0x1CEC0 : 0x1CEC0 + 84]
    block = bytes(0xFA00) + bytes(patch) + b"\xff" * (BLOCK - 0x11F80)
    if _sha(block) != DERIVED["block4_bootstrap.bin"]:
        raise ValueError("constructed block 4 bootstrap hash mismatch")
    return block


def get_stock_profiles() -> list[dict]:
    primary = {
        "name": "ns6571",
        "boot0_gfh_end": STOCK_REF["boot0_gfh_end"],
        "boot0_tail_sha256": STOCK_REF["boot0_tail_sha256"],
        "boot0_after_donor_sha256": STOCK_REF["boot0_after_donor_sha256"],
        "oem_code_sha256": DERIVED["oem_code.bin"],
        "tee1_blocks_sha256": STOCK_REF["tee1_blocks_sha256"],
        "tee2_atf_offset": STOCK_REF["tee2_atf_offset"],
        "tee2_atf_size": STOCK_REF["tee2_atf_size"],
        "tee2_atf_sha256": STOCK_REF["tee2_atf_sha256"],
        "tee2_tee_offset": STOCK_REF["tee2_tee_offset"],
        "tee2_tee_size": STOCK_REF["tee2_tee_size"],
        "tee2_tee_sha256": STOCK_REF["tee2_tee_sha256"],
    }
    extras = [p for p in STOCK_PROFILES if p.get("name") != "ns6571"]
    return [primary] + extras


_BRIDGE_OEM_VARIANTS = {
    # NS6571/6566/6565 and NS6561 share identical preloader symbol and SRAM BSS addresses.
    "c9c9da590777086f95c12ef7471dfc333bd1b6f5c5e7cf512223394e91327cc7": "ns6571",
    "6f242ad255ba51ac92d992af5dd9104fd386a98a5c23543ad6b55ae5186512a2": "ns6571",
    # NS6555/4307 through NS6559/4660 and Crumpet 20230607_214020 preloader symbol and SRAM BSS layout.
    "7dc50818068a01fb022e363166d64c2a299ff3d9e20437db271deb359f34ae1e": "ns6555",
    "07b23fb3641684a56310fab5aff989a076b202e42d78fa1397533c73e7910d85": "ns6555",
    # NS6548/3252 preloader symbol and SRAM BSS layout.
    "6a79c5a7ac2022b35f51d5fb4fc5f012209d4375b2f405d56bfbef6281c533fe": "ns6548",
    # Crumpet 2019-09-26 factory preloader (same SRAM BSS as NS6548; +0x30 on helper functions, -0x48 on key_data).
    "b63d54fff8d18125d9d85ee79cfa9f7daa8c66ad79f1c81170f7cc8a2cfd88f3": "crumpet_20190926",
    # Crumpet 2019-10-28 factory preloader (identical to NS6548 except key_data at 0x222af8).
    "1b00d06d4b0b7c09a9d9e6e50d75781f8fafe09ff0ec97e88950281d97733d1d": "crumpet_20191028",
}

# Per-OEM-preloader patches for firmware_bridge.bin:
# relocates preloader function/data addresses (0x20xxxx-0x22xxxx) and SRAM BSS
# globals (0x10xxxx), using unused zero-filled literal pool slots at 0x0680..0x0690
# for targets whose deltas from sb/r7 do not fit in a single ARM rotated immediate.
_BRIDGE_OEM_PATCHES = {
    "ns6571": (),
    "ns6555": (
        (0x0074, 0xE3094CF4, 0xE3094744),  # r4 = 0x109744 (bss_end = r4 + 0xb8 = 0x1097fc)
        (0x0094, 0xE3059E01, 0xE3059B99),  # sb = 0x215b99 (memcpy; memset = sb - 0x10)
        (0x01B8, 0xE3011115, 0xE3001EAD),  # r1 = 0x210ead (mblock_init)
        (0x01D4, 0xE3085C6C, 0xE30856C0),  # r5 = 0x1086c0
        (0x0200, 0xE3030C68, 0xE30306BC),  # r0 = 0x1036bc
        (0x0238, 0xE2890E71, 0xE59F0440),  # ldr r0, [pc, #0x440] -> 0x0680 (atf_init)
        (0x0680, 0x00000000, 0x00216291),
        (0x0260, 0xE2891E63, 0xE59F141C),  # ldr r1, [pc, #0x41c] -> 0x0684 (tee_alloc)
        (0x0684, 0x00000000, 0x002161B1),
        (0x0288, 0xE595106C, 0xE5951068),  # ldr r1, [r5, #0x68] (0x108728)
        (0x0298, 0x05950074, 0x05950070),  # ldreq r0, [r5, #0x70] (0x108730)
        (0x02E4, 0xE3026D9C, 0xE3026C30),  # r6 = 0x222c30 (key_data)
        (0x02EC, 0xE30A8B71, 0xE30A88F1),  # r8 = 0x21a8f1 (mtee_verify)
        (0x0400, 0xE3057DF1, 0xE3057B89),  # r7 = 0x215b89 (memset)
        (0x0420, 0xE2871E56, 0xE59F1260),  # ldr r1, [pc, #0x260] -> 0x0688 (atf_set1)
        (0x0688, 0x00000000, 0x002160E9),
        (0x042C, 0xE2872D16, 0xE59F2258),  # ldr r2, [pc, #0x258] -> 0x068c (atf_set_meid)
        (0x068C, 0x00000000, 0x00216109),
        (0x0438, 0xE2870E73, 0xE59F0250),  # ldr r0, [pc, #0x250] -> 0x0690 (atf_finalize)
        (0x0690, 0x00000000, 0x002162A1),
        (0x0504, 0xE3066809, 0xE30665C9),  # r6 = 0x2165c9 (uart_fn1)
        (0x0514, 0xE38610B0, 0xE28610B0),  # add r1, r6, #0xb0 -> 0x216679 (uart_fn2)
        (0x0534, 0xE3862044, 0xE2862044),  # add r2, r6, #0x44 -> 0x21660d (uart_baud)
        (0x0584, 0xE3030C50, 0xE30306A4),  # r0 = 0x1036a4
        (0x0594, 0xE30E33AD, 0xE30E3315),  # r3 = 0x20e315 (bldr_jump)
    ),
    "ns6548": (
        (0x0074, 0xE3094CF4, 0xE3094744),  # r4 = 0x109744 (bss_end = r4 + 0xb8 = 0x1097fc)
        (0x0094, 0xE3059E01, 0xE3059B71),  # sb = 0x215b71 (memcpy; memset = sb - 0x10)
        (0x01B8, 0xE3011115, 0xE3001E85),  # r1 = 0x210e85 (mblock_init)
        (0x01D4, 0xE3085C6C, 0xE30856C0),  # r5 = 0x1086c0
        (0x0200, 0xE3030C68, 0xE30306BC),  # r0 = 0x1036bc
        (0x0238, 0xE2890E71, 0xE59F0440),  # ldr r0, [pc, #0x440] -> 0x0680 (atf_init)
        (0x0680, 0x00000000, 0x00216251),
        (0x0260, 0xE2891E63, 0xE59F141C),  # ldr r1, [pc, #0x41c] -> 0x0684 (tee_alloc)
        (0x0684, 0x00000000, 0x00216171),
        (0x0288, 0xE595106C, 0xE5951068),  # ldr r1, [r5, #0x68] (0x108728)
        (0x0298, 0x05950074, 0x05950070),  # ldreq r0, [r5, #0x70] (0x108730)
        (0x02E4, 0xE3026D9C, 0xE3026BA0),  # r6 = 0x222ba0 (key_data)
        (0x02EC, 0xE30A8B71, 0xE30A88AD),  # r8 = 0x21a8ad (mtee_verify)
        (0x0400, 0xE3057DF1, 0xE3057B61),  # r7 = 0x215b61 (memset)
        (0x0420, 0xE2871E56, 0xE59F1260),  # ldr r1, [pc, #0x260] -> 0x0688 (atf_set1)
        (0x0688, 0x00000000, 0x002160A9),
        (0x042C, 0xE2872D16, 0xE59F2258),  # ldr r2, [pc, #0x258] -> 0x068c (atf_set_meid)
        (0x068C, 0x00000000, 0x002160C9),
        (0x0438, 0xE2870E73, 0xE59F0250),  # ldr r0, [pc, #0x250] -> 0x0690 (atf_finalize)
        (0x0690, 0x00000000, 0x00216261),
        (0x0504, 0xE3066809, 0xE3066589),  # r6 = 0x216589 (uart_fn1)
        (0x0514, 0xE38610B0, 0xE28610B0),  # add r1, r6, #0xb0 -> 0x216639 (uart_fn2)
        (0x0534, 0xE3862044, 0xE2862044),  # add r2, r6, #0x44 -> 0x2165cd (uart_baud)
        (0x0584, 0xE3030C50, 0xE30306A4),  # r0 = 0x1036a4
        (0x0594, 0xE30E33AD, 0xE30E32ED),  # r3 = 0x20e2ed (bldr_jump)
    ),
    "crumpet_20190926": (
        (0x0074, 0xE3094CF4, 0xE3094744),  # r4 = 0x109744 (bss_end = r4 + 0xb8 = 0x1097fc)
        (0x0094, 0xE3059E01, 0xE3059BA1),  # sb = 0x215ba1 (memcpy; memset = sb - 0x10)
        (0x01B8, 0xE3011115, 0xE3001E85),  # r1 = 0x210e85 (mblock_init)
        (0x01D4, 0xE3085C6C, 0xE30856C0),  # r5 = 0x1086c0
        (0x0200, 0xE3030C68, 0xE30306BC),  # r0 = 0x1036bc
        (0x0238, 0xE2890E71, 0xE59F0440),  # ldr r0, [pc, #0x440] -> 0x0680 (atf_init)
        (0x0680, 0x00000000, 0x00216281),
        (0x0260, 0xE2891E63, 0xE59F141C),  # ldr r1, [pc, #0x41c] -> 0x0684 (tee_alloc)
        (0x0684, 0x00000000, 0x002161A1),
        (0x0288, 0xE595106C, 0xE5951068),  # ldr r1, [r5, #0x68] (0x108728)
        (0x0298, 0x05950074, 0x05950070),  # ldreq r0, [r5, #0x70] (0x108730)
        (0x02E4, 0xE3026D9C, 0xE3026B58),  # r6 = 0x222b58 (key_data)
        (0x02EC, 0xE30A8B71, 0xE30A88DD),  # r8 = 0x21a8dd (mtee_verify)
        (0x0400, 0xE3057DF1, 0xE3057B91),  # r7 = 0x215b91 (memset)
        (0x0420, 0xE2871E56, 0xE59F1260),  # ldr r1, [pc, #0x260] -> 0x0688 (atf_set1)
        (0x0688, 0x00000000, 0x002160D9),
        (0x042C, 0xE2872D16, 0xE59F2258),  # ldr r2, [pc, #0x258] -> 0x068c (atf_set_meid)
        (0x068C, 0x00000000, 0x002160F9),
        (0x0438, 0xE2870E73, 0xE59F0250),  # ldr r0, [pc, #0x250] -> 0x0690 (atf_finalize)
        (0x0690, 0x00000000, 0x00216291),
        (0x0504, 0xE3066809, 0xE30665B9),  # r6 = 0x2165b9 (uart_fn1)
        (0x0514, 0xE38610B0, 0xE28610B0),  # add r1, r6, #0xb0 -> 0x216669 (uart_fn2)
        (0x0534, 0xE3862044, 0xE2862044),  # add r2, r6, #0x44 -> 0x2165fd (uart_baud)
        (0x0584, 0xE3030C50, 0xE30306A4),  # r0 = 0x1036a4
        (0x0594, 0xE30E33AD, 0xE30E32ED),  # r3 = 0x20e2ed (bldr_jump)
    ),
}
_BRIDGE_OEM_PATCHES["crumpet_20191028"] = tuple(
    (0x02E4, 0xE3026D9C, 0xE3026AF8) if entry[0] == 0x02E4 else entry  # r6 = 0x222af8 (key_data)
    for entry in _BRIDGE_OEM_PATCHES["ns6548"]
)


def _resolve_bridge_variant(oem_code_sha256: str | None) -> str:
    if oem_code_sha256 is None:
        return "ns6571"
    variant = _BRIDGE_OEM_VARIANTS.get(oem_code_sha256)
    if variant is not None:
        return variant
    if oem_code_sha256 == DERIVED["oem_code.bin"]:
        return "ns6571"
    for prof in get_stock_profiles():
        if prof.get("oem_code_sha256") == oem_code_sha256:
            explicit = prof.get("bridge_variant")
            if explicit in _BRIDGE_OEM_PATCHES:
                return explicit
            raise ValueError(
                f"stock profile {prof.get('name', '?')!r} is missing a qualified bridge_variant "
                f"for OEM preloader {oem_code_sha256}"
            )
    raise ValueError(f"unsupported OEM preloader for firmware bridge: {oem_code_sha256}")


def select_firmware_bridge(
    atf_size: int = 0xD600,
    tee_size: int = 0x232C00,
    *,
    oem_code_sha256: str | None = None,
) -> bytes:
    raw = asset("firmware_bridge.bin")
    if atf_size not in (0xD600, 0xE600):
        raise ValueError(f"unsupported ATF container size for firmware bridge: {atf_size:#x}")
    if tee_size not in (0x232C00, 0x232E00):
        raise ValueError(f"unsupported TEE container size for firmware bridge: {tee_size:#x}")
    variant = _resolve_bridge_variant(oem_code_sha256)
    bridge = bytearray(raw)
    patches = list(_BRIDGE_OEM_PATCHES[variant])
    if atf_size == 0xE600:
        patches += [
            (0x02C4, 0xE3A02CD6, 0xE3A02CE6),
            (0x02D4, 0xE2861B36, 0xE2861B3A),
            (0x0500, 0x1AFFFFB8, 0xE320F000),
        ]
    if tee_size == 0x232E00:
        patches.append((0x02D0, 0xE3022C00, 0xE3022E00))
    for offset, old_word, new_word in patches:
        actual = struct.unpack_from("<I", bridge, offset)[0]
        if actual != old_word:
            raise ValueError(f"unexpected firmware_bridge instruction at {offset:#x}: {actual:#x}")
        struct.pack_into("<I", bridge, offset, new_word)
    return bytes(bridge)


def _normalize_erased_tail(data: bytes, pad_start: int) -> bytes:
    """Normalize a strictly monotonic 0x00* followed by 0xFF* suffix starting at pad_start."""
    if not 0 <= pad_start <= len(data):
        return data
    trailing = data[pad_start:]
    zero_prefix = trailing.rstrip(b"\xff")
    if zero_prefix == bytes(len(zero_prefix)):
        return data[:pad_start] + bytes(len(trailing))
    return data


def canonical_boot0_tail(boot0: bytes) -> bytes:
    """Return Boot0[0x8000:] with verified trailing erased-NAND (0xFF) padding
    past the signed MTK GFH preloader end normalized to 0x00.

    OTA-derived profiles expect 0x00 padding to 0x40000, while units whose
    preloader was written only up to a sector boundary (e.g. 0x2cc00 on
    NS6548/3252) leave the remaining unwritten flash as 0xFF. Only a monotonic
    0x00* followed by 0xFF* suffix past the GFH length is normalized; any other
    bytes or malformed GFH header are returned unchanged so SHA-256 checks fail
    closed.
    """
    if 0x2D000 <= len(boot0) <= BLOCK and boot0[0x8000:0x8004] == b"MMM\x01":
        gfh_end = 0x8000 + struct.unpack_from("<I", boot0, 0x8020)[0]
        if 0x8300 < gfh_end <= 0x2D000:
            return _normalize_erased_tail(boot0[0x8000:], gfh_end - 0x8000)
    return boot0[0x8000:]


def canonical_boot0_after_donor(boot0: bytes, donor_end: int, gfh_end: int | None) -> bytes:
    """Return Boot0[donor_end:] with trailing erased-NAND (0xFF) padding past
    the profile's original signed GFH endpoint normalized to 0x00.
    """
    after = boot0[donor_end:]
    if (gfh_end is not None and len(boot0) == BLOCK
            and boot0[0x8000:0x8004] == b"MMM\x01"
            and 0x8300 < donor_end <= 0x2D000 and 0x8300 < gfh_end <= 0x2D000):
        return _normalize_erased_tail(after, max(0, gfh_end - donor_end))
    return after


def extract_oem_code_from_boot0(boot0: bytes, expected_sha: str | None = None) -> bytes:
    offset = STOCK_REF["oem_code_offset"]
    size = STOCK_REF["oem_code_size"]
    if len(boot0) < offset + size:
        raise ValueError("Boot0 too short to contain OEM preloader code")
    tail = canonical_boot0_tail(boot0)
    oem = tail[offset - 0x8000:offset - 0x8000 + size]
    target_sha = expected_sha if expected_sha is not None else DERIVED["oem_code.bin"]
    if _sha(oem) != target_sha:
        raise ValueError("Boot0 OEM preloader code hash mismatch")
    return oem


def extract_oem_code_from_patched_tee1(tee1: bytes, expected_sha: str | None = None) -> bytes:
    offset = 0x2C0000 + 0x16000
    size = STOCK_REF["oem_code_size"]
    if len(tee1) < offset + size:
        raise ValueError("TEE1 too short to contain embedded OEM code")
    oem = tee1[offset:offset + size]
    target_sha = expected_sha if expected_sha is not None else DERIVED["oem_code.bin"]
    if _sha(oem) != target_sha:
        raise ValueError("TEE1 embedded OEM code hash mismatch")
    return oem


def load_stock_dtb(compatible: bytes = b"amzn,crumpet-pvt", sources=None, donor_dir=None) -> bytes:
    import firmware_dtb

    if compatible not in firmware_dtb.SUPPORTED_COMPATIBLES:
        raise ValueError(f"Unsupported Crumpet board compatible: {compatible!r}")
    stock_key, _ = firmware_dtb.SUPPORTED_COMPATIBLES[compatible]
    if sources is not None:
        candidates = list(sources)
    else:
        candidates = [ROOT / "crumpet-recovery.bin"]
        if donor_dir is not None:
            candidates.append(Path(donor_dir) / "zImage-dtb")
        env_dir = os.environ.get("CRUMPET_DONOR_DIR")
        if env_dir:
            candidates.append(Path(env_dir) / "zImage-dtb")
        candidates.append(DEFAULT_DONOR_CACHE / "zImage-dtb")
    for path in candidates:
        path = Path(path)
        if not path.is_file():
            continue
        raw = path.read_bytes()
        for dtb in firmware_dtb.iter_dtbs(raw, compatible=compatible):
            if _sha(dtb) == DERIVED[stock_key]:
                return dtb
    raise FileNotFoundError(
        f"Could not locate verified stock {compatible.decode('ascii', 'replace')} DTB "
        "in crumpet-recovery.bin or donor-cache/zImage-dtb. "
        "Run 'python tools/donor_ota.py --download --with-kernel' first."
    )


def load_stock_pvt_dtb(sources=None) -> bytes:
    return load_stock_dtb(b"amzn,crumpet-pvt", sources=sources)


def assemble_arm(base, instructions, literals):
    words = list(instructions)
    pool = base + 4 * len(words)
    for index, value in enumerate(words):
        if isinstance(value, tuple):
            if len(value) == 3:
                op, condition, target = value
                opcode = 0x0b000000 if op == "bl" else 0x0a000000
                words[index] = condition << 28 | opcode | ((target - index - 2) & 0xffffff)
            else:
                register, literal = value
                offset = pool + 4 * literal - (base + 4 * index + 8)
                if not 0 <= offset < 4096:
                    raise ValueError("ARM literal is out of range")
                words[index] = 0xe59f0000 | register << 12 | offset
    return struct.pack('<%dI' % len(words), *words) + struct.pack('<%dI' % len(literals), *literals)
