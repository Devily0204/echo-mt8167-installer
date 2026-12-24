"""Assemble loader stage."""
from pathlib import Path
import re

from keystone import KS_ARCH_ARM, KS_MODE_THUMB, Ks

import lk_profiles

STAGE_ADDR = 0x45971000
STAGE_SIZE = 0x1000

SECTIONS = {
    "entry_worker": (0x000, 0x400, None),
    "prolog_hook": (0x500, 0x60, None),
    "init_wrapper": (0x560, 0x60, None),
    "dtb_copy": (0x5C0, 0x2A, "dtb_hook_runtime"),
    "boot_linux_hook": (0x5EA, 0x1E, "boot_linux_hook_runtime"),
    "secondary_hook": (0x608, 0x20, "secondary_hook_runtime"),
    "kernel_jump": (0x640, 0x60, None),
    "uart_putc": (0x6A0, 0x20, None),
    "kernel_hook": (0x720, 0x1E0, "hook_runtime"),
    "endpoint_return": (0x700, 0x10, None),
}
STUBS = {
    "prolog_stub": (0x6C0, 0x41E45060, None),
    "init_stub": (0x6E0, 0x41E45080, None),
}
STUB_LIMIT = 0xB00
ENDPOINT_DESCRIPTOR_OFF = 0x470
DPC_NODE_OFF = 0xB00

_SECTION = re.compile(r"/\* @section: ([a-z_]+) \*/")
_MOV_MARKER = re.compile(r"(?m)^[ \t]*LKMOV[ \t]+([a-z0-9]+),[ \t]*([a-z0-9_]+)(?:\+((?:0x)?[0-9a-fA-F]+))?[ \t]*$")
_BL_MARKER = re.compile(r"(?m)^[ \t]*LKBL(?:_(LO|HI))?[ \t]+([a-z0-9]+),[ \t]*([a-z0-9_]+),[ \t]*([a-z0-9_]+)[ \t]*$")


def _mov(reg, value):
    return f"    movw {reg}, #{value & 0xFFFF:#06x}\n    movt {reg}, #{value >> 16:#06x}"


def thumb_bl(origin, target):
    offset = target - (origin + 4)
    if offset & 1 or not -(1 << 24) <= offset < (1 << 24):
        raise ValueError(f"BL target {target:#x} out of Thumb-2 range from {origin:#x}")
    sign = (offset >> 24) & 1
    i1 = (offset >> 23) & 1
    i2 = (offset >> 22) & 1
    j1 = (~(i1 ^ sign)) & 1
    j2 = (~(i2 ^ sign)) & 1
    hw1 = 0xF000 | (sign << 10) | ((offset >> 12) & 0x3FF)
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | ((offset >> 1) & 0x7FF)
    return hw1 | (hw2 << 16)


def resolve_source(source, profile=None):
    profile = profile or lk_profiles.default_profile("crumpet")
    source = _MOV_MARKER.sub(
        lambda m: _mov(m.group(1), profile.symbol(m.group(2)) + (int(m.group(3), 0) if m.group(3) else 0)),
        source,
    )

    def _bl(m):
        part, reg, site, target = m.groups()
        word = thumb_bl(profile.symbol(site), profile.symbol(target))
        if part == "LO":
            return f"    movw {reg}, #{word & 0xFFFF:#06x}"
        if part == "HI":
            return f"    movw {reg}, #{word >> 16:#06x}"
        return _mov(reg, word)

    source = _BL_MARKER.sub(_bl, source)
    if re.search(r"\b(?:LKMOV|LKBL)\b", source):
        raise ValueError("Unresolved LK symbol marker in stage source")
    return source


def _assemble(source, base):
    assembler = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    encoded, count = assembler.asm(".syntax unified\n.thumb\n" + source, base)
    if not encoded or count <= 0:
        raise ValueError(f"Stage section at {base:#x} did not assemble")
    return bytes(encoded)


def _split_sections(source):
    matches = list(_SECTION.finditer(source))
    if not matches:
        raise ValueError("lk_stage_loader.S has no sections")
    sections = {}
    for index, match in enumerate(matches):
        name = match.group(1)
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(source)
        if name in sections:
            raise ValueError(f"Duplicate stage section: {name}")
        sections[name] = source[start:end]
    missing = set(SECTIONS) - set(sections)
    if missing:
        raise ValueError(f"Missing stage sections: {sorted(missing)}")
    return sections


def _jump_stub(target):
    lo, hi = target & 0xFFFF, (target >> 16) & 0xFFFF
    return _assemble(
        f"movw r3, #{lo:#06x}\nmovt r3, #{hi:#06x}\nbx r3\n",
        0x41E45000,
    )


def assemble_loader_stage(profile=None, lk_build=None):
    if profile is None:
        profile = (lk_profiles.get_profile(lk_build, "crumpet")
                   if lk_build is not None else lk_profiles.default_profile("crumpet"))
    source = Path(__file__).with_name("lk_stage_loader.S").read_text(encoding="utf-8")
    source = resolve_source(source, profile)
    sections = _split_sections(source)
    image = bytearray(STAGE_SIZE)
    for name, (offset, limit, runtime) in SECTIONS.items():
        base = (profile.symbol(runtime) if isinstance(runtime, str)
                else runtime if runtime is not None else STAGE_ADDR + offset)
        code = _assemble(sections[name], base)
        if len(code) > limit:
            raise ValueError(f"Stage section {name} is {len(code):#x}, limit {limit:#x}")
        image[offset:offset + len(code)] = code

    targets = {
        "prolog_stub": STAGE_ADDR + SECTIONS["prolog_hook"][0] + 1,
        "init_stub": STAGE_ADDR + SECTIONS["init_wrapper"][0] + 1,
    }
    for name, (offset, runtime, _) in STUBS.items():
        stub = _jump_stub(targets[name])
        if len(stub) > 0x10:
            raise ValueError(f"Stage stub {name} is too large")
        image[offset:offset + len(stub)] = stub

    if any(image[DPC_NODE_OFF:DPC_NODE_OFF + 0x100]):
        raise ValueError("Stage overlaps the deferred-procedure node")
    if any(image[ENDPOINT_DESCRIPTOR_OFF:0x500]):
        raise ValueError("Stage overlaps the endpoint scratch area")
    if any(image[STUB_LIMIT:DPC_NODE_OFF]):
        raise ValueError("Stage code overlaps the deferred-procedure node")
    return bytes(image)
