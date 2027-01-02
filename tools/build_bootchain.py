"""Build device bootchain data."""
from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(__file__).resolve().parent
import donor_ota
import firmware_dtb as build_dtb
import slot_loader
from firmware_formats import fdt_properties, idme_records, serialize_fdt
from firmware_profile import (
    DEFAULT_DONOR_CACHE,
    DONOR_SHA,
    STOCK_REF,
    asset,
    build_block4_bootstrap,
    build_tee1_block0,
    extract_oem_code_from_boot0,
    load_stock_dtb,
    load_stock_pvt_dtb,
    select_firmware_bridge,
    tee1_zero_block,
)

OUTPUT = Path("bootchain-output")
ENTRY = 0x46C00000


def sha(data):
    return hashlib.sha256(data).hexdigest()


def idme_text(record):
    value = record["value"].rstrip(b"\0")
    if any(byte < 32 or byte >= 127 for byte in value):
        raise ValueError("this pinned IDME export requires ASCII text")
    return value + b"\0"


def _resolve_board_compatible(device_data) -> bytes:
    explicit = device_data.get("board_compatible")
    if explicit is not None:
        if isinstance(explicit, str):
            explicit = explicit.encode("ascii")
        if explicit not in build_dtb.SUPPORTED_COMPATIBLES:
            raise ValueError(f"unsupported factory board selector: {explicit!r}")
    idme_selector = None
    idme = device_data.get("idme")
    if idme is not None:
        records = idme_records(idme)
        if "board_id" in records:
            selectors = {k.encode("ascii"): v.encode("ascii") for k, v in STOCK_REF["lk_selectors"].items()}
            idme_selector = selectors.get(records["board_id"]["value"])
            if idme_selector not in build_dtb.SUPPORTED_COMPATIBLES:
                raise ValueError("unsupported factory board selector")
    if explicit is not None and idme_selector is not None and explicit != idme_selector:
        raise ValueError("board_compatible disagrees with IDME board_id")
    if explicit is not None:
        return explicit
    if idme_selector is not None:
        return idme_selector
    raise ValueError("missing factory board_id in device data")


def firmware_dtb(boot, device_data=None):
    if device_data is None:
        raise ValueError("original device data is required")
    compatible = _resolve_board_compatible(device_data)
    reference = build_dtb.build_firmware_template(boot, compatible=compatible)
    assert build_dtb.root_compatible(reference) == build_dtb.root_compatible(boot)
    idme = device_data["idme"]
    records = idme_records(idme)
    nodes = {path: props for path, props in fdt_properties(reference).items()
             if not path.startswith("/idme/")}
    nodes["/chosen"]["atag,devinfo"] = device_data["devinfo"]
    for name, record in records.items():
        if record["exported"]:
            nodes["/idme/" + name] = {"value": record["value"],
                "permission": struct.pack(">I", record["permissions"])}
    reference = serialize_fdt(reference, nodes)
    nodes = fdt_properties(reference)
    original_cmdline = build_dtb.CMDLINE
    try:
        led = records["ledparams"]["value"].rstrip(b"\0").decode("ascii")
        if not re.fullmatch(r"ledcalibparams=[0-9A-Fa-fXx,]+", led):
            raise ValueError("unsupported factory LED calibration format")
        build_dtb.CMDLINE = re.sub(r"leds-is31fl3236\.ledcalibparams=\S+",
                                   "leds-is31fl3236." + led, build_dtb.CMDLINE)
        build_dtb.CMDLINE += " androidboot.serialno=" + records["serial"]["value"].decode("ascii")
        dtb = bytearray(build_dtb.rebuild(reference))
    finally:
        build_dtb.CMDLINE = original_cmdline
    _, total, off_struct, off_strings, off_rsv, *_ = struct.unpack_from(">10I", dtb)
    strings = dtb[off_strings:]
    p, path, changed, initrd_end, idme_end = off_struct, [], 0, None, None
    text_edits = []
    while p < off_strings:
        token = struct.unpack_from(">I", dtb, p)[0]
        if token == 1:
            end = dtb.index(0, p + 4)
            path.append(dtb[p + 4:end].decode())
            p = build_dtb.pad4(end + 1)
        elif token == 2:
            if path[-1] == "idme":
                idme_end = p
            path.pop()
            p += 4
        elif token == 3:
            length, nameoff = struct.unpack_from(">II", dtb, p + 4)
            name = strings[nameoff:strings.index(0, nameoff)]
            if len(path) >= 2 and path[-2] == "idme" and name == b"value":
                record = records[path[-1]]
                assert dtb[p + 12:p + 12 + length] == record["value"]
                value = idme_text(record)
                replacement = struct.pack(">III", 3, len(value), nameoff) + value.ljust(build_dtb.pad4(len(value)), b"\0")
                text_edits.append((p, p + build_dtb.pad4(12 + length), replacement))
            if path[-1].startswith("memory@") and name == b"reg":
                assert length == 32
                assert struct.unpack_from(">4Q", dtb, p + 12) == (0x40000000, 0xF7C0000, 0x4F800000, 0x800000)
                changed += 1
            if path[-1] == "chosen" and name in (b"linux,initrd-start", b"linux,initrd-end"):
                assert length == 4
                struct.pack_into(">I", dtb, p + 12, 0x44000000)
                if name == b"linux,initrd-end":
                    initrd_end = p + 12
            p += build_dtb.pad4(12 + length)
        elif token == 4:
            p += 4
        elif token == 9:
            break
        else:
            raise ValueError(f"invalid FDT token {token}")
    assert changed == 1 and initrd_end is not None and idme_end is not None
    initrd_end += sum(len(value) - (end - start) for start, end, value in text_edits if start < initrd_end)
    idme_end += sum(len(value) - (end - start) for start, end, value in text_edits if start < idme_end)
    text_delta = sum(len(value) - (end - start) for start, end, value in text_edits)
    for start, end, value in reversed(text_edits):
        dtb[start:end] = value
    total += text_delta
    off_strings += text_delta
    struct.pack_into(">I", dtb, 36, struct.unpack_from(">I", dtb, 36)[0] + text_delta)
    additions = bytearray()
    permission_name, value_name = strings.index(b"permission\0"), strings.index(b"value\0")
    for name, record in records.items():
        if not record["exported"]:
            continue
        existing_node = nodes.get("/idme/" + name)
        if existing_node is not None:
            assert existing_node["value"] == record["value"]
            assert existing_node["permission"] == struct.pack(">I", record["permissions"])
            continue
        name_bytes = name.encode("ascii") + b"\0"
        additions += struct.pack(">I", 1) + name_bytes.ljust(build_dtb.pad4(len(name_bytes)), b"\0")
        additions += struct.pack(">IIII", 3, 4, permission_name, record["permissions"])
        value = idme_text(record)
        additions += struct.pack(">III", 3, len(value), value_name)
        additions += value.ljust(build_dtb.pad4(len(value)), b"\0") + struct.pack(">I", 2)
    dtb[idme_end:idme_end] = additions
    if initrd_end >= idme_end:
        initrd_end += len(additions)
    total += len(additions)
    off_strings += len(additions)
    struct.pack_into(">I", dtb, 4, total)
    struct.pack_into(">I", dtb, 12, off_strings)
    struct.pack_into(">I", dtb, 36, struct.unpack_from(">I", dtb, 36)[0] + len(additions))
    expected_reservations = [(0x40000000, 0x8000), (0x40C0F000, 0x1000),
                             (0x42000000, 0x200000), (0x4F7C0000, 0x640000)]
    existing = b"".join(struct.pack(">QQ", *item) for item in expected_reservations) + bytes(16)
    assert dtb[off_rsv:off_struct] == existing
    reservations = [(ENTRY, 0x40000), (0x4E000000, 0x20000),
                    (0x4FE00000, 0x200000)]
    extra = b"".join(struct.pack(">QQ", *item) for item in reservations)
    struct.pack_into(">I", dtb, 4, total + len(extra))
    struct.pack_into(">I", dtb, 8, off_struct + len(extra))
    struct.pack_into(">I", dtb, 12, off_strings + len(extra))
    dtb[off_rsv:off_rsv] = extra
    assert len(dtb) == total + len(extra)
    assert b"mediatek,mtee\0" in dtb and b"psci\0" in dtb
    return bytes(dtb), initrd_end + len(extra)


def inputs(device_data=None, *, donor_preloader=None, oem_code=None, stock_pvt_dtb=None,
           donor_dir=None, tee2_atf_size=0xD600, tee2_tee_size=0x232C00,
           lk_body_size=233532, lk_offset=0x100000):
    if device_data is None or device_data.get("meid") is None:
        raise ValueError("original MEID source remains unqualified; a dummy MEID requires explicit opt-in")
    oem = oem_code if oem_code is not None else device_data.get("oem_code")
    if oem is None:
        raise ValueError("OEM preloader code from this unit's Boot0 (or patched TEE1) is required")
    if donor_preloader is None:
        donor_preloader, _ = donor_ota.load_donor_pair(donor_dir=donor_dir)
    compatible = _resolve_board_compatible(device_data)
    if stock_pvt_dtb is None:
        stock_pvt_dtb = load_stock_dtb(compatible, donor_dir=donor_dir)
    if len(oem) != STOCK_REF["oem_code_size"]:
        raise ValueError(
            f"unexpected OEM preloader code length: {len(oem)} (expected {STOCK_REF['oem_code_size']})"
        )
    bridge = select_firmware_bridge(tee2_atf_size, tee2_tee_size, oem_code_sha256=sha(oem))
    meid = device_data["meid"]
    dtb, initrd_end = firmware_dtb(stock_pvt_dtb, device_data)
    return dict(dtb=dtb, initrd_end_offset=initrd_end, bridge=bytes(bridge),
                oem=oem, meid=meid, donor=donor_preloader,
                atf_size=tee2_atf_size, tee_size=tee2_tee_size,
                lk_body_size=lk_body_size, lk_offset=lk_offset,
                board_compatible=compatible)


def build(device_data=None, fastboot_args=None, *, donor_preloader=None, oem_code=None, stock_pvt_dtb=None,
          donor_dir=None, tee2_atf_size=0xD600, tee2_tee_size=0x232C00,
          lk_body_size=233532, lk_offset=0x100000, stage_offset=0x10C0000):
    if stage_offset not in range(0x0E00000 + 11 * 0x40000, 0x1300000, 0x40000):
        raise ValueError(f"unsupported TEE1 stage physical offset: {stage_offset:#x}")
    config = inputs(device_data, donor_preloader=donor_preloader, oem_code=oem_code,
                    stock_pvt_dtb=stock_pvt_dtb, donor_dir=donor_dir,
                    tee2_atf_size=tee2_atf_size, tee2_tee_size=tee2_tee_size,
                    lk_body_size=lk_body_size, lk_offset=lk_offset)
    if fastboot_args is not None:
        config["fastboot_args"] = fastboot_args
    stage = slot_loader.build(firmware=config, uart=True,
                              lk_body_size=lk_body_size, lk_offset=lk_offset)
    assert len(stage) == 0x40000
    package_end = slot_loader.FIRMWARE_OEM_OFFSET + len(config["oem"])
    if fastboot_args is not None:
        package_end = slot_loader.FASTBOOT_STUB_OFFSET + 20
    used = (package_end + 0xFFF) & ~0xFFF
    assert stage[package_end:] == b"\xff" * (0x40000 - package_end)
    block = bytearray(build_block4_bootstrap(config["donor"]))
    changes = {0x10C38: (0x18000000, stage_offset),
               0x10C40: (0x43000000, ENTRY), 0x10C50: (0x43000000, ENTRY),
               0x10C98: (0x43000000, ENTRY)}
    for offset, (old, new) in changes.items():
        assert struct.unpack_from("<I", block, offset)[0] == old
        struct.pack_into("<I", block, offset, new)
    for offset in (0x10C3C, 0x10C54):
        assert struct.unpack_from("<I", block, offset)[0] == len(stage)
    block[0x11000:0x11020] = hashlib.sha256(stage).digest()
    from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
    assembler = Ks(KS_ARCH_ARM, KS_MODE_ARM)

    def arm(source, address):
        return bytes(assembler.asm(source, addr=address)[0])

    assert block[0x11100:0x11200] == bytes(0x100)
    assert struct.unpack_from("<I", block, 0x10808)[0] & 0xFFFFF000 == 0xE59F9000
    block[0x10808:0x1080C] = arm("b 0x200f00", 0x200608)
    stub = arm("ldr r0,=0x11005000; mov r1,#0x43; str r1,[r0]; "
               "ldr r9,=0x200d00; b 0x20060c", 0x200F00)
    assert len(stub) <= 0x40
    block[0x11100:0x11100 + len(stub)] = stub
    assert struct.unpack_from("<I", block, 0x10B48)[0] == 0xE59FF148
    block[0x10B48:0x10B4C] = arm("b 0x200f40", 0x200948)
    stub = arm(f"ldr r0,=0x11005000; mov r1,#0x56; str r1,[r0]; ldr pc,={ENTRY:#x}", 0x200F40)
    assert len(stub) <= 0x40
    block[0x11140:0x11140 + len(stub)] = stub
    read_literal = block.index(struct.pack("<I", slot_loader.reader.READ), 0x10800, 0x10D00)
    assert block.count(struct.pack("<I", slot_loader.reader.READ), 0x10800, 0x10D00) == 1
    struct.pack_into("<I", block, read_literal, 0x200F80)
    stub = arm("push {r4,lr}; push {r0,r1}; ldr r0,=0x11005000; mov r1,#0x52; str r1,[r0]; "
               f"pop {{r0,r1}}; ldr r12,={slot_loader.reader.READ:#x}; blx r12; "
               "push {r0,r1}; ldr r0,=0x11005000; mov r1,#0x44; str r1,[r0]; "
               "pop {r0,r1}; pop {r4,pc}", 0x200F80)
    assert len(stub) <= 0x80
    block[0x11180:0x11180 + len(stub)] = stub
    assert block[0x20000:] == b"\xff" * 0x20000
    manifest = dict(format=1, hardware_tested=False, fireos_boot_verified=False,
                    firmware_initialization_requested=True, diagnostic_only=False,
                    slot_policy="positive priority after donor preloader consumes retry; preserve last zero-tries attempt",
                    tee2_physical="0x2240000", tee2_bytes=0x500000, tee2_runtime_read_bytes=0x280000,
                    block4_sha256=sha(block), block11_sha256=sha(stage),
                    payload_destination=hex(ENTRY), payload_bytes=len(stage),
                    used_package_bytes=used, remaining_package_bytes=0x40000 - used,
                    dtb_bytes=len(config["dtb"]), dtb_package_end=hex(0x2400 + len(config["dtb"])),
                    bridge_sha256=sha(config["bridge"]), oem_code_sha256=sha(config["oem"]),
                    dtb_sha256=sha(config["dtb"]), dtb_destination="0x4e000000",
                    board_compatible=config["board_compatible"].decode("ascii"),
                    firmware_entry="0x40c005e0", firmware_failure="halt; UART F; no kernel fallback",
                    uart_markers=True, bootstrap_markers="C entered; R read; D read returned; V hash verified",
                    meid_source=device_data.get("meid_source", "explicit supplied ID"),
                    meid_sha256=sha(config["meid"]), required_device_serial=device_data["serial"],
                    per_device_identity_required=True, watchdog_disabled_before_boot_reads=True,
                    bounded_uart_tx_ready_wait=True,
                    runtime_boot_partition_hash_check=False, runtime_tee2_full_hash_check=False,
                    runtime_read_chunk_hashes=False, runtime_block11_hash_check=True,
                    installation_boot_and_tee2_hash_checks=False,
                    native_dtb_fixups="identity-free structure; original per-device IDME/devinfo",
                    kernel_modified=False, psci_preserved=True, mtee_preserved=True,
                    loader_nand_write_operations=0, ubi_writes=0, misc_writes=0,
                    retry_owner="signed donor preloader 0x201f20, called with flags 0x0f",
                    donor_preloader_sha256=DONOR_SHA,
                    donor_slot_selector="0x201f20; native read/write and bitfield policy before Block 4",
                    post_preloader_last_attempt_supported=True,
                    preloader_misc_writes_for_unconfirmed_slots=True,
                    successful_slots_consume_retries=False, maximum_tries=7,
                    required_install_writes=["mtd0", "TEE1 blocks 0,1,2,3,4,11"],
                    source="tools/slot_loader.py")
    manifest["button_fastboot_requested"] = fastboot_args is not None
    if stage_offset != 0x10C0000:
        manifest["stage_physical_offset"] = hex(stage_offset)
    if fastboot_args is not None:
        manifest["lk_body_size"] = lk_body_size
        manifest["lk_offset"] = hex(lk_offset)
    manifest["source_sha256"] = {path.name: sha(path.read_bytes()) for path in
                                 (Path(__file__), SOURCE / "slot_loader.py", SOURCE / "firmware_dtb.py", SOURCE / "lk_bootargs.py")}
    manifest.update(dummy_meid_test=config["meid"] == b"EchoMuseDummyID1",
                    device_idme_sha256=sha(device_data["idme"]),
                    device_devinfo_sha256=sha(device_data["devinfo"]))
    return bytes(block), stage, config, manifest


def write_candidate(output, device_data=None, tee1=None, fastboot_args=None, *,
                    donor_preloader=None, donor_atf=None, oem_code=None, stock_pvt_dtb=None,
                    donor_dir=None, tee2_atf_size=0xD600, tee2_tee_size=0x232C00,
                    lk_body_size=233532, lk_offset=0x100000, stage_offset=0x10C0000):
    if donor_preloader is None or donor_atf is None:
        loaded_pl, loaded_atf = donor_ota.load_donor_pair(donor_dir=donor_dir)
        donor_preloader = loaded_pl if donor_preloader is None else donor_preloader
        donor_atf = loaded_atf if donor_atf is None else donor_atf
    block, stage, config, manifest = build(
        device_data, fastboot_args,
        donor_preloader=donor_preloader, oem_code=oem_code, stock_pvt_dtb=stock_pvt_dtb,
        donor_dir=donor_dir, tee2_atf_size=tee2_atf_size, tee2_tee_size=tee2_tee_size,
        lk_body_size=lk_body_size, lk_offset=lk_offset, stage_offset=stage_offset,
    )
    manifest["tee2_atf_size"] = hex(tee2_atf_size)
    manifest["tee2_tee_size"] = hex(tee2_tee_size)
    output.mkdir(parents=True, exist_ok=True)
    for name, data in (("tee1_block4_firmware.bin", block), ("tee1_block11_firmware.bin", stage),
                       ("firmware_zimage_bridge.bin", config["bridge"]), ("slot_firmware.dtb", config["dtb"])):
        (output / name).write_bytes(data)
    if tee1 is None:
        raise ValueError("this unit's TEE1 backup is required to build a candidate")
    tee1 = bytearray(tee1)
    if len(tee1) != STOCK_REF["tee1_size"]:
        raise ValueError("wrong TEE1 candidate length")
    tee1[0x000000:0x040000] = build_tee1_block0(donor_atf)
    zero_block = tee1_zero_block()
    for index in (1, 2, 3):
        tee1[index * 0x40000:(index + 1) * 0x40000] = zero_block
    tee1[0x100000:0x140000] = block
    tee1[0x2C0000:0x300000] = stage
    (output / "tee1_firmware_candidate.bin").write_bytes(tee1)
    manifest["full_tee1_sha256"] = sha(tee1)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device-data", type=Path, required=True)
    parser.add_argument("--stock-boot0", type=Path, required=True, help="this unit's stock brhgptpl_0 backup")
    parser.add_argument("--tee1", type=Path, required=True, help="this unit's tee1 backup")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dummy-meid", action="store_true", help="explicit software dummy EchoMuseDummyID1")
    parser.add_argument("--fastboot-args", type=Path, help="experimental native LK arguments, mode 99; test unit only")
    parser.add_argument("--donor-dir", type=Path, help="directory containing verified NS6548 donor files")
    parser.add_argument("--donor-ota", type=Path, help="local Fire OS 6.5.4.8 (NS6548/3252) OTA file")
    parser.add_argument("--download-donor", action="store_true", help="download NS6548 donor ranges from Amazon's official OTA URL")
    parser.add_argument("--lk-image", type=Path, help="this unit's qualified stock LK partition image (lk_a or lk_b)")
    parser.add_argument("--lk-offset", default="0x100000", help="NAND offset of --lk-image (0x100000 for lk_a, 0x280000 for lk_b)")
    args = parser.parse_args()
    if args.output.resolve() == OUTPUT.resolve():
        parser.error("per-device builds require a separate --output directory")
    from device_data import load_device_data, DUMMY_MEID
    from firmware_profile import get_stock_profiles
    import install_bootchain
    import lk_profiles
    device_data = load_device_data(args.device_data)
    if args.dummy_meid:
        device_data.update(meid=DUMMY_MEID, meid_source="explicit software dummy EchoMuseDummyID1")
    donor_preloader, donor_atf = donor_ota.load_donor_pair(
        donor_dir=args.donor_dir, donor_ota=args.donor_ota,
        download=args.download_donor, cache_dir=DEFAULT_DONOR_CACHE,
    )
    boot0_bytes = args.stock_boot0.read_bytes()
    tee1_bytes = args.tee1.read_bytes()
    matched_profiles = [
        prof for prof in get_stock_profiles()
        if install_bootchain.is_stock_bootchain(boot0_bytes, tee1_bytes, profile=prof)
    ]
    if len(matched_profiles) != 1:
        raise ValueError(
            "standalone build_bootchain requires --stock-boot0 and --tee1 matching exactly one "
            f"qualified stock profile (matched {len(matched_profiles)})"
        )
    stock_profile = matched_profiles[0]
    oem_code = extract_oem_code_from_boot0(boot0_bytes, expected_sha=stock_profile["oem_code_sha256"])
    lk_offset = int(args.lk_offset, 0)
    if args.lk_image is not None:
        lk_profile = lk_profiles.find_profile_for_lk(args.lk_image.read_bytes(), "crumpet")
        if lk_profile is None:
            raise ValueError("--lk-image is not a qualified full-partition Crumpet LK image")
        lk_body_size = lk_profile.body_size
    elif stock_profile["name"] in ("ns6548", "ns6555", "crumpet_20190926", "crumpet_20191028", "crumpet_20230607"):
        raise ValueError(
            f"profile {stock_profile['name']!r} requires --lk-image (and --lk-offset if lk_b) "
            "so button Fastboot pins the exact LK body size"
        )
    else:
        lk_body_size = STOCK_REF["lk_body_size"]
    fastboot_args = args.fastboot_args.read_bytes() if args.fastboot_args else None
    if fastboot_args is None and "preloader_atags" in device_data:
        from lk_bootargs import prepare
        fastboot_args = prepare(device_data["preloader_atags"])
    manifest = write_candidate(
        args.output, device_data, tee1=tee1_bytes, fastboot_args=fastboot_args,
        donor_preloader=donor_preloader, donor_atf=donor_atf, oem_code=oem_code,
        tee2_atf_size=stock_profile["tee2_atf_size"],
        tee2_tee_size=stock_profile["tee2_tee_size"],
        lk_body_size=lk_body_size, lk_offset=lk_offset,
    )
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
