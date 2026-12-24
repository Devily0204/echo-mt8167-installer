"""IDME and FDT helpers."""
import hashlib
import re
import struct
from build_echo_fastboot import be32, fdt_properties


def mtd_partition(table, name, size):
    matches = re.findall(r'^mtd([0-9]+): ([0-9a-fA-F]+) ([0-9a-fA-F]+) "'
                         + re.escape(name) + r'"\s*$', table, re.MULTILINE)
    if (len(matches) != 1 or int(matches[0][1], 16) != size
            or int(matches[0][2], 16) != 0x40000):
        raise ValueError("unexpected MTD mapping/geometry: " + name)
    return "/dev/mtd/mtd" + str(int(matches[0][0]))


def _parse_idme_block(data):
    if len(data) < 16 or data[:12] != b"beefdeed2.1\0":
        raise ValueError("Unknown or truncated IDME container")
    count, = struct.unpack_from("<I", data, 12)
    if not 1 <= count <= 256:
        raise ValueError("IDME record count outside bound")
    cursor, records = 16, {}
    for _ in range(count):
        if cursor + 28 > len(data):
            raise ValueError("Truncated IDME record")
        name = data[cursor:cursor + 16].split(b"\0")[0].decode("ascii")
        length, exported, permissions = struct.unpack_from("<III", data, cursor + 16)
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,16}", name) or name in records or
                length > 65536 or cursor + 28 + length > len(data) or
                exported not in (0, 1) or permissions & ~0o777):
            raise ValueError("Invalid IDME record name, bounds or attributes")
        records[name] = {"offset": cursor, "bytes": length, "exported": exported,
                         "permissions": permissions, "value": data[cursor + 28:cursor + 28 + length]}
        cursor = (cursor + 28 + length + 3) & ~3
    return records


def idme_records(data):
    if len(data) == 0x200000:
        found = []
        for offset in range(0, len(data), 0x40000):
            block = data[offset:offset + 0x40000]
            if block[:12] == b"beefdeed2.1\0":
                found.append(_parse_idme_block(block))
        if not found:
            raise ValueError("Unknown or truncated IDME container")
        first = found[0]
        if any(rec != first for rec in found[1:]):
            raise ValueError("Ambiguous IDME partition: multiple distinct v2.1 containers")
        return first
    return _parse_idme_block(data)


def serialize_fdt(template, nodes):
    names, body = bytearray(), bytearray()
    offsets = {}

    def word(value):
        return struct.pack(">I", value)

    def emit(path):
        name = b"" if path == "/" else path.rsplit("/", 1)[1].encode("ascii")
        body.extend(word(1) + (name + b"\0").ljust((len(name) + 4) & ~3, b"\0"))
        for key, value in nodes[path].items():
            if key not in offsets:
                offsets[key] = len(names)
                names.extend(key.encode("ascii") + b"\0")
            body.extend(struct.pack(">III", 3, len(value), offsets[key]))
            body.extend(value + bytes((-len(value)) % 4))
        for child in nodes:
            if child != "/" and (child.rsplit("/", 1)[0] or "/") == path:
                emit(child)
        body.extend(word(2))

    emit("/")
    body.extend(word(9))
    header = bytearray(template[:be32(template, 8)])
    struct.pack_into(">I", header, 4, len(header) + len(body) + len(names))
    struct.pack_into(">I", header, 12, len(header) + len(body))
    struct.pack_into(">II", header, 32, len(names), len(body))
    result = bytes(header + body + names)
    if fdt_properties(result) != nodes:
        raise ValueError("FDT serialization changed properties")
    return result


def validate_bundle_bootargs(payload, metadata, *, require_readonly=False):
    for key in metadata:
        if key != "readonly" and key.lower() == "readonly":
            raise ValueError(f"Ambiguous readonly key in bundle manifest: {key!r}")
    if "readonly" in metadata:
        if not isinstance(metadata["readonly"], bool):
            raise ValueError(f"Bundle manifest readonly must be a boolean, got {type(metadata['readonly']).__name__}")
        manifest_readonly = metadata["readonly"]
    else:
        manifest_readonly = False
    if require_readonly and not manifest_readonly:
        raise ValueError("Read-only mode requires a read-only recovery bundle")
    if len(payload) >= 576:
        raw_hdr_cmd = payload[64:576]
        if b"\0" not in raw_hdr_cmd:
            raise ValueError("Bundle boot header cmdline is not NUL-terminated")
        hdr_cmdline = raw_hdr_cmd.split(b"\0", 1)[0]
        if any(b < 0x20 or b > 0x7E for b in hdr_cmdline):
            raise ValueError("Bundle boot header cmdline contains non-printable or control characters")
        hdr_readonly = b"echo.readonly=1" in hdr_cmdline.split(b" ")
        if manifest_readonly != hdr_readonly:
            raise ValueError("Bundle readonly metadata disagrees with embedded boot cmdline")
        if "cmdline" in metadata:
            if not isinstance(metadata["cmdline"], str) or metadata["cmdline"].encode("ascii", errors="strict") != hdr_cmdline:
                raise ValueError("Bundle manifest cmdline disagrees with embedded boot cmdline")
    elif manifest_readonly:
        raise ValueError("Bundle payload too short to verify readonly boot cmdline")
    needs_fdt = (
        payload[:8] == b"ANDROID!"
        or len(payload) > 0x980000
        or manifest_readonly
        or any(k in metadata for k in ("fdt_size", "fdt_offset", "fdt_sha256"))
    )
    fdt_nodes = None
    if needs_fdt:
        if len(payload) < 576:
            raise ValueError("Bundle payload too short to verify boot header and FDT")
        if "fdt_offset" not in metadata or "fdt_size" not in metadata:
            raise ValueError("Bundle manifest missing fdt_offset or fdt_size")
        raw_off = metadata["fdt_offset"]
        raw_size = metadata["fdt_size"]
        if isinstance(raw_off, bool) or not isinstance(raw_off, (int, str)) or isinstance(raw_size, bool) or not isinstance(raw_size, (int, str)):
            raise ValueError("Invalid bundle FDT geometry")
        fdt_off = int(raw_off, 0) if isinstance(raw_off, str) else raw_off
        fdt_size = int(raw_size, 0) if isinstance(raw_size, str) else raw_size
        if fdt_off != 0x980000 or fdt_size <= 0 or fdt_off + fdt_size > len(payload):
            raise ValueError("Invalid bundle FDT geometry")
        fdt_blob = payload[fdt_off:fdt_off + fdt_size]
        if "fdt_sha256" in metadata and hashlib.sha256(fdt_blob).hexdigest() != metadata["fdt_sha256"]:
            raise ValueError("Bundle FDT SHA-256 differs from manifest")
        fdt_nodes = fdt_properties(fdt_blob)
        chosen_nodes = [n for n in fdt_nodes if n == "/chosen" or n.startswith("/chosen@")]
        if chosen_nodes != ["/chosen"]:
            raise ValueError(f"Bundle FDT must contain only /chosen (found: {chosen_nodes!r})")
        fdt_bootargs = fdt_nodes["/chosen"].get("bootargs")
        if fdt_bootargs is None:
            raise ValueError("Bundle FDT missing /chosen/bootargs")
        if not fdt_bootargs.endswith(b"\0") or b"\0" in fdt_bootargs[:-1]:
            raise ValueError("Bundle FDT /chosen/bootargs must be canonically NUL-terminated")
        fdt_cmdline = fdt_bootargs[:-1]
        if any(b < 0x20 or b > 0x7E for b in fdt_cmdline):
            raise ValueError("Bundle FDT /chosen/bootargs contains non-printable or control characters")
        if fdt_cmdline != hdr_cmdline:
            raise ValueError("Bundle boot header cmdline disagrees with embedded FDT bootargs")
        fdt_readonly = b"echo.readonly=1" in fdt_cmdline.split(b" ")
        if manifest_readonly != fdt_readonly:
            raise ValueError("Bundle readonly metadata disagrees with embedded FDT bootargs")
    return manifest_readonly, fdt_nodes
