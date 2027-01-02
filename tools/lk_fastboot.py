"""Fastboot transport and recovery handoff helper."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import struct
import sys
import time

import usb.backend.libusb1
import usb.core
import usb.util

import lk_profiles

_CONFIGURED_LIBUSB_DIR: Path | None = None
_DARWIN_LIBUSB_PATHS = (
    "/opt/homebrew/lib/libusb-1.0.dylib",
    "/usr/local/lib/libusb-1.0.dylib",
    "/opt/local/lib/libusb-1.0.dylib",
)

VID, PID = 0x0BB4, 0x0C01
INTERFACE, EP_OUT, EP_IN, PACKET_SIZE = 0, 0x01, 0x81, 512
COMMAND_BUFFER = 0x41E44700
BULK_OUT_EP = 0x41E45EC8
FAKE_STATE = COMMAND_BUFFER + 0x100
FAKE_REQUEST = COMMAND_BUFFER + 0x140
FAKE_COUNT = 0x41
EXPECTED_LK_BUILD = lk_profiles.DEFAULT_BUILD["crumpet"]
EXPECTED_DOEBRITE_LK_BUILD = lk_profiles.DEFAULT_BUILD["doebrite"]
SUPPORTED_PRODUCTS = {
    "OKAYCRUMPET": ("crumpet", lk_profiles.supported_builds("crumpet")),
    "OKAYDOEBRITE": ("doebrite", lk_profiles.supported_builds("doebrite")),
    "OKAYPASCAL": ("pascal", lk_profiles.supported_builds("pascal")),
}
LOADER_ENTRY_THUMB = lk_profiles.default_profile("crumpet").symbol("loader_entry_thumb")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_exact(device, payload, label, timeout_ms=5000):
    accepted = int(device.write(EP_OUT, payload, timeout=timeout_ms))
    if accepted != len(payload):
        raise RuntimeError(f"Short {label}: {accepted}/{len(payload)}")
    return {"label": label, "length": len(payload), "accepted": accepted}


def read_frame(device, deadline):
    """One reply from Fastboot. On marginal test-pad wiring a reply can pause until it is read again."""
    while True:
        remaining = max(1, int((deadline - time.monotonic()) * 1000))
        try:
            return bytes(device.read(EP_IN, 64, timeout=min(remaining, 400)))
        except usb.core.USBTimeoutError:
            if time.monotonic() >= deadline:
                raise


def response(device, timeout_ms=2500):
    frames = []
    deadline = time.monotonic() + timeout_ms / 1000
    while time.monotonic() < deadline:
        frame = read_frame(device, deadline)
        frames.append(frame)
        if frame.startswith((b"OKAY", b"FAIL", b"DATA", b"INFO")):
            return {"ascii": b"".join(frames).decode("ascii", "backslashreplace"),
                    "hex": b"".join(frames).hex()}
    raise RuntimeError("Fastboot response timeout")


def read_only_exchange(device, command):
    write_exact(device, command, f"getvar {command!r}", timeout_ms=1500)
    result = response(device)
    if not result["ascii"].startswith("OKAY"):
        raise RuntimeError(f"Fastboot rejected {command!r}: {result['ascii']!r}")
    return result["ascii"]


DIAGNOSTIC_GETVARS = (
    "product",
    "lk_build_desc",
    "unlock_status",
    "max-download-size",
    "version",
    "version-bootloader",
    "version-baseband",
    "secure",
    "hw-revision",
    "serialno",
    "current-slot",
    "slot-count",
    "partition-type:boot_a",
    "partition-size:boot_a",
    "partition-type:boot_b",
    "partition-size:boot_b",
)


QUALIFIED_GETVAR_PREFIXES = frozenset({
    "partition-type",
    "partition-size",
    "has-slot",
    "slot-successful",
    "slot-unbootable",
    "slot-retry-count",
    "is-logical",
})


def try_getvar(device, name, timeout_ms=1500):
    """Read-only getvar query; returns value string, None on clean FAIL, or raises on timeout/desync."""
    write_exact(device, f"getvar:{name}".encode("ascii"), f"getvar:{name}", timeout_ms=timeout_ms)
    deadline = time.monotonic() + timeout_ms / 1000
    while time.monotonic() < deadline:
        frame = read_frame(device, deadline)
        text = frame.decode("ascii", "backslashreplace")
        if text.startswith("INFO"):
            continue
        if text.startswith("OKAY"):
            return text[4:]
        if text.startswith("FAIL"):
            return None
    raise RuntimeError(f"Fastboot getvar:{name} timeout (no terminal OKAY/FAIL)")


def _parse_getvar_info_line(line):
    cleaned = line
    if cleaned.startswith("(bootloader)"):
        cleaned = cleaned[len("(bootloader)"):].strip()
    if ":" not in cleaned:
        return None, None
    first, rest = cleaned.split(":", 1)
    first_low = first.strip().lower()
    if first_low in QUALIFIED_GETVAR_PREFIXES and ":" in rest:
        sub, val = rest.split(":", 1)
        sub_s = sub.strip()
        if sub_s and not any(ch.isspace() for ch in sub_s):
            return f"{first_low}:{sub_s.lower()}", val.strip()
    return first_low, rest.strip()


def getvar_all(device=None, timeout_ms=5000):
    """Read-only Fastboot diagnostics (getvar:all + individual probes). Never raises on unknown LK."""
    owned = device is None
    if owned:
        device = open_fastboot()
    try:
        info_lines = []
        status = "TIMEOUT"
        completed = False
        write_exact(device, b"getvar:all", "getvar:all", timeout_ms=1500)
        deadline = time.monotonic() + timeout_ms / 1000
        for _ in range(512):
            if time.monotonic() >= deadline:
                break
            try:
                frame = read_frame(device, deadline)
            except usb.core.USBTimeoutError:
                break
            text = frame.decode("ascii", "backslashreplace")
            if text.startswith("INFO"):
                info_lines.append(text[4:].strip())
                continue
            if text.startswith("OKAY"):
                status = text
                completed = True
                break
            if text.startswith("FAIL"):
                status = text
                completed = True
                break

        desynced = not completed
        variables = {}
        for line in info_lines:
            key, val = _parse_getvar_info_line(line)
            if key:
                variables[key] = val

        # Never issue further getvar probes if getvar:all did not terminate with
        # OKAY/FAIL, otherwise leftover INFO frames would shift subsequent replies.
        probed = {}
        if not desynced:
            for name in DIAGNOSTIC_GETVARS:
                try:
                    val = try_getvar(device, name, timeout_ms=1000)
                except (RuntimeError, usb.core.USBError):
                    desynced = True
                    break
                if val is not None:
                    low_name = name.lower()
                    probed[low_name] = val
                    variables[low_name] = val

        raw_product = probed.get("product") or variables.get("product") or ""
        okay_product = "OKAY" + raw_product if raw_product else ""
        lk_build = probed.get("lk_build_desc") or variables.get("lk_build_desc") or ""
        unlock_status = probed.get("unlock_status") or variables.get("unlock_status") or ""

        entry = SUPPORTED_PRODUCTS.get(okay_product)
        board = None
        builds = ()
        profile = None
        expected_build = None
        supported = False
        reason = None
        if entry is not None:
            board, builds = entry
            try:
                profile = lk_profiles.get_profile(lk_build, board)
            except ValueError:
                profile = None
            expected_build = profile.build if profile is not None else builds[0]
        if desynced:
            reason = f"Fastboot session desynchronized ({status})"
        elif entry is None:
            reason = f"Unsupported Fastboot product: {raw_product!r}"
        elif profile is None:
            reason = f"Unsupported {board} LK build: {lk_build!r} (supported: {', '.join(builds)})"
        elif unlock_status != "false":
            reason = f"Locked-device gate not satisfied: unlock_status={unlock_status!r} (expected 'false')"
        else:
            supported = True

        return {
            "getvar_all_status": status,
            "desynced": desynced,
            "getvar_all_lines": info_lines,
            "probed": probed,
            "vars": variables,
            "product": raw_product,
            "lk_build_desc": lk_build,
            "unlock_status": unlock_status,
            "board": board,
            "expected_lk_build": expected_build,
            "supported_lk_builds": list(builds),
            "ram_recovery_supported": supported,
            "unsupported_reason": reason,
        }
    finally:
        if owned:
            close_fastboot(device)


def configure_libusb(libusb_dir: Path | str | None) -> None:
    """Set or clear an explicit directory used to locate libusb."""
    global _CONFIGURED_LIBUSB_DIR
    _CONFIGURED_LIBUSB_DIR = Path(libusb_dir).resolve() if libusb_dir is not None else None


def get_usb_backend(libusb_dir: Path | str | None = None):
    """Locate a working PyUSB libusb1 backend, including Homebrew/MacPorts paths on macOS."""
    target_dir = Path(libusb_dir).resolve() if libusb_dir is not None else _CONFIGURED_LIBUSB_DIR
    if target_dir is not None:
        names = {"win32": ("libusb-1.0.dll",), "darwin": ("libusb-1.0.dylib", "libusb-1.0.0.dylib")}.get(
            sys.platform, ("libusb-1.0.so.0", "libusb-1.0.so")
        )
        library = next((target_dir / n for n in names if (target_dir / n).is_file()), target_dir / names[0])
        if not library.is_file():
            raise RuntimeError(f"Cannot load libusb from {library}")
        backend = usb.backend.libusb1.get_backend(find_library=lambda _n, p=str(library): p)
        if backend is None:
            raise RuntimeError(f"Cannot load libusb from {library}")
        return backend

    backend = usb.backend.libusb1.get_backend()
    if backend is not None or sys.platform != "darwin":
        return backend

    hb = os.environ.get("HOMEBREW_PREFIX", "").strip()
    candidates = ([str(Path(hb) / "lib/libusb-1.0.dylib")] if hb else []) + list(_DARWIN_LIBUSB_PATHS)
    for cand in dict.fromkeys(candidates):
        if Path(cand).is_file():
            backend = usb.backend.libusb1.get_backend(find_library=lambda _n, p=cand: p)
            if backend is not None:
                return backend
    raise usb.core.NoBackendError(
        "No libusb backend available (install libusb via Homebrew: 'brew install libusb')"
    )


def find_fastboot_device(libusb_dir: Path | str | None = None):
    backend = get_usb_backend(libusb_dir)
    return usb.core.find(idVendor=VID, idProduct=PID, backend=backend)


def open_fastboot():
    device = find_fastboot_device()
    if device is None:
        raise RuntimeError(f"Fastboot device {VID:04x}:{PID:04x} not found")
    interface = device.get_active_configuration()[(INTERFACE, 0)]
    identity = (int(interface.bInterfaceClass), int(interface.bInterfaceSubClass), int(interface.bInterfaceProtocol))
    if identity != (255, 66, 3):
        raise RuntimeError(f"Unexpected Fastboot interface identity {identity!r}")
    endpoints = {int(endpoint.bEndpointAddress): endpoint for endpoint in interface}
    for address in (EP_OUT, EP_IN):
        endpoint = endpoints.get(address)
        if endpoint is None or usb.util.endpoint_type(endpoint.bmAttributes) != usb.util.ENDPOINT_TYPE_BULK:
            raise RuntimeError(f"Required bulk endpoint 0x{address:02x} absent")
        if int(endpoint.wMaxPacketSize) != PACKET_SIZE:
            raise RuntimeError(f"Endpoint 0x{address:02x} has unexpected packet size")
    usb.util.claim_interface(device, INTERFACE)
    return device


def close_fastboot(device):
    try:
        usb.util.release_interface(device, INTERFACE)
    except usb.core.USBError:
        pass
    usb.util.dispose_resources(device)


def detect_board():
    device = open_fastboot()
    try:
        product = read_only_exchange(device, b"getvar:product")
        lk_build = read_only_exchange(device, b"getvar:lk_build_desc")
        unlock = read_only_exchange(device, b"getvar:unlock_status")
    finally:
        close_fastboot(device)
    entry = SUPPORTED_PRODUCTS.get(product)
    if entry is None:
        raise RuntimeError(f"Unsupported Fastboot product: {product!r}")
    board, builds = entry
    try:
        profile = lk_profiles.get_profile(lk_build, board)
    except ValueError:
        raise RuntimeError(
            f"Unsupported {board} LK build: {lk_build!r} (supported: {', '.join(builds)})"
        ) from None
    return board, {"product": product, "lk_build_desc": lk_build, "lk_build": profile.build,
                   "unlock_status": unlock, "board": board}


def gates(device, bundle_size, expected_product=None, expected_lk_build=None):
    result = {
        "product": read_only_exchange(device, b"getvar:product"),
        "unlock_status": read_only_exchange(device, b"getvar:unlock_status"),
        "lk_build_desc": read_only_exchange(device, b"getvar:lk_build_desc"),
        "max_download_size": read_only_exchange(device, b"getvar:max-download-size"),
    }
    entry = SUPPORTED_PRODUCTS.get(result["product"])
    if entry is None:
        raise RuntimeError(f"Product gate failed: {result['product']!r}")
    board, builds = entry
    if expected_product is not None and result["product"] != "OKAY" + expected_product.upper():
        raise RuntimeError(
            f"Product gate failed: bundle expects {expected_product.upper()!r}, got {result['product']!r}"
        )
    if result["unlock_status"] != "OKAYfalse":
        raise RuntimeError(f"Locked-device gate failed: {result['unlock_status']!r}")
    actual_build = lk_profiles.normalize_build(result["lk_build_desc"])
    if actual_build not in builds:
        raise RuntimeError(
            f"Unexpected LK build: {result['lk_build_desc']!r} (supported: {', '.join(builds)})"
        )
    if expected_lk_build is not None:
        expected = lk_profiles.normalize_build(expected_lk_build)
        if expected not in builds:
            raise RuntimeError(
                f"Unexpected LK build: bundle manifest {expected_lk_build!r} is not supported for {board}"
            )
        if actual_build != expected:
            raise RuntimeError(
                f"Unexpected LK build: connected {result['lk_build_desc']!r} does not match "
                f"bundle LK {expected!r}"
            )
    maximum = int(result["max_download_size"][4:], 0)
    if maximum < bundle_size:
        raise RuntimeError(f"Bundle {bundle_size:#x} exceeds maximum {maximum:#x}")
    result["board"] = board
    result["lk_build"] = actual_build
    result["max_download_size_bytes"] = maximum
    return result


def download(device, payload):
    write_exact(device, f"download:{len(payload):08x}".encode("ascii"), "download_command")
    ready = response(device, 2500)
    expected = f"DATA{len(payload):08x}"
    if ready["ascii"] != expected:
        raise RuntimeError(f"Unexpected download response {ready['ascii']!r}; expected {expected!r}")
    chunks = []
    for offset in range(0, len(payload), 0x10000):
        chunks.append(write_exact(device, payload[offset:offset + 0x10000], f"data_{offset:#x}"))
        time.sleep(0.005)
    terminal = response(device, 5000)
    if terminal["ascii"] != "OKAY":
        raise RuntimeError(f"Download did not finish OKAY: {terminal['ascii']!r}")
    return {"payload_size": len(payload), "payload_sha256": sha256(payload),
            "terminal": terminal, "chunks": chunks}


def loader_packets(entry_thumb=None, profile=None):
    profile = profile or lk_profiles.default_profile("crumpet")
    if entry_thumb is None:
        entry_thumb = profile.symbol("loader_entry_thumb")
    if not entry_thumb & 1:
        raise ValueError("LK loader target must be a Thumb address")
    command_buffer = profile.symbol("command_buffer")
    bulk_out_ep = profile.symbol("bulk_out_ep")
    fake_state = command_buffer + 0x100
    fake_request = command_buffer + 0x140
    packet_index, out_offset = divmod(bulk_out_ep - command_buffer, PACKET_SIZE)
    if out_offset + 0x18 > PACKET_SIZE:
        raise ValueError("Unexpected bulk endpoint layout for this LK")
    packet_count = max(12, packet_index + 1)
    packets = [bytearray(PACKET_SIZE) for _ in range(packet_count)]
    set_u32 = lambda packet, offset, value: struct.pack_into("<I", packet, offset, value)
    set_u32(packets[0], fake_state - command_buffer + 0x14, FAKE_COUNT)
    set_u32(packets[0], fake_request - command_buffer + 4, FAKE_COUNT)
    set_u32(packets[0], fake_request - command_buffer + 8, entry_thumb)
    set_u32(packets[packet_index], out_offset, fake_state)
    set_u32(packets[packet_index], out_offset + 8, fake_request)
    set_u32(packets[packet_index], out_offset + 0x14, 0)
    return [bytes(packet) for packet in packets]


def exploit_transfers(entry_thumb=None, profile=None):
    packets = loader_packets(entry_thumb, profile)
    return packets[:8] + [b"".join(packets[8:])]


def execute_bundle(payload, entry_thumb=None, expected_product=None, expected_lk_build=None):
    device = open_fastboot()
    result = {"success": False, "phase": "gates",
              "entry_thumb": hex(entry_thumb) if entry_thumb is not None else None,
              "persistent_operations": []}
    try:
        baseline = gates(device, len(payload), expected_product=expected_product,
                         expected_lk_build=expected_lk_build)
        result["baseline_fastboot"] = baseline
        board = baseline.get("board") or expected_product
        profile = lk_profiles.get_profile(baseline.get("lk_build") or baseline.get("lk_build_desc", ""), board)
        if entry_thumb is None:
            entry_thumb = profile.symbol("loader_entry_thumb")
        result["board"] = board
        result["lk_build"] = profile.build
        result["entry_thumb"] = hex(entry_thumb)
        result["phase"] = "download"
        result["download"] = download(device, payload)
        result["phase"] = "exploit_transfers"
        transfers = exploit_transfers(entry_thumb, profile)
        for index, packet in enumerate(transfers, 1):
            write_exact(device, packet, f"exploit_transfer_{index}", timeout_ms=2000)
            result["last_exploit_transfer"] = index
        result["exploit_transfer_lengths"] = [len(item) for item in transfers]
        result["phase"] = "telemetry"
        telemetry = []
        timeouts = []
        started = time.monotonic()
        deadline = started + 15.0
        while time.monotonic() < deadline:
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            try:
                frame = bytes(device.read(EP_IN, PACKET_SIZE, timeout=min(2500, remaining_ms)))
            except usb.core.USBTimeoutError as exc:
                timeouts.append(str(exc))
                if len(timeouts) >= 6:
                    break
                continue
            except usb.core.USBError as exc:
                telemetry.append({"usb_end": f"{type(exc).__name__}: {exc}"})
                break
            timeouts.clear()
            telemetry.append({"ascii": frame.decode("ascii", "backslashreplace"), "hex": frame.hex()})
        result.update(success=True, phase="complete", telemetry=telemetry,
                      telemetry_timeouts=len(timeouts),
                      handoff_window_ms=round((time.monotonic() - started) * 1000))
    except Exception as exc:
        result.update(error=type(exc).__name__, detail=str(exc))
    finally:
        close_fastboot(device)
    return result
