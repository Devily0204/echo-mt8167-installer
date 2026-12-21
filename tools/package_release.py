#!/usr/bin/env python3
"""Package the Echo MT8167 RAM Recovery & Host Installer release ZIP."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
import build_echo_fastboot as fb  # noqa: E402

HOST_TOOLS = (
    "run_echo_fastboot.py",
    "doebrite_bootchain.py",
    "doebrite_stage2.S",
    "lk_fastboot.py",
    "lk_profiles.py",
    "build_echo_fastboot.py",
    "lk_stage_loader.py",
    "lk_stage_loader.S",
    "lk_stage_minimal.py",
    "lk_stage_minimal.S",
    "install_bootchain.py",
    "build_bootchain.py",
    "device_data.py",
    "firmware_formats.py",
    "firmware_profile.py",
    "firmware_dtb.py",
    "donor_ota.py",
    "slot_loader.py",
    "lk_bootargs.py",
    "sepolicy_patch.py",
    "patch_fireos_root_adb.py",
    "install_slot.py",
    "install_transaction.py",
    "backup_device.py",
    "device_report.py",
    "finish_install.py",
    "install_echo.py",
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def package_release(
    initramfs: Path,
    output_dir: Path,
    name: str = "echo-mt8167-installer",
    manifest_path: Path | None = None,
) -> Path:
    initramfs = initramfs.resolve()
    raw_gz = initramfs.read_bytes()
    initramfs_sha = _sha256(raw_gz)
    raw_cpio = gzip.decompress(raw_gz)
    entries = {entry_name: raw_cpio[off:off + sz] for entry_name, off, sz in fb.cpio_entries(raw_cpio)}

    for required in ("sbin/busybox", "sbin/crumpet-bootchain", "sbin/crumpet-rollback-mtd", "sbin/crumpet-rollback-ubi"):
        if required not in entries or entries[required][:4] != b"\x7fELF":
            raise ValueError(f"Initramfs is missing valid ELF binary: {required}")

    if manifest_path is not None:
        build_manifest = json.loads(manifest_path.resolve().read_text(encoding="utf-8"))
        if build_manifest.get("sha256") != initramfs_sha:
            raise ValueError("initramfs SHA-256 does not match initramfs-manifest.json")
        bin_hashes = build_manifest.get("binaries") or {}
        for short_name in ("busybox", "crumpet-bootchain", "crumpet-rollback-mtd", "crumpet-rollback-ubi"):
            if bin_hashes.get(short_name) != _sha256(entries[f"sbin/{short_name}"]):
                raise ValueError(f"Initramfs binary {short_name} does not match initramfs-manifest.json")

    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pkg-echo-mt8167-", dir=output_dir) as tmp:
        pkg = Path(tmp) / "stage"
        (pkg / "tools").mkdir(parents=True)
        (pkg / "tests").mkdir(parents=True)
        (pkg / "assets" / "recovery").mkdir(parents=True)
        (pkg / "assets" / "rollback").mkdir(parents=True)

        for tool in HOST_TOOLS:
            shutil.copy2(REPO / "tools" / tool, pkg / "tools" / tool)
        shutil.copy2(REPO / "tools" / "install.example.json", pkg / "install.json")
        shutil.copy2(REPO / "tools" / "Install-Echo.ps1", pkg / "Install-Echo.ps1")
        shutil.copy2(REPO / "tools" / "install-echo.sh", pkg / "install-echo.sh")
        try:
            (pkg / "install-echo.sh").chmod(0o755)
        except OSError:
            pass

        for subdir in ("bootchain", "root-adb"):
            shutil.copytree(REPO / "assets" / subdir, pkg / "assets" / subdir)

        busybox_blob = entries["sbin/busybox"]
        busybox_dest = pkg / "assets" / "root-adb" / "busybox"
        busybox_dest.write_bytes(busybox_blob)
        try:
            busybox_dest.chmod(0o755)
        except OSError:
            pass
        manifest_path = pkg / "assets" / "root-adb" / "manifest.json"
        root_adb_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        root_adb_manifest["busybox_sha256"] = _sha256(busybox_blob)
        manifest_path.write_text(json.dumps(root_adb_manifest, indent=2) + "\n", encoding="utf-8")

        shutil.copy2(initramfs, pkg / "assets" / "recovery" / "crumpet-initramfs.cpio.gz")

        rollback_hashes = {}
        for helper in ("crumpet-rollback-mtd", "crumpet-rollback-ubi"):
            blob = entries[f"sbin/{helper}"]
            (pkg / "assets" / "rollback" / helper).write_bytes(blob)
            rollback_hashes[helper] = _sha256(blob)
        (pkg / "assets" / "rollback" / "tools.json").write_text(
            json.dumps(rollback_hashes, indent=2) + "\n", encoding="utf-8"
        )
        (pkg / "recovery-tools.json").write_text(
            json.dumps({
                "initramfs_sha256": _sha256(raw_gz),
                "crumpet-bootchain_sha256": _sha256(entries["sbin/crumpet-bootchain"]),
            }, indent=2) + "\n",
            encoding="utf-8",
        )

        for test_file in (REPO / "tests").iterdir():
            if test_file.is_file():
                shutil.copy2(test_file, pkg / "tests" / test_file.name)
        for doc in ("README.md", "NOTICE", "requirements.txt"):
            src_doc = REPO / doc
            if src_doc.is_file():
                shutil.copy2(src_doc, pkg / doc)
        docs_dir = REPO / "docs"
        if docs_dir.is_dir():
            shutil.copytree(docs_dir, pkg / "docs")
        licenses_dir = REPO / "licenses"
        for req_lic in ("GPL-2.0.txt", "Apache-2.0.txt", "LGPL-2.1.txt", "adbd-NOTICE.txt"):
            if not (licenses_dir / req_lic).is_file():
                raise FileNotFoundError(f"Missing required license file: {licenses_dir / req_lic}")
        shutil.copytree(licenses_dir, pkg / "licenses")

        archive_base = output_dir / f"{name}.new"
        archive_path = Path(shutil.make_archive(str(archive_base), "zip", str(pkg)))
        final_zip = output_dir / f"{name}.zip"
        archive_path.replace(final_zip)
        final_sha = final_zip.with_suffix(".zip.sha256")
        final_sha.write_text(f"{_sha256(final_zip.read_bytes())}  {final_zip.name}\n", encoding="utf-8")
        return final_zip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initramfs", required=True, type=Path, help="Built crumpet-initramfs.cpio.gz")
    parser.add_argument("--manifest", type=Path, help="Optional initramfs-manifest.json for provenance verification")
    parser.add_argument("--output", required=True, type=Path, help="Output directory for ZIP + SHA256")
    parser.add_argument("--name", default="echo-mt8167-installer", help="Archive base name")
    args = parser.parse_args(argv)
    zip_path = package_release(args.initramfs, args.output, name=args.name, manifest_path=args.manifest)
    print(f"PACKAGED {zip_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
