# Echo MT8167 Mini-Linux RAM Recovery & Host Installer (`crumpet` / `doebrite`)

A standalone, **recovery-image-free** and **OEM-binary-free** RAM recovery and cross-platform host installer for Amazon Echo MT8167 raw-NAND devices:

- **Crumpet** (Echo Dot 3rd Gen Refresh, Fire OS `NS6561/4955`–`NS65751/8888`)
- **Doebrite** (Echo Dot 3 with clock, Fire OS `NS6561/4955N` and `NS6573/6562`–`NS65751/8888`)

No BROM access is required, no third-party recovery device tree is used, and **no Amazon firmware binaries are stored in this repository**.

> [!WARNING]
> **Permanent brick risk & no liability:** This software is provided **"as is"** without warranty of any kind. The author takes **no responsibility and accepts no liability** for bricked devices, data loss, hardware damage, or any other issues resulting from using this tool — you use it entirely at your own risk.
>
> Without BROM access, flashing early boot areas can permanently brick the device (especially if power is lost during flashing). Always take the full NAND backup offered by the installer and keep power connected throughout flashing.

## Installer Modes

1. **Bootchain + Boot/System images** — flashes custom `boot.img` and `system.img` pairs (e.g. EchoMuse) into the inactive A/B slot with mandatory pre-write snapshots, automatic rollback on failure, optional Wi-Fi/ADB provisioning (`echomuse-install.json`), slot activation, and clean unmount/poweroff.
2. **Bootchain only (`--bootchain-only` / `-BootchainOnly`)** — installs or verifies bootchain support while leaving Boot/System slots, active slot, and Userdata untouched.
3. **Bootchain + FireOS Root-ADB (`--root-adb` / `-RootAdb`)** — enables USB + WLAN (`tcp/5555`) Root-ADB (or USB-only with `--usb-only` / `-UsbOnly`) on stock FireOS without modifying `system` or `userdata`, keeping SELinux `Enforcing` and ADB public-key auth enabled. When both slots hold matching stock FireOS, the inactive slot is configured and activated so the prior active slot remains untouched.

## Quick Start

### 1. Download the Installer

Download `echo-mt8167-installer.zip` (and optionally `echo-mt8167-installer.zip.sha256` to verify the download) from the [Releases page](https://github.com/Devily0204/echo-mt8167-installer/releases) and extract the archive into a local folder.

No build or manual firmware download is required: the prebuilt mini-Linux RAM recovery is already included in the ZIP, and the verified Amazon OTA components are fetched automatically on first run (and cached locally in `donor-cache/`).

### 2. Enter Fastboot

1. Unplug the Echo Dot from power.
2. Connect the Echo Dot to your PC with a Micro-USB **data** cable (under the rubber base pad).
3. Press and hold the **Action button** (dot button).
4. While holding the Action button, plug in power until `0BB4:0C01` appears (on Windows, bind `0BB4:0C01` to **WinUSB** via Zadig).

### 3. Run the Installer Wizard

**Windows (PowerShell):**
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-Echo.ps1
```

**Linux / macOS:**
```bash
./install-echo.sh
```

## Running Offline Tests

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## Third-Party Notices

See [`NOTICE`](NOTICE) for third-party open-source component notices.
