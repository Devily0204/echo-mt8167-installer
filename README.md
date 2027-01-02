# Echo MT8167 Mini-Linux RAM Recovery & Host Installer (`crumpet` / `doebrite` / `pascal`)

>* **My device is using an unsupported LK version. What should I do?**
>
> At the time of writing, we support the newest OTA version `NS65751/8888`. The OTA will be installed in the *inactive* slot and the currently unsupported LK can be saved with a mode 0 backup afterward.
> 
> The mode 0 backup will list the files containing unknown versions. It would be great if these files could be sent to [echomt8167installer@gmail.com](mailto:echomt8167installer@gmail.com). This will enable me to add support and no OTA will be needed in the future.
> 
> * **Backup/Installation flagged an unknown preloader / tee / adbd / ...**
>
> The mode 0 backup will list the files containing unknown versions. It would be great if these files could be sent to [echomt8167installer@gmail.com](mailto:echomt8167installer@gmail.com). This will enable me to add support.

A standalone, **recovery-image-free** and **OEM-binary-free** RAM recovery and cross-platform host installer for Amazon Echo MT8167 raw-NAND devices:

- **Crumpet** (Echo Dot 3rd Gen Refresh — qualified Fire OS builds from 2019 factory firmware and `NS6545/2990N` to `NS65751/8888`, covering LK builds `6c96518-20190627_213148`, `674eac9-20190926_190455`, `8f1409d-20200425_062215`, `df24712-20210312_072713`, `8f885ae-20210414_064357`, `8680deb-20220401_063524`, `24eb7bc-20220827_065252`, `0db8914-20221005_064411`, and `6f7225e-20230407_002912`; unqualified firmware hashes/combinations are rejected fail-closed)
- **Doebrite** (Echo Dot 3 with clock — qualified Fire OS builds `NS6561/4955N` and `NS6573/6562` to `NS65751/8888`; unqualified combinations are rejected fail-closed)
- **Pascal** (Echo 3rd Gen, R9P2A5 — LK build `6f7225e-20230407_015438`): Mode 0, and Mode 2 with `--no-block-ota`, from `install-echo.sh` on Linux / macOS. Mode 1, Mode 3, and the Amazon OTA blocker are not qualified on this board and are refused before RAM recovery starts.

No BROM access is required, no third-party recovery device tree is used, and **no Amazon firmware binaries are stored in this repository**.

> [!WARNING]
> **Permanent brick risk & no liability:** This software is provided **"as is"** without warranty of any kind. The author takes **no responsibility and accepts no liability** for bricked devices, data loss, hardware damage, or any other issues resulting from using this tool — you use it entirely at your own risk.
>
> Without BROM access, flashing early boot areas can permanently brick the device (especially if power is lost during flashing). Always take the full NAND backup offered by the installer and keep power connected throughout flashing.

## Installer Modes

0. **Backup & diagnostics only (`--backup-only` / `-BackupOnly`)** — true read-only mode (boots RAM recovery with `echo.readonly=1`, no UBI attach, zero NAND writes). Captures `fastboot getvar all`, LK version, board/IDME metadata, GPT/TEE/boot summary, and `/proc/mtd` into a shareable redacted `device-report.txt` (even if the LK build is not yet supported for RAM recovery), and lets you choose between a **Full partition backup** (all visible MTD partitions; excludes raw OOB/ECC and unexposed BBT — keep private) or a **Privacy backup** (`--privacy-backup` / `-PrivacyBackup`, saves sanitized `.sanitized.bin`/`.sanitized.dtb` copies of `idme_nand`, `tee1`, `boot_a`/`boot_b`, `recovery.dtb`, and scrubbed logs with private fields zeroed/redacted, excludes `persist` and `userdata`, and marks the folder non-restorable so it can never be flashed back).
1. **Bootchain + Boot/System images** — flashes custom `boot.img` and `system.img` pairs (e.g. EchoMuse) into the inactive A/B slot with mandatory pre-write snapshots, automatic rollback on failure, optional Wi-Fi/ADB provisioning (`install.json`), slot activation, and clean unmount/poweroff. Note: Mode 1 flashes supplied images unchanged and does **not** add an Amazon OTA blocker (relevant if flashing Stock-FireOS-based images).
2. **Bootchain patch + optional FireOS Amazon OTA blocker (`--bootchain-only` / `-BootchainOnly`)** — installs or verifies bootchain support and, by default (`--block-ota` / `-BlockOta`), configures a minimal Stock FireOS Amazon OTA-blocker RAM overlay in the target boot slot (configured to disable stock `otad`/`ace_otad`/`update_engine` at boot when overlays verify, with `system`/`userdata` untouched and SELinux `Enforcing`, without enabling Root-ADB). Pass `--no-block-ota` / `-NoBlockOta` (or decline interactively) to leave Boot/System slots and active slot completely untouched.
3. **Bootchain + FireOS Root-ADB (`--root-adb` / `-RootAdb`)** — enables USB + WLAN (`tcp/5555`, scoped to `wlan0` in FireOS `iptables`/`ip6tables`) Root-ADB (or USB-only with `--usb-only` / `-UsbOnly`) and configures the Stock FireOS Amazon OTA-blocker boot overlay by default (opt-out via `--no-block-ota` / `-NoBlockOta`), keeping SELinux `Enforcing` and ADB public-key auth enabled. The `system` and `userdata` partitions are not reflashed; on first boot, Root-ADB persistently writes the authorized host public key to `/data/misc/adb/adb_keys` (`0640`). When both slots hold matching stock FireOS, the inactive slot is configured and activated so the prior active slot remains untouched.

## Quick Start

### 1. Download the Installer

Download `echo-mt8167-installer.zip` (and optionally `echo-mt8167-installer.zip.sha256` to verify the download) from the [Releases page](https://github.com/Devily0204/echo-mt8167-installer/releases) and extract the archive into a local folder.

No build or manual firmware download is required: the prebuilt mini-Linux RAM recovery is already included in the ZIP, and the verified Amazon OTA components are fetched automatically on first run (and cached locally in `donor-cache/`).

### 2. Configure `install.json` if needed

Edit `install.json` in the extracted installer folder before running the wizard if you want to pre-configure Wi-Fi credentials or a custom ADB public key:

```json
{
  "write_data": true,
  "wifi": {
    "ssid": "YourWiFiName",
    "password": "YourWiFiPassword"
  },
  "adb": {
    "public_key_file": "C:/Users/You/.android/adbkey.pub"
  }
}
```

### 3. Connect USB & Enter Fastboot

Crumpet / Doebrite boards do not have a USB connector; solder a stripped USB data cable to the test pads on the underside of the mainboard (under the rubber base pad and bottom housing):

- **USB D+ (Green)** → `TM5`
- **USB D- (White)** → `TM4`
- **USB GND (Black)** → `TM1`
- **Do not connect USB +5V (Red)** — power the Echo Dot using its original power adapter.
- *(Optional, debug only)* **UART** → `TM45` (`UART-RXD`) and the marked screw pad (`UART-Ground`).

![Echo Dot 3 USB and UART solder pads](docs/DotBoard.jpeg)

Pascal (Echo 3rd Gen) uses other pads: **D+** → `TM4`, **D-** → `TM5`, **GND** → `TM37`. Stay off `TM33` next to them. If USB drops out (`error -71`), add `--full-speed-usb`.

Then enter Fastboot:

1. Unplug the Echo Dot from power.
2. Connect the soldered USB cable to your PC.
3. Press and hold the **Action button** (dot button).
4. While holding the Action button, plug in the Echo Dot's power adapter until `0BB4:0C01` appears (on Windows, bind `0BB4:0C01` to **WinUSB** via Zadig).

### 4. Run the Installer Wizard

**Windows (PowerShell):**
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-Echo.ps1
```

**Linux / macOS:**
```bash
./install-echo.sh
```

## Q & A

- **Is this based on `amonet`?**

Obviously I am standing on the shoulders of giants. While the idea of the Crumpet solution was inspired by amonet-koboreru/amonet, it is fully my own work and my own implementation.

The Doebrite solution was completely developed locally by me. Decompiling and trying till something worked.

- **Does this use TWRP?**

No TWRP is used. It was never necessary. Crumpets/Doebrites do not have a recovery slot nor a graphical interface.
Mini-Linux RAM Recovery is a combination of the fetched Amazon kernel and a tiny userspace initramfs we build ourselves. 

## Third-Party Notices

See [`NOTICE`](NOTICE) for third-party open-source component notices.
