#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Images,
    [string]$Config,
    [string]$Python,
    [string]$Adb,
    [string]$LibusbDir,
    [string]$DonorDir,
    [string]$DonorOta,
    [string]$RecoveryOta,
    [string]$AdbPublicKey,
    [switch]$DownloadDonor,
    [switch]$BackupOnly,
    [switch]$PrivacyBackup,
    [string]$BackupDir,
    [switch]$BootchainOnly,
    [switch]$RootAdb,
    [switch]$UsbOnly,
    [switch]$BlockOta,
    [switch]$NoBlockOta,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$bundle = $PSScriptRoot
$step = 'Bundle'

function Find-Program([string]$Path, [string[]]$Names, [string]$HelpText) {
    $candidates = if ($Path) { @($Path) } else { $Names }
    foreach ($name in $candidates) {
        if (Test-Path -LiteralPath $name -PathType Leaf) {
            return (Resolve-Path -LiteralPath $name).Path
        }
        $command = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) { return $command.Source }
    }
    throw $HelpText
}

function Invoke-Checked([string]$Program, [string[]]$Arguments, [string]$Description) {
    $ErrorActionPreference = 'Continue'
    $output = @(& $Program @Arguments 2>&1)
    $code = $LASTEXITCODE
    $message = ($output | ForEach-Object { $_.ToString() }) -join "`n"
    if ($code -ne 0) { throw "$Description (exit code $code). $message" }
    return $message.Trim()
}

function Get-HostAdbPublicKey([string]$ProfileDirectory) {
    if (-not $ProfileDirectory) { throw 'Could not locate the Windows user profile.' }
    $keyDirectory = Join-Path $ProfileDirectory '.android'
    $privateKey = Join-Path $keyDirectory 'adbkey'
    $publicKey = "$privateKey.pub"
    if ((Test-Path -LiteralPath $privateKey -PathType Leaf) -and
        (Test-Path -LiteralPath $publicKey -PathType Leaf)) {
        Write-Host "Using the existing public ADB key: $publicKey"
        return $publicKey
    }
    if ((Test-Path -LiteralPath $privateKey) -or (Test-Path -LiteralPath $publicKey)) {
        throw "The ADB key pair in $keyDirectory is incomplete. Restore the missing file or set adb.public_key_file to another valid public key."
    }

    $staging = Join-Path $keyDirectory ('.crumpet-keygen-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($staging)
    $stagedPrivate = Join-Path $staging 'adbkey'
    $stagedPublic = "$stagedPrivate.pub"
    try {
        $null = Invoke-Checked $adbPath @('keygen', $stagedPrivate) 'Could not generate the ADB key pair'
        if (-not (Test-Path -LiteralPath $stagedPrivate -PathType Leaf) -or
            -not (Test-Path -LiteralPath $stagedPublic -PathType Leaf)) {
            throw 'ADB keygen did not produce both key files.'
        }
        # File.Move fails if another ADB process already created a destination.
        [IO.File]::Move($stagedPrivate, $privateKey)
        [IO.File]::Move($stagedPublic, $publicKey)
    } finally {
        [IO.File]::Delete($stagedPrivate)
        [IO.File]::Delete($stagedPublic)
        [IO.Directory]::Delete($staging)
    }
    Write-Host "Created an ADB key pair. Public key: $publicKey"
    return $publicKey
}

function Resolve-ConfigAdbPublicKey([string]$ConfigFile) {
    if (-not $ConfigFile -or -not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) { return $null }
    $resolvedCfg = (Resolve-Path -LiteralPath $ConfigFile).Path
    $settings = Get-Content -LiteralPath $resolvedCfg -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $settings -or -not $settings.adb -or -not $settings.adb.public_key_file) { return $null }
    $rawKey = ([string]$settings.adb.public_key_file).Trim()
    if (-not $rawKey) { return $null }
    if ($rawKey -eq '~' -or $rawKey.StartsWith('~/') -or $rawKey.StartsWith('~\')) {
        $homeDir = [Environment]::GetFolderPath('UserProfile')
        $rawKey = if ($rawKey.Length -gt 2) { Join-Path $homeDir $rawKey.Substring(2) } else { $homeDir }
    }
    $candidate = if ([IO.Path]::IsPathRooted($rawKey)) { $rawKey } else { Join-Path (Split-Path -Parent $resolvedCfg) $rawKey }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "ADB public key configured in $resolvedCfg was not found: $candidate"
    }
    return (Resolve-Path -LiteralPath $candidate).Path
}

function Get-AdbDevices {
    $listing = Invoke-Checked $adbPath @('devices') 'Could not read the ADB device list'
    foreach ($line in $listing -split '\r?\n') {
        if ($line -match '^(\S+)\s+(recovery|sideload|device|offline|unauthorized|bootloader)(?:\s|$)') {
            [pscustomobject]@{ Serial = $Matches[1]; State = $Matches[2] }
        }
    }
}

function Wait-ForRecovery {
    while ($true) {
        $devices = @(Get-AdbDevices)
        if ($devices.Count -eq 1 -and $devices[0].State -eq 'recovery') { return $devices[0].Serial }
        if ($devices.Count -gt 1) {
            $summary = ($devices | ForEach-Object { "$($_.Serial) ($($_.State))" }) -join ', '
            Write-Host "Multiple ADB devices found: $summary." -ForegroundColor Yellow
            Write-Host 'Keep only the target Dot connected (or run "adb disconnect <ip:port>" for stale network devices).' -ForegroundColor Yellow
        } elseif ($devices.Count -eq 1) {
            Write-Host "ADB reports '$($devices[0].State)'. Waiting for RAM recovery in normal recovery mode." -ForegroundColor Yellow
        } else {
            Write-Host 'ADB cannot see the Dot. Check that RAM recovery is running and the USB ADB driver is working.' -ForegroundColor Yellow
        }
        if ((Read-Host 'Press Enter to check again, or Q to quit') -match '^q$') { throw 'Cancelled.' }
    }
}

function Test-FastbootInterface {
    try {
        $usb = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object InstanceId -Match '^USB\\VID_0BB4&PID_0C01(?:[&\\]|$)')
        if ($usb.Count -eq 0) {
            Write-Host 'Windows cannot see the Crumpet Fastboot interface (0BB4:0C01).' -ForegroundColor Yellow
            return $false
        }
        foreach ($device in $usb) {
            $driver = Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue
            $service = if ($driver -and $driver.Data) { $driver.Data } else { 'driver service not detected' }
            Write-Host "Windows detects Crumpet Fastboot. Driver service: $service. Status: $($device.Status)."
            if ($service -ne 'WinUSB' -or $device.Status -ne 'OK') {
                Write-Host 'Check the driver binding in Device Manager. Zadig can install the driver if needed.' -ForegroundColor Yellow
            }
        }
        return $true
    } catch {
        Write-Host 'Could not read the Windows driver status. Check it in Device Manager.' -ForegroundColor Yellow
        return $false
    }
}

function Find-LibusbDirectory {
    $dirs = if ($LibusbDir) { @($LibusbDir) } else {
        @($bundle, (Join-Path $bundle 'libusb'), (Split-Path -Parent $adbPath)) + ($env:Path -split ';')
    }
    foreach ($dir in $dirs) {
        if (-not $dir) { continue }
        $candidate = Join-Path -Path $dir.Trim('"') -ChildPath 'libusb-1.0.dll' -ErrorAction SilentlyContinue
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction SilentlyContinue)) {
            Write-Host "Found libusb-1.0.dll: $candidate"
            return (Resolve-Path -LiteralPath $dir.Trim('"')).Path
        }
    }
    if ($LibusbDir) { throw "libusb-1.0.dll is missing from the specified directory: $LibusbDir" }
    return $null
}

function Get-JsonProp($Obj, [string]$Name) {
    if ($null -ne $Obj -and $Obj.PSObject.Properties.Match($Name).Count -gt 0) {
        return $Obj.$Name
    }
    return $null
}

function Detect-FastbootTarget([string]$Libusb) {
    $detectArgs = $pythonArgs + @((Join-Path $bundle 'tools/run_echo_fastboot.py'), '--detect-board')
    $libusb = if ($Libusb) { $Libusb } else { Find-LibusbDirectory }
    if ($libusb) { $detectArgs += @('--libusb-dir', $libusb) }
    $raw = Invoke-Checked $pythonPath $detectArgs 'Could not identify the connected Fastboot device'
    try {
        $info = $raw | ConvertFrom-Json
        $boardVal = Get-JsonProp $info 'board'
        if ($boardVal -notin @('crumpet', 'doebrite')) { throw "Unsupported board: $boardVal" }
        $fbObj = Get-JsonProp $info 'fastboot'
        $topLk = Get-JsonProp $info 'lk_build'
        $fbLk = Get-JsonProp $fbObj 'lk_build'
        $fbDesc = Get-JsonProp $fbObj 'lk_build_desc'
        $lkRaw = if ($topLk) { [string]$topLk } elseif ($fbLk) { [string]$fbLk } elseif ($fbDesc) { [string]$fbDesc } else { '' }
        if (-not $lkRaw) { throw 'Could not read the connected LK build descriptor' }
        $lkBuild = $lkRaw.Trim().ToLowerInvariant()
        if ($lkBuild.StartsWith('okay')) { $lkBuild = $lkBuild.Substring(4) }
        return @{ Board = [string]$boardVal; LkBuild = $lkBuild }
    } catch {
        throw "Could not parse Fastboot board detection result: $raw"
    }
}

function Detect-FastbootBoard([string]$Libusb) {
    return (Detect-FastbootTarget $Libusb).Board
}

function Capture-FastbootDiagnostics([string]$Libusb) {
    $diagArgs = $pythonArgs + @((Join-Path $bundle 'tools/run_echo_fastboot.py'), '--getvar-all')
    $libusb = if ($Libusb) { $Libusb } else { Find-LibusbDirectory }
    if ($libusb) { $diagArgs += @('--libusb-dir', $libusb) }
    $raw = Invoke-Checked $pythonPath $diagArgs 'Could not read Fastboot diagnostics from the connected device'
    try {
        # Parse & scrub summary fields via device_report.py (avoids PowerShell 5.1
        # inline -c quote stripping, case-insensitive ConvertFrom-Json collisions,
        # and raw secret leakage in exceptions or console output).
        $summaryArgs = $pythonArgs + @((Join-Path $bundle 'tools/device_report.py'), '--fastboot-summary-stdin')
        $summaryJson = $raw | & $pythonPath @summaryArgs
        if ($LASTEXITCODE -ne 0) { throw 'python summary parse failed' }
        $summary = ($summaryJson -join "`n") | ConvertFrom-Json
        return @{ Raw = $raw; Summary = $summary }
    } catch {
        throw 'Could not parse Fastboot diagnostics output (raw output omitted for privacy).'
    }
}

function Start-RamRecovery {
    $usbDirectory = Find-LibusbDirectory
    try {
        $null = Invoke-Checked $pythonPath ($pythonArgs + @('-c', 'import usb.core; import usb.backend.libusb1')) 'PyUSB is missing'
    } catch {
        Write-Host 'Installing the PyUSB dependency to start RAM recovery.'
        $null = Invoke-Checked $pythonPath ($pythonArgs + @('-m', 'pip', 'install', 'pyusb')) 'Could not install PyUSB'
    }
    $backendCheck = @'
import os
import sys
from pathlib import Path
import usb.backend.libusb1

dll_directory = None
library_path = None
if len(sys.argv) > 1:
    library_path = Path(sys.argv[1]).resolve() / 'libusb-1.0.dll'
    dll_directory = os.add_dll_directory(str(library_path.parent))
    backend = usb.backend.libusb1.get_backend(find_library=lambda name: str(library_path))
else:
    backend = usb.backend.libusb1.get_backend()
    if backend is None:
        import libusb_package
        library_path = libusb_package.get_library_path()
        backend = libusb_package.get_libusb1_backend()
if backend is None:
    raise SystemExit('Could not load libusb. Check that the DLL matches the Python architecture.')
if library_path is not None:
    print(library_path.parent)
'@
    $backendArgs = $pythonArgs + @('-c', $backendCheck)
    if ($usbDirectory) { $backendArgs += $usbDirectory }
    try {
        $usbDirectory = Invoke-Checked $pythonPath $backendArgs 'Python cannot use libusb'
    } catch {
        if ($LibusbDir) { throw }
        Write-Host 'Installing the matching libusb DLL using libusb-package.'
        $null = Invoke-Checked $pythonPath ($pythonArgs + @('-m', 'pip', 'install', '--only-binary=:all:', 'libusb-package')) 'Could not install the libusb DLL. Check internet access and pip in the selected Python environment'
        $usbDirectory = Invoke-Checked $pythonPath ($pythonArgs + @('-c', $backendCheck)) 'Could not load libusb after automatic setup'
    }
    if ($usbDirectory) { Write-Host "Using libusb from: $usbDirectory" }
    if ($BackupOnly) {
        $step = 'Fastboot diagnostics'
        $diag = Capture-FastbootDiagnostics $usbDirectory
        $script:fastbootDiagRaw = $diag.Raw
        $fbInfo = $diag.Summary
        $prodStr = if ($fbInfo.product) { $fbInfo.product } else { '?' }
        $lkStr = if ($fbInfo.lk_build_desc) { $fbInfo.lk_build_desc } else { '?' }
        Write-Host "Fastboot getvar captured: product=$prodStr, lk=$lkStr, ram_recovery_supported=$($fbInfo.ram_recovery_supported)."
        if (-not $fbInfo.ram_recovery_supported) {
            $null = [IO.Directory]::CreateDirectory($script:mode0BackupDir)
            $reportArgs = $pythonArgs + @(
                (Join-Path $bundle 'tools/device_report.py'),
                '--output', $script:mode0BackupDir
            )
            if ($PrivacyBackup) {
                $diag.Raw | & $pythonPath @($reportArgs + @('--privacy', '--fastboot-stdin'))
                if ($LASTEXITCODE -ne 0) { throw 'Could not generate diagnostics report' }
            } else {
                $fbFile = Join-Path $script:mode0BackupDir 'fastboot-getvar-raw.json'
                [IO.File]::WriteAllText($fbFile, $diag.Raw + "`n", [Text.UTF8Encoding]::new($false))
                $null = Invoke-Checked $pythonPath ($reportArgs + @('--fastboot-json', $fbFile)) 'Could not generate diagnostics report'
            }
            Write-Host "Fastboot diagnostics saved to: $(Join-Path $script:mode0BackupDir 'device-report.txt')" -ForegroundColor Green
            Write-Host "Full NAND backup was skipped because RAM recovery does not yet support this device/LK build: $($fbInfo.unsupported_reason)." -ForegroundColor Yellow
            Write-Host 'No data was written to the device. You can share device-report.txt (serial/MAC redacted) by opening an issue at https://github.com/Devily0204/echo-mt8167-installer/issues or emailing echomt8167installer@gmail.com.'
            $script:fastbootOnlyDone = $true
            return
        }
        $board = [string](Get-JsonProp $fbInfo 'board')
        $fbLkDesc = Get-JsonProp $fbInfo 'lk_build_desc'
        $fbExpLk = Get-JsonProp $fbInfo 'expected_lk_build'
        $lkRaw = if ($fbLkDesc) { [string]$fbLkDesc } elseif ($fbExpLk) { [string]$fbExpLk } else { '' }
        $script:detectedLkBuild = $lkRaw.Trim().ToLowerInvariant()
        if ($script:detectedLkBuild.StartsWith('okay')) { $script:detectedLkBuild = $script:detectedLkBuild.Substring(4) }
        $step = 'Start RAM recovery'
    } else {
        $target = Detect-FastbootTarget $usbDirectory
        $board = [string]$target.Board
        $script:detectedLkBuild = [string]$target.LkBuild
    }
    $script:detectedBoard = $board
    Write-Host "Detected Fastboot board: $board, LK build: $($script:detectedLkBuild)."
    $recoveryBundle = Ensure-RecoveryBundle $board ([bool]$BackupOnly) $script:detectedLkBuild
    $runnerArgs = $pythonArgs + @(
        (Join-Path $bundle 'tools/run_echo_fastboot.py'),
        '--bundle', $recoveryBundle,
        '--adb', $adbPath,
        '--execute'
    )
    if ($BackupOnly) { $runnerArgs += @('--readonly') }
    if ($usbDirectory) { $runnerArgs += @('--libusb-dir', $usbDirectory) }
    Write-Host 'Starting RAM recovery through Fastboot. Waiting for the USB ADB connection (up to 120 seconds).'
    $null = Invoke-Checked $pythonPath $runnerArgs 'Could not start RAM recovery. Check the Fastboot driver binding and the starter message below'
    Write-Host 'RAM recovery has started.'
}

function Ensure-RecoveryBundle([string]$Board = 'crumpet', [bool]$ReadOnly = $false, [string]$LkBuild = '') {
    if ($Board -notin @('crumpet', 'doebrite')) { throw "Unsupported board: $Board" }
    $targetLk = $LkBuild.Trim().ToLowerInvariant()
    if ($targetLk.StartsWith('okay')) { $targetLk = $targetLk.Substring(4) }
    $bundleName = if ($ReadOnly) { "$Board-recovery-ro.bin" } elseif ($Board -eq 'doebrite') { 'doebrite-recovery.bin' } else { 'crumpet-recovery.bin' }
    $cand = Join-Path $bundle $bundleName
    $meta = [IO.Path]::ChangeExtension($cand, '.json')
    $initramfs = Join-Path $bundle 'assets/recovery/crumpet-initramfs.cpio.gz'
    if ((Test-Path -LiteralPath $cand -PathType Leaf) -and (Test-Path -LiteralPath $meta -PathType Leaf)) {
        try {
            $metaObj = Get-Content -LiteralPath $meta -Raw -Encoding UTF8 | ConvertFrom-Json
            $profObj = Get-Content -LiteralPath (Join-Path $bundle 'assets/bootchain/profile.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            $expectedKernelSha = [string]$profObj.recovery_kernel_ota.boot_kernel_sha256
            $ramdiskMatch = $true
            if (Test-Path -LiteralPath $initramfs -PathType Leaf) {
                $initSha = (Get-FileHash -LiteralPath $initramfs -Algorithm SHA256).Hash.ToLowerInvariant()
                $ramdiskMatch = ($metaObj.ramdisk_sha256 -eq $initSha)
            }
            $manifestProductRaw = Get-JsonProp $metaObj 'target_product'
            $manifestProduct = if ($null -ne $manifestProductRaw) { ([string]$manifestProductRaw).Trim().ToLowerInvariant() } else { '' }
            $roExact = @($metaObj.PSObject.Properties | Where-Object { $_.Name -ceq 'readonly' })
            $roAnyCase = @($metaObj.PSObject.Properties | Where-Object { $_.Name -ieq 'readonly' })
            $roMatch = ($roExact.Count -eq 1 -and $roAnyCase.Count -eq 1 -and ($roExact[0].Value -is [bool]) -and ($roExact[0].Value -eq $ReadOnly))
            $manifestLkRaw = Get-JsonProp $metaObj 'lk_build'
            $manifestLk = if ($null -ne $manifestLkRaw) { ([string]$manifestLkRaw).Trim().ToLowerInvariant() } else { '' }
            $lkMatch = ($targetLk -eq '' -or $manifestLk -eq $targetLk)
            $captureOk = $true
            if ($Board -eq 'crumpet' -and -not $ReadOnly) {
                $capAddr = Get-JsonProp $metaObj 'capture_address'
                $atagAddr = Get-JsonProp $metaObj 'preloader_atags_address'
                $rdOff = Get-JsonProp $metaObj 'ramdisk_offset'
                $captureOk = ([bool]$capAddr -and [bool]$atagAddr -and ([string]$rdOff -eq '0x9a0000'))
            }
            $expectedSize = Get-JsonProp $metaObj 'bundle_size'
            $expectedSha = Get-JsonProp $metaObj 'bundle_sha256'
            $payloadOk = $false
            if ($null -ne $expectedSize -and $null -ne $expectedSha) {
                $actualSize = (Get-Item -LiteralPath $cand).Length
                if ($actualSize -eq [int64]$expectedSize) {
                    $actualSha = (Get-FileHash -LiteralPath $cand -Algorithm SHA256).Hash.ToLowerInvariant()
                    $payloadOk = ($actualSha -eq ([string]$expectedSha).ToLowerInvariant())
                }
            }
            if ($manifestProduct -eq $Board -and $roMatch -and $lkMatch -and $captureOk -and $payloadOk -and (Get-JsonProp $metaObj 'kernel_sha256') -eq $expectedKernelSha -and $ramdiskMatch) {
                return $cand
            }
            Write-Host "Cached $bundleName does not match current release assets; rebuilding." -ForegroundColor Yellow
        } catch {
            Write-Host "Cached $bundleName manifest is invalid; rebuilding." -ForegroundColor Yellow
        }
    }
    if (-not (Test-Path -LiteralPath $initramfs -PathType Leaf)) {
        throw "Missing recovery bundle ($bundleName) and initramfs asset (assets/recovery/crumpet-initramfs.cpio.gz)."
    }
    $donorTool = Join-Path $bundle 'tools/donor_ota.py'
    $cacheDir = Join-Path $bundle 'donor-cache'
    $kernelPath = Join-Path $cacheDir 'zImage-dtb'
    if ($DonorDir) {
        $resolvedDonorDir = (Resolve-Path -LiteralPath $DonorDir).Path
        $donorKernel = Join-Path $resolvedDonorDir 'zImage-dtb'
        if (Test-Path -LiteralPath $donorKernel -PathType Leaf) {
            $kernelPath = $donorKernel
            $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--check', $resolvedDonorDir, '--kernel-only')) "Stock kernel in DonorDir is invalid: $kernelPath"
        } elseif ($RecoveryOta) {
            $resolvedRecOta = (Resolve-Path -LiteralPath $RecoveryOta).Path
            Write-Host "Extracting verified Fire OS 6.5.7.4 stock kernel (zstd SquashFS) from $resolvedRecOta..."
            $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--ota', $resolvedRecOta, '--out', $cacheDir, '--kernel-only')) 'Could not extract verified stock kernel from RecoveryOta'
        } else {
            throw "DonorDir ($resolvedDonorDir) is missing zImage-dtb (Fire OS 6574.1 recovery kernel). Add zImage-dtb to DonorDir or pass -RecoveryOta."
        }
    } else {
        $cachedOk = $false
        try {
            $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--check', $cacheDir, '--kernel-only')) 'cache check'
            $cachedOk = $true
        } catch { }
        if (-not $cachedOk) {
            $otaSource = if ($RecoveryOta) { $RecoveryOta } elseif ($Board -eq 'doebrite' -and $DonorOta) { $DonorOta } else { $null }
            if ($otaSource) {
                $resolvedOta = (Resolve-Path -LiteralPath $otaSource).Path
                Write-Host "Extracting verified Fire OS 6.5.7.4 stock kernel (zstd SquashFS) from $resolvedOta..."
                $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--ota', $resolvedOta, '--out', $cacheDir, '--kernel-only')) 'Could not extract verified stock kernel from RecoveryOta'
            } elseif ($DonorOta) {
                throw 'Offline Crumpet installs require two separate OTAs: pass -RecoveryOta <NS65741-OTA.bin> for the recovery kernel alongside -DonorOta <NS6548-OTA.bin> for the Crumpet bootchain donor.'
            } else {
                Write-Host 'Downloading verified Fire OS 6.5.7.4 stock kernel (~6.6 MiB, zstd SquashFS) from Amazon OTA CDN...'
                $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--download', '--out', $cacheDir, '--kernel-only')) 'Could not download verified stock kernel from Amazon OTA CDN'
            }
        }
    }
    Ensure-Keystone
    $outBundle = Join-Path $bundle $bundleName
    $outMeta = [IO.Path]::ChangeExtension($outBundle, '.json')
    $stageName = "$([IO.Path]::GetFileNameWithoutExtension($bundleName)).staging-$PID.bin"
    $stageBundle = Join-Path $bundle $stageName
    $stageMeta = [IO.Path]::ChangeExtension($stageBundle, '.json')
    Write-Host "Assembling RAM recovery bundle locally: $bundleName"
    $buildArgs = $pythonArgs + @(
        (Join-Path $bundle 'tools/build_echo_fastboot.py'),
        '--kernel', $kernelPath,
        '--ramdisk', $initramfs,
        '--slot', 'b',
        '--board', $Board,
        '--lk-loader',
        '--output', $stageBundle
    )
    if ($ReadOnly) { $buildArgs += '--readonly' }
    if ($targetLk) { $buildArgs += @('--lk-build', $targetLk) }
    try {
        $null = Invoke-Checked $pythonPath $buildArgs 'Could not build Fastboot RAM recovery bundle'
        if ($Board -eq 'crumpet' -and -not $ReadOnly) {
            $dataArgs = $pythonArgs + @(
                (Join-Path $bundle 'tools/device_data.py'),
                '--bundle', $stageBundle
            )
            if ($targetLk) { $dataArgs += @('--lk-build', $targetLk) }
            $null = Invoke-Checked $pythonPath $dataArgs 'Could not instrument Fastboot RAM recovery bundle for device-data capture'
        }
        Move-Item -LiteralPath $stageBundle -Destination $outBundle -Force
        Move-Item -LiteralPath $stageMeta -Destination $outMeta -Force
    } finally {
        foreach ($leftover in @($stageBundle, $stageMeta)) {
            if (Test-Path -LiteralPath $leftover -PathType Leaf) {
                Remove-Item -LiteralPath $leftover -Force -ErrorAction SilentlyContinue
            }
        }
    }
    return $outBundle
}

function Ensure-Keystone {
    try {
        $null = Invoke-Checked $pythonPath ($pythonArgs + @('-c', 'import keystone')) 'Keystone is missing'
    } catch {
        Write-Host 'Installing Keystone to build the boot patch.'
        $null = Invoke-Checked $pythonPath ($pythonArgs + @('-m', 'pip', 'install', 'keystone-engine')) 'Could not install Keystone'
    }
}

function Ensure-DonorBootchain {
    $donorTool = Join-Path $bundle 'tools/donor_ota.py'
    $cacheDir = Join-Path $bundle 'donor-cache'
    if ($DonorDir) {
        $resolved = (Resolve-Path -LiteralPath $DonorDir).Path
        $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--check', $resolved)) "Donor directory is invalid: $resolved"
        return $resolved
    }
    if ($DonorOta) {
        $resolvedOta = (Resolve-Path -LiteralPath $DonorOta).Path
        Write-Host "Extracting and verifying NS6548/3252 donor bootchain components from $resolvedOta."
        $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--ota', $resolvedOta, '--out', $cacheDir)) 'Could not extract verified NS6548/3252 donor files from the specified OTA'
        return $cacheDir
    }
    try {
        $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--check', $cacheDir)) 'Donor cache missing'
        Write-Host "Using cached NS6548/3252 donor components from $cacheDir."
        return $cacheDir
    } catch {
        # Not cached yet; offer download or local OTA path.
    }
    if ($DownloadDonor) {
        Write-Host 'Downloading verified Fire OS 6.5.4.8 (NS6548/3252) donor bootchain components (~2.2 MiB) from Amazon CDN.'
        $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--download', '--out', $cacheDir)) 'Could not download verified NS6548/3252 donor files'
        return $cacheDir
    }
    Write-Host 'The bootchain patch needs two signed Fire OS 6.5.4.8 (NS6548/3252) donor components (~2.2 MiB),'
    Write-Host 'which are not bundled in this repository and will be cached locally under donor-cache.'
    while ($true) {
        $choice = (Read-Host 'Download from Amazon''s official Fire OS 6.5.4.8 OTA CDN? Enter/Y = Download, path = Local NS6548 OTA file, N = Cancel').Trim().Trim('"')
        if ($choice -match '^(n|no)$') {
            throw 'Cancelled: signed Fire OS 6.5.4.8 (NS6548/3252) donor components are required.'
        }
        if ($choice -match '^(|y|yes)$') {
            Write-Host 'Downloading verified Fire OS 6.5.4.8 (NS6548/3252) donor bootchain components (~2.2 MiB)...'
            $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--download', '--out', $cacheDir)) 'Could not download verified NS6548/3252 donor files'
            return $cacheDir
        }
        if (Test-Path -LiteralPath $choice -PathType Leaf) {
            $resolvedOta = (Resolve-Path -LiteralPath $choice).Path
            Write-Host "Extracting verified NS6548/3252 donor components from $resolvedOta..."
            $null = Invoke-Checked $pythonPath ($pythonArgs + @($donorTool, '--ota', $resolvedOta, '--out', $cacheDir)) 'Could not extract verified NS6548/3252 donor files from that file'
            return $cacheDir
        }
        Write-Host "File not found: $choice" -ForegroundColor Yellow
    }
}

function Confirm-BlockAmazonOta([bool]$Mode2) {
    Write-Host 'Amazon OTA protection (recommended for Stock FireOS):'
    if ($Mode2) {
        Write-Host '  Blocking Amazon OTA updates installs a minimal RAM overlay in the target boot slot'
        Write-Host '  (disables otad/ace_otad/update_engine; System, Userdata, and SELinux Enforcing stay untouched).'
        $prompt = 'Block Amazon OTA updates on Stock FireOS? Enter/Y = block OTAs (recommended), N = keep boot slots untouched'
    } else {
        Write-Host '  Blocking Amazon OTA updates configures the same boot RAM overlay to disable stock'
        Write-Host '  otad/ace_otad/update_engine services at boot (active once the overlay verifies on boot).'
        $prompt = 'Block Amazon OTA updates on Stock FireOS? Enter/Y = block OTAs (recommended), N = allow OTAs'
    }
    do {
        $choice = (Read-Host $prompt).Trim()
    } while ($choice -notmatch '^(|y|yes|n|no)$')
    if ($choice -match '^(|y|yes)$') { return $true }

    Write-Host 'WARNING: Unblocked Amazon OTA updates can overwrite the bootchain patch (brhgptpl_0), leaving the device in a mixed bootchain state or breaking future compatibility/Root-ADB.' -ForegroundColor Yellow
    Write-Host 'Only proceed without OTA blocking if you block Amazon update servers yourself (e.g. via router/firewall).' -ForegroundColor Yellow
    do {
        $confirm = (Read-Host 'Confirm you will block Amazon updates yourself? Y = continue WITHOUT OTA blocking, Enter/N = enable OTA blocking').Trim()
    } while ($confirm -notmatch '^(|y|yes|n|no)$')
    if ($confirm -match '^(y|yes)$') { return $false }
    Write-Host 'Amazon OTA blocking enabled.'
    return $true
}

function Backup-Device {
    $backupArgs = $pythonArgs + @(
        (Join-Path $bundle 'tools/backup_device.py'),
        '--adb', $adbPath, '--serial', $serial, '--output', $fullBackupPath
    )
    Write-Host "Backing up all visible NAND partitions to the PC: $fullBackupPath"
    & $pythonPath @backupArgs
    if ($LASTEXITCODE -ne 0) {
        throw 'The full partition backup failed. Installation stopped. Check the message and manifest.json in the backup directory.'
    }
}

try {
    foreach ($file in @('tools/install_slot.py', 'tools/install_transaction.py', 'tools/install_bootchain.py', 'tools/donor_ota.py', 'tools/sepolicy_patch.py', 'tools/patch_fireos_root_adb.py', 'tools/backup_device.py', 'tools/device_report.py', 'tools/finish_install.py', 'tools/run_echo_fastboot.py', 'tools/build_echo_fastboot.py', 'tools/device_data.py', 'tools/lk_profiles.py', 'tools/doebrite_bootchain.py', 'tools/doebrite_stage2.S', 'assets/rollback/tools.json', 'assets/rollback/crumpet-rollback-mtd', 'assets/rollback/crumpet-rollback-ubi', 'assets/bootchain/profile.json', 'assets/root-adb/manifest.json', 'assets/root-adb/slot-entry.bin', 'assets/root-adb/busybox', 'recovery-tools.json', 'install.json')) {
        if (-not (Test-Path -LiteralPath (Join-Path $bundle $file) -PathType Leaf)) {
            throw "Missing bundle file: $file. Extract the entire ZIP into one directory."
        }
    }
    $hasPrebuilt = $false
    foreach ($name in @('crumpet-recovery.bin', 'doebrite-recovery.bin')) {
        if ((Test-Path -LiteralPath (Join-Path $bundle $name) -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path $bundle ([IO.Path]::ChangeExtension($name, '.json'))) -PathType Leaf)) { $hasPrebuilt = $true }
    }
    if (-not $hasPrebuilt -and -not (Test-Path -LiteralPath (Join-Path $bundle 'assets/recovery/crumpet-initramfs.cpio.gz') -PathType Leaf)) {
        throw 'Missing recovery bundle (crumpet-recovery.bin / doebrite-recovery.bin) or initramfs (assets/recovery/crumpet-initramfs.cpio.gz). Extract the entire ZIP into one directory.'
    }

    $step = 'Python and ADB'
    $pythonPath = Find-Program $Python @('py.exe', 'python.exe') 'Python is missing. Install Python 3.9+ and restart the wizard, or specify -Python.'
    $pythonArgs = @()
    if ([IO.Path]::GetFileName($pythonPath) -ieq 'py.exe') { $pythonArgs = @('-3') }
    $version = Invoke-Checked $pythonPath ($pythonArgs + @('-c', 'import sys; print(sys.version.split()[0]); sys.exit(sys.version_info < (3, 9))')) 'Python 3.9 or newer is required'
    $adbPath = Find-Program $Adb @((Join-Path $bundle 'platform-tools/adb.exe'), 'adb.exe') 'adb.exe is missing. Install Android Platform Tools, add them to PATH, or specify -Adb.'
    $null = Invoke-Checked $adbPath @('version') 'ADB could not start. Check the Platform Tools installation'
    Write-Host "Python $version and ADB are ready."

    $step = 'Installation mode'
    $modeCount = @($BackupOnly, $BootchainOnly, $RootAdb | Where-Object { $_ }).Count
    if ($modeCount -gt 1) {
        throw '-BackupOnly, -BootchainOnly, and -RootAdb cannot be combined.'
    }
    if ($BackupOnly -and ($Images -or ($Config -and $Config -ne '-'))) {
        throw '-BackupOnly cannot be combined with -Images or -Config.'
    }
    if ($PrivacyBackup -and -not $BackupOnly) {
        throw '-PrivacyBackup can only be used together with -BackupOnly.'
    }
    if ($BackupDir -and -not $BackupOnly) {
        throw '-BackupDir can only be used together with -BackupOnly.'
    }
    if ($BootchainOnly -and ($Images -or ($Config -and $Config -ne '-'))) {
        throw '-BootchainOnly cannot be combined with -Images or -Config.'
    }
    if ($RootAdb -and $Images) {
        throw '-RootAdb cannot be combined with -Images.'
    }
    if ($UsbOnly -and -not $RootAdb) {
        throw '-UsbOnly can only be used together with -RootAdb.'
    }
    if ($BlockOta -and $NoBlockOta) {
        throw '-BlockOta and -NoBlockOta cannot be combined.'
    }
    if (($BlockOta -or $NoBlockOta) -and -not ($BootchainOnly -or $RootAdb)) {
        throw '-BlockOta and -NoBlockOta can only be used together with -BootchainOnly or -RootAdb.'
    }
    if (-not $BackupOnly -and -not $BootchainOnly -and -not $RootAdb -and -not $Images -and -not $Config) {
        Write-Host 'Installation mode:'
        Write-Host '  0 - Backup & diagnostics only (no writes to device)'
        Write-Host '  1 - Bootchain + Boot/System images (default)'
        Write-Host '  2 - Bootchain patch + optional FireOS Amazon OTA blocker'
        Write-Host '  3 - Bootchain + FireOS Root-ADB (USB + WLAN)'
        do {
            $modeChoice = (Read-Host 'Select mode: 0 = Backup/Info only, Enter/1 = Images, 2/B = Bootchain (+ OTA block), 3/R = FireOS Root-ADB, Q = Quit').Trim()
        } while ($modeChoice -notmatch '^(0|backup|info|diag||1|2|b|boot|bootchain|3|r|root|rootadb|q|quit)$')
        if ($modeChoice -match '^(q|quit)$') { throw 'Cancelled.' }
        if ($modeChoice -match '^(0|backup|info|diag)$') { $BackupOnly = $true }
        if ($modeChoice -match '^(2|b|boot|bootchain)$') { $BootchainOnly = $true }
        if ($modeChoice -match '^(3|r|root|rootadb)$') { $RootAdb = $true }
    }

    $resolvedConfig = $null
    $adbKeyArgs = @()
    $rootAdbPublicKey = $null
    $script:mode0BackupDir = $null
    $script:fastbootDiagRaw = $null
    $script:fastbootOnlyDone = $false
    $blockOtaResolved = $false
    if ($BackupOnly) {
        if (-not $PrivacyBackup -and -not $CheckOnly -and -not $BackupDir) {
            Write-Host 'Backup type:'
            Write-Host '  1 - Full partition backup (all visible MTD partitions; excludes raw OOB/BBT — keep private!)'
            Write-Host '  2 - Privacy backup (sanitizes IDME/DTB/boot/logs, excludes persist/userdata — safe to share, NOT restorable)'
            do {
                $btype = (Read-Host 'Select backup type: Enter/1 = Full backup, 2/P = Privacy backup, Q = Quit').Trim()
            } while ($btype -notmatch '^(|1|full|bit|2|p|privacy|q|quit)$')
            if ($btype -match '^(q|quit)$') { throw 'Cancelled.' }
            if ($btype -match '^(2|p|privacy)$') { $PrivacyBackup = $true }
        }
        $backupKind = if ($PrivacyBackup) { 'Privacy backup (sanitizes IDME/DTB/boot/logs, excludes persist/userdata — NOT restorable)' } else { 'Full partition backup (all visible MTD partitions)' }
        Write-Host "Mode: Backup & diagnostics only — $backupKind. Read-only recovery (no UBI attach, zero NAND writes)."
        if ($CheckOnly) { exit 0 }
        if ($BackupDir) {
            $script:mode0BackupDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupDir)
        } else {
            $prefix = if ($PrivacyBackup) { 'privacy' } else { 'full' }
            $defaultBackup = Join-Path $bundle ("private-backups/$prefix-" + [guid]::NewGuid().ToString('N'))
            Write-Host "Press Enter to use $defaultBackup"
            $rawBk = (Read-Host 'New backup directory on the PC').Trim().Trim('"')
            if (-not $rawBk) { $rawBk = $defaultBackup }
            $script:mode0BackupDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($rawBk)
        }
        if (Test-Path -LiteralPath $script:mode0BackupDir) {
            throw 'The backup destination already exists. Choose a new directory for each backup.'
        }
    } elseif ($BootchainOnly) {
        if ($CheckOnly) {
            $blockOtaResolved = -not $NoBlockOta
        } elseif ($BlockOta) {
            $blockOtaResolved = $true
        } elseif ($NoBlockOta) {
            $blockOtaResolved = $false
        } else {
            $blockOtaResolved = Confirm-BlockAmazonOta $true
        }
        if ($blockOtaResolved) {
            $step = 'OTA-blocker assets'
            $null = Invoke-Checked $pythonPath ($pythonArgs + @((Join-Path $bundle 'tools/patch_fireos_root_adb.py'), '--check-assets')) 'OTA-blocker assets are invalid'
            Write-Host 'Mode: Bootchain patch + Stock FireOS Amazon OTA blocker (System and Userdata untouched).'
        } else {
            Write-Host 'Mode: Bootchain patch only (Amazon OTA blocking disabled). Boot/System slots, active slot, and Userdata will not be modified.'
        }
        if ($CheckOnly) { exit 0 }
    } elseif ($RootAdb) {
        $step = 'Root-ADB assets and key'
        $checkArgs = $pythonArgs + @((Join-Path $bundle 'tools/patch_fireos_root_adb.py'), '--check-assets')
        if ($AdbPublicKey) {
            if (-not (Test-Path -LiteralPath $AdbPublicKey -PathType Leaf)) { throw "ADB public key not found: $AdbPublicKey" }
            $rootAdbPublicKey = (Resolve-Path -LiteralPath $AdbPublicKey).Path
            Write-Host "Using specified public ADB key: $rootAdbPublicKey"
        } elseif ($Config -ne '-') {
            $cfgCandidate = if ($Config) { $Config } else { Join-Path $bundle 'install.json' }
            if ($Config -and -not (Test-Path -LiteralPath $cfgCandidate -PathType Leaf)) { throw "JSON file not found: $Config" }
            $cfgKey = Resolve-ConfigAdbPublicKey $cfgCandidate
            if ($cfgKey) {
                $rootAdbPublicKey = $cfgKey
                Write-Host "Using public ADB key from $(Split-Path -Leaf $cfgCandidate): $rootAdbPublicKey"
            }
        }
        if ($rootAdbPublicKey) { $checkArgs += @('--adb-public-key', $rootAdbPublicKey) }
        $assetStatus = Invoke-Checked $pythonPath $checkArgs 'Root-ADB assets or ADB public key are invalid'
        if ($CheckOnly) {
            $blockOtaResolved = -not $NoBlockOta
        } elseif ($BlockOta) {
            $blockOtaResolved = $true
        } elseif ($NoBlockOta) {
            $blockOtaResolved = $false
        } else {
            $blockOtaResolved = Confirm-BlockAmazonOta $false
        }
        $transportDesc = if ($UsbOnly) { 'USB only' } else { 'USB + WLAN (tcp/5555)' }
        $otaDesc = if ($blockOtaResolved) { 'Amazon OTA blocker enabled' } else { 'Amazon OTA blocker disabled' }
        Write-Host "Mode: Bootchain patch + FireOS Root-ADB ($transportDesc; $otaDesc). $assetStatus."
        if ($CheckOnly) { exit 0 }
        if (-not $rootAdbPublicKey) {
            $rootAdbPublicKey = Get-HostAdbPublicKey ([Environment]::GetFolderPath('UserProfile'))
            $null = Invoke-Checked $pythonPath ($pythonArgs + @((Join-Path $bundle 'tools/patch_fireos_root_adb.py'), '--check-assets', '--adb-public-key', $rootAdbPublicKey)) 'Could not validate the selected public ADB key'
        }
    } else {
        $step = 'Images and configuration'
        if (-not $Images) {
            $Images = (Read-Host 'Directory containing boot.img and system.img').Trim().Trim('"')
        }
        if (-not $Images -or -not (Test-Path -LiteralPath $Images -PathType Container)) { throw "Image directory not found: $Images" }
        $Images = (Resolve-Path -LiteralPath $Images).Path
        if (-not $Config -and -not $CheckOnly) {
            Write-Host "Press Enter to use $bundle\install.json. Enter '-' to install images without data setup."
            $Config = (Read-Host 'Path to the JSON file').Trim().Trim('"')
            if (-not $Config) { $Config = Join-Path $bundle 'install.json' }
        }
        $installArgs = $pythonArgs + @((Join-Path $bundle 'tools/install_slot.py'), '--images', $Images, '--adb', $adbPath)
        if ($Config -and $Config -ne '-') {
            if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) { throw "JSON file not found: $Config" }
            $resolvedConfig = (Resolve-Path -LiteralPath $Config).Path
            $installArgs += @('--config', $resolvedConfig)
        }
        $setup = Invoke-Checked $pythonPath ($installArgs + @('--check')) 'Image files or configuration are missing or invalid'
        if ($setup -eq 'EchoMuse data setup enabled') {
            Write-Host 'Both image files are present. Wi-Fi and the optional ADB key will be configured.'
        } else {
            Write-Host 'Both image files are present. Data setup is disabled (write_data).'
            Write-Host 'Data setup must be enabled when installing a clean EchoMuse system for the first time.'
        }
        if ($CheckOnly) { exit 0 }

        if ($setup -eq 'EchoMuse data setup enabled') {
            $settings = Get-Content -LiteralPath $resolvedConfig -Raw -Encoding UTF8 | ConvertFrom-Json
            if (-not $settings.adb.public_key_file) {
                do {
                    $keyChoice = (Read-Host 'Authorize this PC for USB and WiFi root ADB? Enter/Y = use or create its ADB key, N = skip').Trim()
                } while ($keyChoice -notmatch '^(|y|yes|n|no)$')
                if ($keyChoice -match '^(|y|yes)$') {
                    $step = 'ADB key setup'
                    $publicKey = Get-HostAdbPublicKey ([Environment]::GetFolderPath('UserProfile'))
                    $adbKeyArgs = @('--adb-public-key', $publicKey)
                    $null = Invoke-Checked $pythonPath ($installArgs + $adbKeyArgs + @('--check')) 'Could not validate the selected public ADB key'
                }
            }
        }
    }

    $step = 'Fastboot and recovery'
    $devices = @(Get-AdbDevices)
    if (@($devices | Where-Object State -eq 'recovery').Count -eq 0) {
        Write-Host 'To enter Fastboot on the Dot:'
        Write-Host '  1. Unplug the Dot from power.'
        Write-Host '  2. Connect the Dot to this PC with a USB data cable.'
        Write-Host '  3. Press and hold the Action button (dot button).'
        Write-Host '  4. While holding the Action button, plug the power cable into the Dot.'
        while ($true) {
            $choice = Read-Host 'Press Enter to check Fastboot, R to check RAM recovery instead, or Q to quit'
            if ($choice -ieq 'q') { throw 'Cancelled.' }
            if ($choice -ieq 'r' -or $choice -ieq 't') { break }
            if (Test-FastbootInterface) {
                $step = 'Start RAM recovery'
                Start-RamRecovery
                if ($script:fastbootOnlyDone) { exit 0 }
                break
            }
            Write-Host 'Check the Action button and the USB data cable.' -ForegroundColor Yellow
        }
    }
    $serial = Wait-ForRecovery
    $step = 'Recovery and target slot'
    $recovery = @('-s', $serial, 'shell')
    $device = Invoke-Checked $adbPath ($recovery + @('getprop ro.product.device')) 'Could not read the recovery device name'
    $recVer = ''
    try { $recVer = Invoke-Checked $adbPath ($recovery + @('getprop ro.echo.recovery')) 'recovery prop' } catch { }
    if ($device -notin @('crumpet', 'doebrite') -or -not $recVer) { throw "Unsupported recovery. Device: '$device', Recovery: '$recVer'." }
    if ($script:detectedBoard -and $script:detectedBoard -ne $device) { throw "Recovery board '$device' differs from detected Fastboot board '$($script:detectedBoard)'." }
    $board = $device
    if ($BackupOnly) {
        $roProp = ''
        try { $roProp = Invoke-Checked $adbPath ($recovery + @('getprop ro.echo.readonly')) 'readonly prop' } catch { }
        if ($roProp -ne '1') {
            throw 'Mode 0 requires read-only RAM recovery (ro.echo.readonly=1) to guarantee zero NAND writes. Power-cycle into Fastboot and let Mode 0 start read-only RAM recovery.'
        }
        $step = 'Backup and diagnostics'
        $backupArgs = $pythonArgs + @(
            (Join-Path $bundle 'tools/backup_device.py'),
            '--adb', $adbPath, '--serial', $serial, '--output', $script:mode0BackupDir, '--readonly'
        )
        if ($PrivacyBackup) {
            $backupArgs += '--privacy'
            Write-Host "Creating sanitized privacy backup (NOT restorable; persist/userdata excluded) in: $($script:mode0BackupDir)"
        } else {
            Write-Host "Backing up all visible NAND partitions to the PC: $($script:mode0BackupDir)"
        }
        & $pythonPath @backupArgs
        if ($LASTEXITCODE -ne 0) {
            throw 'Backup failed. Check manifest.json in the backup directory.'
        }
        $step = 'Device diagnostics report'
        $reportArgs = $pythonArgs + @(
            (Join-Path $bundle 'tools/device_report.py'),
            '--output', $script:mode0BackupDir,
            '--adb', $adbPath, '--serial', $serial
        )
        if ($PrivacyBackup) { $reportArgs += '--privacy' }
        if ($script:fastbootDiagRaw) {
            if ($PrivacyBackup) {
                $script:fastbootDiagRaw | & $pythonPath @($reportArgs + @('--fastboot-stdin'))
            } else {
                $fbFile = Join-Path $script:mode0BackupDir 'fastboot-getvar-raw.json'
                [IO.File]::WriteAllText($fbFile, $script:fastbootDiagRaw + "`n", [Text.UTF8Encoding]::new($false))
                & $pythonPath @($reportArgs + @('--fastboot-json', $fbFile))
            }
        } else {
            & $pythonPath @reportArgs
        }
        if ($LASTEXITCODE -ne 0) {
            throw 'Could not generate device-report.txt.'
        }
        $step = 'Finish and poweroff'
        $finishArgs = $pythonArgs + @(
            (Join-Path $bundle 'tools/finish_install.py'),
            '--adb', $adbPath, '--serial', $serial, '--readonly'
        )
        & $pythonPath @finishArgs
        if ($LASTEXITCODE -ne 0) {
            throw 'Backup and report succeeded, but unmount/poweroff failed. Check RAM recovery before disconnecting power.'
        }
        if ($PrivacyBackup) {
            Write-Host "Sanitized privacy backup completed (NOT restorable; safe to share): $($script:mode0BackupDir)" -ForegroundColor Green
        } else {
            Write-Host "Full partition backup completed (keep this directory private!): $($script:mode0BackupDir)" -ForegroundColor Green
        }
        Write-Host "Shareable diagnostics report (serial/MAC redacted): $(Join-Path $script:mode0BackupDir 'device-report.txt')" -ForegroundColor Green
        Write-Host 'No data was written to the device. Poweroff was requested and RAM recovery disconnected USB.' -ForegroundColor Green
        exit 0
    }
    if ($board -eq 'crumpet') {
        $null = Invoke-Checked $adbPath ($recovery + @('test -x /sbin/crumpet-bootchain')) 'The bootchain helper is missing from RAM recovery. Start RAM recovery from the current ZIP'
    } else {
        $null = Invoke-Checked $adbPath ($recovery + @('test -x /sbin/crumpet-rollback-mtd')) 'The rollback helper is missing from RAM recovery. Start RAM recovery from the current ZIP'
    }
    if (-not $BootchainOnly -and -not $RootAdb) {
        $null = Invoke-Checked $adbPath ($recovery + @('grep -q -- --raw /sbin/crumpet-flash.sh')) 'The slot helper is missing or older than this bundle. Start RAM recovery from the current ZIP'
    }
    $active = Invoke-Checked $adbPath ($recovery + @('/sbin/crumpet-active-slot.sh')) 'Could not read the active slot from misc'
    if ($active -notin @('a', 'b')) { throw "Invalid active slot: '$active'." }
    $target = if ($active -eq 'a') { 'B' } else { 'A' }

    $rootAdbInfo = $null
    $otaBlockInfo = $null
    $otaBlockMode = 'disabled'
    if ($RootAdb) {
        $step = 'Inspect FireOS slots for Root-ADB'
        $inspectRaw = Invoke-Checked $pythonPath ($pythonArgs + @(
            (Join-Path $bundle 'tools/patch_fireos_root_adb.py'),
            '--adb', $adbPath, '--serial', $serial, '--inspect-json'
        )) 'Could not find a supported Stock FireOS system slot on this Dot'
        $rootAdbInfo = $inspectRaw | ConvertFrom-Json
        if ($rootAdbInfo.board -and $rootAdbInfo.board -ne $board) {
            throw 'Root-ADB inspection board differs from the recovery board.'
        }
    } elseif ($BootchainOnly -and $blockOtaResolved) {
        $step = 'Inspect FireOS slots for Amazon OTA blocker'
        $inspectRaw = Invoke-Checked $pythonPath ($pythonArgs + @(
            (Join-Path $bundle 'tools/patch_fireos_root_adb.py'),
            '--adb', $adbPath, '--serial', $serial, '--inspect-json', '--ota-block-only'
        )) 'Could not inspect FireOS slots for Amazon OTA blocking'
        $otaBlockInfo = $inspectRaw | ConvertFrom-Json
        if ($otaBlockInfo.status -eq 'ok') {
            if ($otaBlockInfo.board -and $otaBlockInfo.board -ne $board) {
                throw 'OTA-blocker inspection board differs from the recovery board.'
            }
            $otaBlockMode = 'overlay'
        } elseif ($otaBlockInfo.status -eq 'needs_gpt_upgrade') {
            $otaBlockMode = 'needs_gpt_upgrade'
            Write-Host 'This Doebrite still has a legacy shared-slot GPT. Mode 2 will install the expanded bootchain GPT first; after poweroff, re-enter Fastboot and run Mode 2 once more to apply the Amazon OTA blocker.' -ForegroundColor Yellow
        } elseif ($otaBlockInfo.status -eq 'needs_reboot') {
            $rebootMsg = if ($otaBlockInfo.message) { $otaBlockInfo.message } else { 'Doebrite GPT was upgraded in this recovery session. Power-cycle into Fastboot and start a fresh RAM recovery session before continuing.' }
            throw $rebootMsg
        } elseif ($otaBlockInfo.status -in @('no_stock_ota', 'unsupported_boot')) {
            $otaBlockMode = 'fallback_bootchain_only'
            $reasonMsg = if ($otaBlockInfo.message) { $otaBlockInfo.message } else { 'no Stock FireOS OTA services detected' }
            Write-Host "Skipping Amazon OTA boot overlay ($reasonMsg). Mode 2 will install the bootchain patch only." -ForegroundColor Yellow
        } else {
            $errMsg = if ($otaBlockInfo.message) { $otaBlockInfo.message } else { "Unexpected OTA-blocker inspection status: $($otaBlockInfo.status)" }
            throw $errMsg
        }
    }

    $step = 'Backup selection'
    Write-Host 'Optional full partition backup, including both slots, Userdata, and device data.'
    Write-Host 'The backup contains personal data. It excludes raw NAND OOB/ECC data and the BBT area not exposed as a partition.'
    do {
        $backupChoice = (Read-Host 'Back up to the PC before installation? Enter/Y = Yes, N = No').Trim()
    } while ($backupChoice -notmatch '^(|y|yes|n|no)$')
    $fullBackupPath = $null
    if ($backupChoice -notmatch '^(n|no)$') {
        $defaultBackup = Join-Path $bundle ('private-backups/full-' + [guid]::NewGuid().ToString('N'))
        Write-Host "Press Enter to use $defaultBackup"
        $fullBackupPath = (Read-Host 'New backup directory on the PC').Trim().Trim('"')
        if (-not $fullBackupPath) { $fullBackupPath = $defaultBackup }
        $fullBackupPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($fullBackupPath)
        if (Test-Path -LiteralPath $fullBackupPath) { throw 'The backup destination already exists. Choose a new directory for each backup.' }
    }
    if ($BootchainOnly -and $otaBlockMode -eq 'overlay') {
        $backupPath = Join-Path $bundle ('private-backups/ota-block-' + [guid]::NewGuid().ToString('N'))
        $otaTarget = $otaBlockInfo.target_slot.ToUpperInvariant()
        $blockedList = if (@($otaBlockInfo.blocked_ota_files).Count -gt 0) { (@($otaBlockInfo.blocked_ota_files) -join ', ') } else { 'otad/ace_otad/update_engine' }
        Write-Host "Recovery $recVer, active slot $($active.ToUpperInvariant()). Board: $board. Target slot: $otaTarget."
        if ($otaBlockInfo.fingerprint) { Write-Host "Detected FireOS on slot ${otaTarget}: $($otaBlockInfo.fingerprint)" }
        Write-Host $otaBlockInfo.reason
        Write-Host 'Mode: Bootchain patch + Stock FireOS Amazon OTA blocker (no Root-ADB; SELinux stays Enforcing).'
        Write-Host "Blocked Amazon OTA service files (RAM overlay in boot_$($otaBlockInfo.target_slot)): $blockedList."
        Write-Host 'System and Userdata will not be modified.'
        Write-Host "Device-specific backups and logs: $backupPath. Keep this directory private."
        Write-Host 'Original state is backed up before writing and automatically rolled back on failure.'
        if ((Read-Host 'Type YES to install Bootchain + Amazon OTA blocker, or anything else to cancel') -ine 'YES') { throw 'Cancelled.' }
    } elseif ($BootchainOnly) {
        $backupPath = Join-Path $bundle ('private-backups/bootchain-' + [guid]::NewGuid().ToString('N'))
        Write-Host "Recovery $recVer, active slot $($active.ToUpperInvariant()). Board: $board."
        if ($otaBlockMode -eq 'needs_gpt_upgrade') {
            Write-Host 'Mode: Bootchain GPT upgrade (step 1 of 2; rerun Mode 2 after poweroff to apply Amazon OTA blocker).'
        } elseif ($otaBlockMode -eq 'fallback_bootchain_only') {
            Write-Host 'Mode: Bootchain only (Amazon OTA overlay skipped: no eligible Stock FireOS slot detected).'
        } else {
            Write-Host 'Mode: Bootchain only (Amazon OTA blocking disabled).'
            Write-Host 'WARNING: Amazon OTA updates are NOT blocked by this run. Block Amazon updates externally (e.g. router/firewall) to prevent Stock FireOS OTAs from overwriting brhgptpl_0.' -ForegroundColor Yellow
        }
        Write-Host 'Boot/System partitions, active slot selection, and Userdata will NOT be modified.'
        Write-Host "Device-specific backups and logs: $backupPath. Keep this directory private."
        Write-Host 'Original state is backed up before writing and automatically rolled back on failure.'
        if ((Read-Host 'Type YES to install bootchain support, or anything else to cancel') -ine 'YES') { throw 'Cancelled.' }
    } elseif ($RootAdb) {
        $backupPath = Join-Path $bundle ('private-backups/root-adb-' + [guid]::NewGuid().ToString('N'))
        $rootTarget = $rootAdbInfo.target_slot.ToUpperInvariant()
        $transportDesc = if ($UsbOnly) { 'USB only' } else { 'USB + WLAN (tcp/5555)' }
        Write-Host "Recovery $recVer, active slot $($active.ToUpperInvariant()). Board: $board. Target slot: $rootTarget."
        if ($rootAdbInfo.fingerprint) { Write-Host "Detected FireOS on slot ${rootTarget}: $($rootAdbInfo.fingerprint)" }
        Write-Host $rootAdbInfo.reason
        Write-Host "Mode: Bootchain + FireOS Root-ADB ($transportDesc)."
        if ($blockOtaResolved) {
            if (@($rootAdbInfo.blocked_ota_files).Count -gt 0) {
                $blockedList = (@($rootAdbInfo.blocked_ota_files) -join ', ')
                Write-Host "Amazon OTA blocking: ENABLED ($blockedList)."
            } else {
                Write-Host "Amazon OTA blocking: PARTIAL (WARNING: no Stock FireOS OTA service files were found on slot ${rootTarget}; only defensive stop triggers will be added)." -ForegroundColor Yellow
            }
        } else {
            Write-Host 'Amazon OTA blocking: DISABLED (WARNING: Amazon OTAs can overwrite the bootchain patch and Root-ADB unless you block Amazon update servers externally).' -ForegroundColor Yellow
        }
        Write-Host "Authorized host ADB public key: $rootAdbPublicKey (ADB key authentication stays enabled; SELinux stays Enforcing)."
        Write-Host "The System and Userdata partitions are not reflashed; on first boot, Root-ADB persistently adds the authorized host public key to /data/misc/adb/adb_keys."
        Write-Host "Device-specific backups and logs: $backupPath. Keep this directory private."
        Write-Host "Original state is backed up before writing and automatically rolled back on failure."
        if ((Read-Host 'Type YES to install Bootchain + FireOS Root-ADB, or anything else to cancel') -ine 'YES') { throw 'Cancelled.' }
    } else {
        $backupPath = Join-Path $bundle ('private-backups/transaction-' + [guid]::NewGuid().ToString('N'))
        Write-Host "Recovery $recVer, active slot $($active.ToUpperInvariant()). Board: $board. Target slot: $target."
        Write-Host "Device-specific backups and logs: $backupPath. Keep this directory private."
        Write-Host 'A mandatory rollback snapshot of the affected areas will be created before the first installation write.'
        Write-Host 'On failure, the prior bootchain, target-slot Boot/System data, and previous slot selection will be restored.'
        Write-Host 'Boot retry counters and newly written EchoMuse Wi-Fi/ADB settings will not be reset.'
        Write-Host "Files from $Images will overwrite Boot and System in slot $target. That slot will then be activated."
        Write-Host 'NOTE: Mode 1 flashes your supplied boot.img/system.img unchanged and does NOT add an Amazon OTA blocker. If you are flashing Stock-FireOS-based images, you are responsible for blocking Amazon updates yourself.' -ForegroundColor Yellow
        if ((Read-Host 'Type YES to flash, or anything else to cancel') -ine 'YES') { throw 'Cancelled.' }
    }
    $step = 'Boot patch'
    $now = @(Get-AdbDevices)
    if ($now.Count -ne 1 -or $now[0].Serial -ne $serial -or $now[0].State -ne 'recovery') { throw 'The ADB connection has changed.' }
    if ((Invoke-Checked $adbPath ($recovery + @('/sbin/crumpet-active-slot.sh')) 'Could not read the active slot again') -ne $active) { throw 'The active slot has changed since the preview.' }
    if ($fullBackupPath) {
        $step = 'Full partition backup'
        Backup-Device
    }
    $step = 'Prepare boot patch'
    $donorCachePath = $null
    if ($board -eq 'crumpet') {
        Ensure-Keystone
        $donorCachePath = Ensure-DonorBootchain
    } elseif (-not $BootchainOnly -or $otaBlockMode -eq 'overlay') {
        Ensure-Keystone
    }
    if ($BootchainOnly -and $otaBlockMode -eq 'overlay') {
        $step = 'Bootchain patch + FireOS Amazon OTA blocker installation'
        $otaArgs = $pythonArgs + @(
            (Join-Path $bundle 'tools/patch_fireos_root_adb.py'),
            '--adb', $adbPath, '--serial', $serial,
            '--ota-block-only',
            '--expect-active-slot', $active,
            '--expect-target-slot', $otaBlockInfo.target_slot,
            '--work', $backupPath,
            '--execute', '--yes'
        )
        if ($donorCachePath) { $otaArgs += @('--donor-dir', $donorCachePath) }
        & $pythonPath @otaArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Bootchain + Amazon OTA blocker installation failed. Check the rollback message above and events.jsonl in $backupPath. Keep RAM recovery powered if rollback is incomplete."
        }
        Write-Host "Bootchain patch and Stock FireOS Amazon OTA blocker are written and flash-verified on slot $($otaBlockInfo.target_slot.ToUpperInvariant()) (active on next boot)."
        Write-Host 'System and Userdata were not modified, and writable NAND filesystems are unmounted.'
        Write-Host 'Poweroff was requested and RAM recovery disconnected USB. Disconnect power, then reconnect it without holding the Action button.' -ForegroundColor Green
    } elseif ($BootchainOnly) {
        $step = 'Bootchain patch installation'
        if ($board -eq 'doebrite') {
            $bootchainArgs = $pythonArgs + @(
                (Join-Path $bundle 'tools/doebrite_bootchain.py'),
                '--adb', $adbPath, '--serial', $serial,
                '--work', $backupPath,
                '--ensure', '--execute', '--yes'
            )
        } else {
            $bootchainArgs = $pythonArgs + @(
                (Join-Path $bundle 'tools/install_bootchain.py'),
                '--adb', $adbPath, '--serial', $serial,
                '--work', $backupPath, '--donor-dir', $donorCachePath,
                '--ensure', '--dummy-meid', '--execute', '--yes'
            )
        }
        & $pythonPath @bootchainArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Bootchain patch installation failed. Check the message above and events.jsonl in $backupPath. Keep RAM recovery powered if rollback is incomplete."
        }
        $step = 'Finish and poweroff'
        $finishArgs = $pythonArgs + @(
            (Join-Path $bundle 'tools/finish_install.py'),
            '--adb', $adbPath, '--serial', $serial
        )
        & $pythonPath @finishArgs
        if ($LASTEXITCODE -ne 0) {
            throw 'Bootchain patch succeeded, but unmount/poweroff failed. Check RAM recovery before disconnecting power.'
        }
        Write-Host 'Bootchain patch is installed and verified. Boot/System slots were not modified and writable NAND filesystems are unmounted.'
        if ($otaBlockMode -eq 'needs_gpt_upgrade') {
            Write-Host 'Poweroff was requested and RAM recovery disconnected USB. Next step for Amazon OTA blocking: unplug power, hold the Action button while reconnecting power (Fastboot), and run Mode 2 once more.' -ForegroundColor Yellow
        } else {
            Write-Host 'Poweroff was requested and RAM recovery disconnected USB. Disconnect power, then reconnect it without holding the Action button.' -ForegroundColor Green
        }
    } elseif ($RootAdb) {
        $step = 'Bootchain patch + FireOS Root-ADB installation'
        $rootAdbArgs = $pythonArgs + @(
            (Join-Path $bundle 'tools/patch_fireos_root_adb.py'),
            '--adb', $adbPath, '--serial', $serial,
            '--adb-public-key', $rootAdbPublicKey,
            '--expect-active-slot', $active,
            '--expect-target-slot', $rootAdbInfo.target_slot,
            '--work', $backupPath,
            '--execute', '--yes'
        )
        if ($donorCachePath) { $rootAdbArgs += @('--donor-dir', $donorCachePath) }
        if ($UsbOnly) { $rootAdbArgs += '--usb-only' }
        if (-not $blockOtaResolved) { $rootAdbArgs += '--no-block-ota' }
        & $pythonPath @rootAdbArgs
        if ($LASTEXITCODE -ne 0) {
            throw "FireOS Root-ADB installation failed. Check the rollback message above and events.jsonl in $backupPath. Keep RAM recovery powered if rollback is incomplete."
        }
        $transportDesc = if ($UsbOnly) { 'USB' } else { 'USB + WLAN (tcp/5555)' }
        $otaStatus = if (-not $blockOtaResolved) {
            'Amazon OTA blocking disabled'
        } elseif (@($rootAdbInfo.blocked_ota_files).Count -gt 0) {
            'Amazon OTA blocker written to boot overlay'
        } else {
            'Amazon OTA blocking partial (no Stock OTA service files found; defensive stops only)'
        }
        Write-Host "Bootchain patch and FireOS Root-ADB ($transportDesc; $otaStatus) are written and flash-verified on slot $($rootAdbInfo.target_slot.ToUpperInvariant())."
        Write-Host 'The System and Userdata partitions were not reflashed (first boot adds your authorized key to /data/misc/adb/adb_keys), and writable NAND filesystems are unmounted.'
        Write-Host 'Poweroff was requested and RAM recovery disconnected USB. Disconnect power, then reconnect it without holding the Action button.' -ForegroundColor Green
    } else {
        $step = "Installation with rollback protection in slot $target"
        $transactionArgs = $pythonArgs + @((Join-Path $bundle 'tools/install_transaction.py'),
            '--images', $Images, '--adb', $adbPath, '--serial', $serial,
            '--expect-active-slot', $active, '--work', $backupPath)
        if ($donorCachePath) { $transactionArgs += @('--donor-dir', $donorCachePath) }
        if ($resolvedConfig) { $transactionArgs += @('--config', $resolvedConfig) }
        $transactionArgs += $adbKeyArgs
        & $pythonPath @transactionArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Installation failed. Check the rollback message above and transaction.json in $backupPath. Keep RAM recovery powered if rollback is incomplete."
        }
        Write-Host "Slot $target is installed and active. Writes are complete and writable NAND filesystems are unmounted."
        Write-Host 'Reminder: Mode 1 does not add an Amazon OTA blocker (relevant only if your custom images are Stock-FireOS-based).' -ForegroundColor Yellow
        Write-Host 'Poweroff was requested and RAM recovery disconnected USB. Disconnect power, then reconnect it without holding the Action button.' -ForegroundColor Green
    }
} catch {
    [Console]::Error.WriteLine("${step}: $($_.Exception.Message)")
    exit 1
}
