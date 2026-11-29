"""Read-only A25 BitLocker volume status and safe configuration collector."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ARTIFACT_ID = "A25"
EXIT_SUCCESS = 0
EXIT_PARTIAL = 1
EXIT_FAILURE = 2
DEFAULT_TIMEOUT_SECONDS = 90
BITLOCKER_NAMESPACE = r"root\CIMV2\Security\MicrosoftVolumeEncryption"
NOT_ACTIVATED = 0x80310008
ACCESS_DENIED_CODES = {5, 0x80070005, 0x80041003}
UNSUPPORTED_CODES = {50, 0x80070032, 0x8004100E, 0x80041010}

ALLOWED_WMI_METHODS = (
    "GetConversionStatus",
    "GetProtectionStatus",
    "GetLockStatus",
    "GetEncryptionMethod",
    "GetVersion",
    "IsAutoUnlockEnabled",
    "IsAutoUnlockKeyStored",
    "GetKeyProtectors",
    "GetKeyProtectorType",
)

METHOD_OUTPUTS = {
    "GetConversionStatus": (
        "ConversionStatus",
        "EncryptionPercentage",
        "EncryptionFlags",
        "WipingStatus",
        "WipingPercentage",
    ),
    "GetProtectionStatus": ("ProtectionStatus",),
    "GetLockStatus": ("LockStatus",),
    "GetEncryptionMethod": (
        "EncryptionMethod",
        "SelfEncryptionDriveEncryptionMethod",
    ),
    "GetVersion": ("Version",),
    "IsAutoUnlockEnabled": (
        "IsAutoUnlockEnabled",
        "VolumeKeyProtectorID",
    ),
    "IsAutoUnlockKeyStored": ("IsAutoUnlockKeyStored",),
    "GetKeyProtectors": ("VolumeKeyProtectorID",),
    "GetKeyProtectorType": ("KeyProtectorType",),
}

ENUM_LABELS = {
    "conversion_status": {
        0: "FullyDecrypted",
        1: "FullyEncrypted",
        2: "EncryptionInProgress",
        3: "DecryptionInProgress",
        4: "EncryptionPaused",
        5: "DecryptionPaused",
    },
    "protection_status": {
        0: "Unprotected",
        1: "Protected",
        2: "Unknown",
    },
    "lock_status": {0: "Unlocked", 1: "Locked"},
    "encryption_method": {
        0: "None",
        1: "AES_128_WITH_DIFFUSER",
        2: "AES_256_WITH_DIFFUSER",
        3: "AES_128",
        4: "AES_256",
        5: "HARDWARE_ENCRYPTION",
        6: "XTS_AES_128",
        7: "XTS_AES_256",
        4294967295: "Unknown",
    },
    "metadata_version": {0: "Unknown", 1: "Vista", 2: "Win7"},
    "wiping_status": {
        0: "FreeSpaceNotWiped",
        1: "FreeSpaceWiped",
        2: "FreeSpaceWipingInProgress",
        3: "FreeSpaceWipingPaused",
    },
    "key_protector_type": {
        0: "UnknownOrOther",
        1: "TPM",
        2: "ExternalKey",
        3: "NumericalPassword",
        4: "TPMAndPIN",
        5: "TPMAndStartupKey",
        6: "TPMAndPINAndStartupKey",
        7: "PublicKey",
        8: "Passphrase",
        9: "TPMCertificate",
        10: "CNGProtector",
    },
}

POWER_SHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$LocalDriveTypes = @(2, 3, 5, 6)
$VolumeProperties = @('DeviceID', 'DriveLetter', 'Name', 'FileSystem',
    'Capacity', 'DriveType', 'BootVolume', 'SystemVolume')
$BitLockerNamespace = 'root\CIMV2\Security\MicrosoftVolumeEncryption'
$AllowedMethods = @(
    'GetConversionStatus', 'GetProtectionStatus', 'GetLockStatus',
    'GetEncryptionMethod', 'GetVersion', 'IsAutoUnlockEnabled',
    'IsAutoUnlockKeyStored', 'GetKeyProtectors', 'GetKeyProtectorType'
)
$MethodOutputs = @{
    GetConversionStatus = @('ConversionStatus', 'EncryptionPercentage',
        'EncryptionFlags', 'WipingStatus', 'WipingPercentage')
    GetProtectionStatus = @('ProtectionStatus')
    GetLockStatus = @('LockStatus')
    GetEncryptionMethod = @('EncryptionMethod', 'SelfEncryptionDriveEncryptionMethod')
    GetVersion = @('Version')
    IsAutoUnlockEnabled = @('IsAutoUnlockEnabled', 'VolumeKeyProtectorID')
    IsAutoUnlockKeyStored = @('IsAutoUnlockKeyStored')
    GetKeyProtectors = @('VolumeKeyProtectorID')
    GetKeyProtectorType = @('KeyProtectorType')
}
function Get-Category($ErrorRecord) {
    if ($ErrorRecord.CategoryInfo.Category -eq 'PermissionDenied') {
        return 'access_denied'
    }
    $nativeHResult = [regex]::Match(
        [string]$ErrorRecord.FullyQualifiedErrorId,
        'HRESULT 0x([0-9A-Fa-f]{8})'
    )
    if ($nativeHResult.Success) {
        $code = [uint32]::Parse(
            $nativeHResult.Groups[1].Value,
            [Globalization.NumberStyles]::HexNumber,
            [Globalization.CultureInfo]::InvariantCulture
        )
    } else {
        $code = [BitConverter]::ToUInt32(
            [BitConverter]::GetBytes([int]$ErrorRecord.Exception.HResult), 0)
    }
    if ($code -eq 0x80070005 -or $code -eq 0x80041003) { return 'access_denied' }
    if ($code -eq 0x8004100e -or $code -eq 0x80041010) { return 'unsupported' }
    if ($code -eq 0x80041002) { return 'not_found' }
    if ($code -eq 0x80070015 -or $code -eq 0x8007001f -or $code -eq 0x8007048f) { return 'volume_disappeared' }
    return 'provider_failure'
}
function Invoke-SafeMethod($Volume, [string]$Method, [hashtable]$Arguments = @{}) {
    if ($Method -notin $AllowedMethods) {
        return @{ status = 'not_invoked'; return_code = $null; outputs = @{}; error_category = 'blocked_method' }
    }
    try {
        $result = Invoke-CimMethod -InputObject $Volume -MethodName $Method `
            -Arguments $Arguments -ErrorAction Stop
        $returnCode = [uint32]$result.ReturnValue
        $outputs = @{}
        foreach ($field in $MethodOutputs[$Method]) {
            if ($result.PSObject.Properties.Name -contains $field) {
                $outputs[$field] = $result.$field
            }
        }
        return @{ status = 'returned'; return_code = $returnCode; outputs = $outputs; error_category = $null }
    } catch {
        return @{ status = 'failed'; return_code = $null; outputs = @{}; error_category = (Get-Category $_) }
    }
}
function Get-VolumeAliases($Volume) {
    $aliases = @()
    foreach ($value in @($Volume.DriveLetter, $Volume.Name, $Volume.DeviceID)) {
        if ($null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value)) {
            $aliases += ([string]$value).Trim().TrimEnd('\')
        }
    }
    return ,$aliases
}
function Normalize-Selector([string]$Value) {
    return $Value.Trim().TrimEnd('\').TrimEnd('/')
}
function New-VolumeResult($Volume, [string]$ScopeToken, $Encryptable, [string]$WmiProviderStatus, [string]$WmiProviderErrorCategory, $BitLockerCommandRecords, $BitLockerCommandErrors, [string]$BitLockerCommandStatus, [string]$OsDrive) {
    $bitLockerVolumeStatus = $BitLockerCommandStatus
    if ([string]::IsNullOrWhiteSpace([string]$Volume.DriveLetter)) {
        $bitLockerVolumeStatus = 'not_applicable'
    }
    $identity = @{
        drive_letter = $Volume.DriveLetter
        mount_point = $Volume.Name
        volume_guid = $Volume.DeviceID
        persistent_volume_id = $null
        file_system = $Volume.FileSystem
        capacity_bytes = $null
        drive_type_code = $null
        drive_type_label = $null
        volume_type = $null
        boot_volume = $null
        system_volume = $null
    }
    if ($null -ne $Volume.Capacity) { $identity.capacity_bytes = [uint64]$Volume.Capacity }
    if ($null -ne $Volume.DriveType) {
        $identity.drive_type_code = [int]$Volume.DriveType
        $driveLabels = @{ 2 = 'Removable'; 3 = 'LocalDisk'; 5 = 'CDROM'; 6 = 'RAMDisk' }
        if ($driveLabels.ContainsKey([int]$Volume.DriveType)) {
            $identity.drive_type_label = $driveLabels[[int]$Volume.DriveType]
        }
    }
    if ($null -ne $Volume.BootVolume) { $identity.boot_volume = [bool]$Volume.BootVolume }
    if ($null -ne $Volume.SystemVolume) { $identity.system_volume = [bool]$Volume.SystemVolume }
    if ($OsDrive -and $identity.drive_letter -ieq $OsDrive) { $identity.volume_type = 'OperatingSystem' }
    elseif ($identity.drive_type_label -eq 'Removable') { $identity.volume_type = 'RemovableData' }
    elseif ($identity.drive_type_label -eq 'LocalDisk') { $identity.volume_type = 'FixedDataOrOther' }
    if ($null -ne $Encryptable) {
        $identity.persistent_volume_id = $Encryptable.PersistentVolumeID
        if ($Encryptable.DriveLetter) { $identity.drive_letter = $Encryptable.DriveLetter }
        if ($Encryptable.DeviceID) { $identity.volume_guid = $Encryptable.DeviceID }
    }
    $record = @{
        scope_token = $ScopeToken
        observation_time_utc = [DateTime]::UtcNow.ToString("o")
        identity = $identity
        volume_status = 'provider_record_missing'
        providers = @{
            volume_inventory = 'Win32_Volume'
            win32_encryptable_volume = $WmiProviderStatus
            get_bitlocker_volume = $bitLockerVolumeStatus
        }
        wmi_methods = @{}
        bitlocker_cmdlet = $null
        key_protectors = @{ status = 'unavailable'; count = $null; items = $null; error_category = $null }
        errors = @()
    }
    if ($null -eq $Encryptable) {
        if ($WmiProviderStatus -eq 'failed') {
            if ($WmiProviderErrorCategory -eq 'access_denied') { $record.volume_status = 'inaccessible' }
            else { $record.volume_status = 'provider_unsupported' }
            $record.errors += @{ field = 'win32_encryptable_volume'; category = $WmiProviderErrorCategory }
        } else {
            $record.errors += @{ field = 'win32_encryptable_volume'; category = 'provider_record_missing' }
        }
    } else {
        $record.volume_status = 'query_failed'
        $record.wmi_methods.GetConversionStatus = Invoke-SafeMethod $Encryptable 'GetConversionStatus' @{ PrecisionFactor = 4 }
        $record.wmi_methods.GetProtectionStatus = Invoke-SafeMethod $Encryptable 'GetProtectionStatus'
        $record.wmi_methods.GetLockStatus = Invoke-SafeMethod $Encryptable 'GetLockStatus'
        $record.wmi_methods.GetEncryptionMethod = Invoke-SafeMethod $Encryptable 'GetEncryptionMethod'
        $record.wmi_methods.GetVersion = Invoke-SafeMethod $Encryptable 'GetVersion'
        $record.wmi_methods.IsAutoUnlockEnabled = Invoke-SafeMethod $Encryptable 'IsAutoUnlockEnabled'
        $record.wmi_methods.IsAutoUnlockKeyStored = Invoke-SafeMethod $Encryptable 'IsAutoUnlockKeyStored'
        $protectorResult = Invoke-SafeMethod $Encryptable 'GetKeyProtectors' @{ KeyProtectorType = 0 }
        $record.wmi_methods.GetKeyProtectors = $protectorResult
        if ($protectorResult.status -eq 'returned' -and $protectorResult.return_code -eq 0) {
            $protectorIds = @($protectorResult.outputs.VolumeKeyProtectorID)
            $protectorItems = @()
            foreach ($protectorId in $protectorIds) {
                $typeResult = Invoke-SafeMethod $Encryptable 'GetKeyProtectorType' @{ VolumeKeyProtectorID = [string]$protectorId }
                $item = @{ protector_id = [string]$protectorId; protector_type_code = $null; protector_type_label = $null; status = 'query_failed'; return_code = $typeResult.return_code; error_category = $typeResult.error_category }
                if ($typeResult.status -eq 'returned' -and $typeResult.return_code -eq 0) {
                    $typeCode = [uint32]$typeResult.outputs.KeyProtectorType
                    $typeLabels = @{ 0 = 'UnknownOrOther'; 1 = 'TPM'; 2 = 'ExternalKey'; 3 = 'NumericalPassword'; 4 = 'TPMAndPIN'; 5 = 'TPMAndStartupKey'; 6 = 'TPMAndPINAndStartupKey'; 7 = 'PublicKey'; 8 = 'Passphrase'; 9 = 'TPMCertificate'; 10 = 'CNGProtector' }
                    $item.protector_type_code = $typeCode
                    if ($typeLabels.ContainsKey([int]$typeCode)) { $item.protector_type_label = $typeLabels[[int]$typeCode] }
                    $item.status = 'available'
                }
                $protectorItems += $item
            }
            $record.key_protectors = @{ status = 'available'; count = $protectorItems.Count; items = $protectorItems; error_category = $null }
        } else {
            $record.key_protectors = @{ status = 'query_failed'; count = $null; items = $null; error_category = $protectorResult.error_category }
        }
    }
    if ($BitLockerCommandRecords.ContainsKey(([string]$Volume.DriveLetter).ToUpperInvariant())) {
        $record.bitlocker_cmdlet = $BitLockerCommandRecords[([string]$Volume.DriveLetter).ToUpperInvariant()]
    }
    if ($BitLockerCommandErrors.ContainsKey(([string]$Volume.DriveLetter).ToUpperInvariant())) {
        $record.errors += @{ field = 'get_bitlocker_volume'; provider = 'Get-BitLockerVolume'; category = $BitLockerCommandErrors[([string]$Volume.DriveLetter).ToUpperInvariant()] }
    }
    return $record
}

$out = @{
    runtime = @{ os_caption = $null; os_version = $null; os_build = $null; operating_system_sku = $null; product_type = $null; os_drive = $null }
    provider_results = @{
        volume_inventory = @{ status = 'failed'; error_category = $null; records_returned = 0 }
        win32_encryptable_volume = @{ status = 'failed'; error_category = $null; records_returned = 0 }
        get_bitlocker_volume = @{ status = 'not_attempted'; error_category = $null; records_returned = 0 }
    }
    volumes = @()
    unmatched_scope = @()
    errors = @()
}
try {
    $os = Get-CimInstance -Namespace 'root\cimv2' -ClassName 'Win32_OperatingSystem' `
        -Property @('Caption', 'Version', 'BuildNumber', 'OperatingSystemSKU', 'ProductType', 'SystemDrive') `
        -ErrorAction Stop
    $out.runtime = @{
        os_caption = $os.Caption
        os_version = $os.Version
        os_build = $os.BuildNumber
        operating_system_sku = $os.OperatingSystemSKU
        product_type = $os.ProductType
        os_drive = $os.SystemDrive
    }
} catch {
    $out.errors += @{ provider = 'Win32_OperatingSystem'; category = (Get-Category $_) }
}
try {
    $allVolumes = @(Get-CimInstance -Namespace 'root\cimv2' -ClassName 'Win32_Volume' `
        -Property $VolumeProperties -ErrorAction Stop)
    $localVolumes = @($allVolumes | Where-Object { $null -ne $_.DriveType -and [int]$_.DriveType -in $LocalDriveTypes })
    $out.provider_results.volume_inventory = @{ status = 'success'; error_category = $null; records_returned = $localVolumes.Count }
} catch {
    $out.provider_results.volume_inventory = @{ status = 'failed'; error_category = (Get-Category $_); records_returned = 0 }
    $out.errors += @{ provider = 'Win32_Volume'; category = $out.provider_results.volume_inventory.error_category }
    $localVolumes = @()
}
try {
    $encryptable = @(Get-CimInstance -Namespace $BitLockerNamespace `
        -ClassName 'Win32_EncryptableVolume' -ErrorAction Stop)
    $out.provider_results.win32_encryptable_volume = @{ status = 'success'; error_category = $null; records_returned = $encryptable.Count }
} catch {
    $out.provider_results.win32_encryptable_volume = @{ status = 'failed'; error_category = (Get-Category $_); records_returned = 0 }
    $out.errors += @{ provider = 'Win32_EncryptableVolume'; category = $out.provider_results.win32_encryptable_volume.error_category }
    $encryptable = @()
}
if ($InputObject.all_volumes) {
    $selected = @($localVolumes | Where-Object {
        -not [string]::IsNullOrWhiteSpace([string]$_.DriveLetter)
    })
    $selectedTokens = @{}
} else {
    $selected = @()
    $selectedTokens = @{}
    foreach ($requested in @($InputObject.volumes)) {
        $wanted = Normalize-Selector ([string]$requested)
        $found = $null
        foreach ($volume in $localVolumes) {
            foreach ($alias in (Get-VolumeAliases $volume)) {
                if ((Normalize-Selector $alias) -ieq $wanted) { $found = $volume; break }
            }
            if ($null -ne $found) { break }
        }
        if ($null -eq $found) { $out.unmatched_scope += $requested }
        elseif (-not ($selected | Where-Object { $_.DeviceID -ieq $found.DeviceID })) {
            $selected += $found
            $selectedTokens[[string]$found.DeviceID] = [string]$requested
        }
    }
}
$bitlockerRecords = @{}
$bitlockerErrors = @{}
try {
    $command = Get-Command -Name 'Get-BitLockerVolume' -CommandType Cmdlet -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        $out.provider_results.get_bitlocker_volume = @{ status = 'unavailable'; error_category = 'unsupported'; records_returned = 0 }
    } else {
        $out.provider_results.get_bitlocker_volume = @{ status = 'success'; error_category = $null; records_returned = 0; module_version = [string]$command.Version }
        foreach ($volume in $selected) {
            if ([string]::IsNullOrWhiteSpace([string]$volume.DriveLetter)) { continue }
            try {
                $bitlocker = @(Get-BitLockerVolume -MountPoint ([string]$volume.DriveLetter) -ErrorAction Stop)
                if ($bitlocker.Count -gt 0) {
                    $b = $bitlocker[0]
                    $safe = @{}
                    foreach ($field in @('MountPoint', 'VolumeType', 'CapacityGB', 'VolumeStatus',
                        'ProtectionStatus', 'LockStatus', 'EncryptionPercentage',
                        'EncryptionMethod', 'MetadataVersion', 'WipePercentage',
                        'AutoUnlockEnabled', 'AutoUnlockKeyStored')) {
                        if ($b.PSObject.Properties.Name -contains $field) { $safe[$field] = $b.$field }
                    }
                    $key = ([string]$volume.DriveLetter).ToUpperInvariant()
                    $bitlockerRecords[$key] = $safe
                    $out.provider_results.get_bitlocker_volume.records_returned++
                } else {
                    $out.provider_results.get_bitlocker_volume.status = 'partial'
                    $bitlockerErrors[([string]$volume.DriveLetter).ToUpperInvariant()] = 'provider_record_missing'
                }
            } catch {
                $out.provider_results.get_bitlocker_volume.status = 'partial'
                $bitlockerErrors[([string]$volume.DriveLetter).ToUpperInvariant()] = (Get-Category $_)
            }
        }
    }
} catch {
    $out.provider_results.get_bitlocker_volume = @{ status = 'failed'; error_category = (Get-Category $_); records_returned = 0 }
}
foreach ($volume in $selected) {
    $enc = $null
    foreach ($candidate in $encryptable) {
        if ($candidate.DeviceID -and $volume.DeviceID -and $candidate.DeviceID -ieq $volume.DeviceID) { $enc = $candidate; break }
        if ($candidate.DriveLetter -and $volume.DriveLetter -and $candidate.DriveLetter -ieq $volume.DriveLetter) { $enc = $candidate; break }
    }
    $token = 'ALL'
    if (-not $InputObject.all_volumes) {
        $token = $selectedTokens[[string]$volume.DeviceID]
    }
    $record = New-VolumeResult $volume $token $enc $out.provider_results.win32_encryptable_volume.status $out.provider_results.win32_encryptable_volume.error_category $bitlockerRecords $bitlockerErrors $out.provider_results.get_bitlocker_volume.status $out.runtime.os_drive
    $out.volumes += $record
}
$out | ConvertTo-Json -Depth 20 -Compress
"""

POWER_SHELL_BOOTSTRAP = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$Payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$InputObject = $Payload.request
Invoke-Expression ([string]$Payload.script)
"""


def _canonical_integrity_report(report):
    # Isolated embedded implementation: collector globals cannot shadow its imports.
    _inline_namespace = {}
    exec('"""Canonical post-save integrity reports; never evidence of acquisition-time hashing."""\nimport hashlib\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\n\ndef _now():\n    return datetime.now(timezone.utc).isoformat()\n\n\ndef _metadata(info):\n    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino)\n\n\ndef _read_hash(path):\n    digest = hashlib.sha256()\n    with path.open(\'rb\') as stream:\n        for chunk in iter(lambda: stream.read(1024 * 1024), b\'\'):\n            digest.update(chunk)\n    return digest.hexdigest()\n\n\ndef canonical_report(source):\n    root = Path(source[\'output_directory\']).resolve()\n    outputs = []\n    for original in source.get(\'outputs\', []):\n        entry = dict.fromkeys((\'path\', \'size_bytes\', \'sha256\', \'verification_sha256\',\n                              \'last_modified_utc\', \'hash_timestamp_utc\',\n                              \'verification_timestamp_utc\', \'verification_status\', \'error\'))\n        entry[\'path\'] = original[\'path\']\n        entry[\'verification_status\'] = \'failed\'\n        try:\n            path = (root / original[\'path\']).resolve()\n            path.relative_to(root)\n            before = path.stat()\n            metadata = _metadata(before)\n            entry[\'size_bytes\'] = before.st_size\n            entry[\'last_modified_utc\'] = datetime.fromtimestamp(before.st_mtime, timezone.utc).isoformat()\n            entry[\'sha256\'] = _read_hash(path)\n            entry[\'hash_timestamp_utc\'] = _now()\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during first read\')\n            entry[\'verification_sha256\'] = _read_hash(path)\n            entry[\'verification_timestamp_utc\'] = _now()\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during independent verification read\')\n            if entry[\'sha256\'] != entry[\'verification_sha256\']:\n                raise RuntimeError(\'Saved-file SHA-256 mismatch between independent reads\')\n            entry[\'verification_status\'] = \'verified\'\n        except (OSError, ValueError, RuntimeError) as exc:\n            entry[\'error\'] = str(exc)\n        outputs.append(entry)\n    failed = any(item[\'verification_status\'] == \'failed\' for item in outputs)\n    return {\n        \'schema_version\': 1,\n        \'artifact_id\': source.get(\'artifact_id\'),\n        \'artifact_name\': source.get(\'artifact_name\') or root.name.removesuffix(\'_Output\'),\n        \'collector\': source.get(\'collector\', \'collector.py\'),\n        \'hash_algorithm\': \'SHA-256\',\n        \'verification_status\': \'failed\' if failed else \'verified\' if outputs else \'not_run\',\n        \'verification_method\': \'Two independent reads of saved output files; SHA-256 comparison and size, mtime, ctime, device and file identity stability checks. Not acquisition-time hashing.\',\n        \'collection_started_at_utc\': source.get(\'collection_started_at_utc\'),\n        \'collection_ended_at_utc\': source.get(\'collection_ended_at_utc\'),\n        \'collection_status\': \'partial\' if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_status\'),\n        \'collection_exit_code\': 1 if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_exit_code\'),\n        \'output_directory\': str(root),\n        \'outputs\': sorted(outputs, key=lambda item: item[\'path\'].casefold()),\n        \'manifest\': source.get(\'consolidated_reports\', source.get(\'manifest\', {})),\n        \'error\': source.get(\'error\'),\n        \'errors\': source.get(\'errors\', []),\n        \'generated_at_utc\': _now(),\n        \'generated_at_local\': datetime.now().astimezone().isoformat(),\n    }\n', _inline_namespace)
    report.setdefault('artifact_name', _inline_namespace['Path'](__file__).resolve().parent.name.split(' - ', 1)[1])
    canonical = _inline_namespace['canonical_report'](report)
    manifest = report.get('consolidated_reports', report.get('manifest', {}))
    if manifest == {}:
        canonical.pop('manifest', None)
    else:
        canonical['manifest'] = manifest
    return canonical


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _collection_time_metadata(started_at_utc: str, ended_at_utc: str) -> dict[str, Any]:
    started = datetime.fromisoformat(started_at_utc.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )
    observed_end = datetime.fromisoformat(ended_at_utc.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )
    clock_adjusted = observed_end < started
    ended = max(started, observed_end)
    timezone_id = None
    timezone_id_error = None
    timezone_id_source = (
        r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation\TimeZoneKeyName"
    )
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
        ) as key:
            timezone_id = winreg.QueryValueEx(key, "TimeZoneKeyName")[0]
        if not isinstance(timezone_id, str) or not timezone_id.strip():
            timezone_id = None
            timezone_id_error = "The Windows TimeZoneKeyName value was empty or malformed."
    except (ImportError, OSError) as exc:
        timezone_id_error = f"{type(exc).__name__}: {exc}"
    return {
        "collection_started_at_utc": started.isoformat(timespec="microseconds").replace(
            "+00:00", "Z"
        ),
        "collection_ended_at_utc": ended.isoformat(timespec="microseconds").replace(
            "+00:00", "Z"
        ),
        "collection_started_at_local": started.astimezone().isoformat(
            timespec="microseconds"
        ),
        "collection_ended_at_local": ended.astimezone().isoformat(
            timespec="microseconds"
        ),
        "collection_time_zone_id": timezone_id,
        "collection_time_zone_id_source": timezone_id_source,
        "collection_time_zone_id_error": timezone_id_error,
        "collection_clock_adjusted": clock_adjusted,
    }


def _normalize_return_code(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value) & 0xFFFFFFFF
    except (TypeError, ValueError, OverflowError):
        return None


def _field(value: Any, provider: str, status: str, label: str | None = None,
           return_code: int | None = None,
           field_name: str | None = None) -> dict[str, Any]:
    return {
        "field": field_name,
        "value": value,
        "label": label,
        "provider": provider,
        "status": status,
        "return_code": return_code,
    }


def _method_field(
    methods: dict[str, Any], method: str, output_name: str,
    field_name: str, label_group: str | None = None,
) -> dict[str, Any]:
    result = methods.get(method)
    if not isinstance(result, dict):
        return _field(
            None, "Win32_EncryptableVolume", "unavailable",
            field_name=field_name,
        )
    code = _normalize_return_code(result.get("return_code"))
    if result.get("status") != "returned":
        status = result.get("error_category") or "provider_failure"
        return _field(
            None, "Win32_EncryptableVolume", status,
            return_code=code, field_name=field_name,
        )
    if code == NOT_ACTIVATED:
        return _field(
            None, "Win32_EncryptableVolume", "not_applicable",
            return_code=code, field_name=field_name,
        )
    if code != 0:
        if code in ACCESS_DENIED_CODES:
            status = "access_denied"
        elif code in UNSUPPORTED_CODES:
            status = "unsupported"
        else:
            status = "provider_failure"
        return _field(
            None, "Win32_EncryptableVolume", status,
            return_code=code, field_name=field_name,
        )
    outputs = result.get("outputs")
    if not isinstance(outputs, dict) or output_name not in outputs:
        return _field(
            None, "Win32_EncryptableVolume", "unavailable",
            return_code=code, field_name=field_name,
        )
    value = outputs[output_name]
    label = None
    if label_group and value is not None:
        try:
            label = ENUM_LABELS[label_group].get(int(value), f"UNKNOWN_{value}")
        except (KeyError, TypeError, ValueError, OverflowError):
            label = f"UNKNOWN_{value}"
    return _field(
        value, "Win32_EncryptableVolume", "available", label, code,
        field_name,
    )


def _normalize_wmi_volume(record: dict[str, Any]) -> dict[str, Any]:
    methods = record.get("wmi_methods")
    if not isinstance(methods, dict):
        methods = {}
    normalized = {
        "conversion_status": _method_field(
            methods, "GetConversionStatus", "ConversionStatus",
            "conversion_status", "conversion_status",
        ),
        "encryption_percentage": _method_field(
            methods, "GetConversionStatus", "EncryptionPercentage",
            "encryption_percentage",
        ),
        "encryption_flags": _method_field(
            methods, "GetConversionStatus", "EncryptionFlags", "encryption_flags"
        ),
        "wiping_status": _method_field(
            methods, "GetConversionStatus", "WipingStatus", "wiping_status",
            "wiping_status",
        ),
        "wiping_percentage": _method_field(
            methods, "GetConversionStatus", "WipingPercentage", "wiping_percentage"
        ),
        "protection_status": _method_field(
            methods, "GetProtectionStatus", "ProtectionStatus",
            "protection_status", "protection_status",
        ),
        "lock_status": _method_field(
            methods, "GetLockStatus", "LockStatus", "lock_status", "lock_status"
        ),
        "encryption_method": _method_field(
            methods, "GetEncryptionMethod", "EncryptionMethod",
            "encryption_method", "encryption_method",
        ),
        "self_encryption_drive_method": _method_field(
            methods, "GetEncryptionMethod", "SelfEncryptionDriveEncryptionMethod",
            "self_encryption_drive_method",
        ),
        "metadata_version": _method_field(
            methods, "GetVersion", "Version", "metadata_version",
            "metadata_version",
        ),
        "auto_unlock_enabled": _method_field(
            methods, "IsAutoUnlockEnabled", "IsAutoUnlockEnabled",
            "auto_unlock_enabled",
        ),
        "auto_unlock_key_stored": _method_field(
            methods, "IsAutoUnlockKeyStored", "IsAutoUnlockKeyStored",
            "auto_unlock_key_stored",
        ),
        "auto_unlock_protector_id": _method_field(
            methods, "IsAutoUnlockEnabled", "VolumeKeyProtectorID",
            "auto_unlock_protector_id",
        ),
    }
    protector_result = methods.get("GetKeyProtectors")
    protectors = record.get("key_protectors")
    if not isinstance(protectors, dict):
        protectors = {}
    key_protectors = {
        "status": protectors.get("status", "unavailable"),
        "count": protectors.get("count"),
        "items": None,
        "provider": "Win32_EncryptableVolume.GetKeyProtectors/GetKeyProtectorType",
        "return_code": _normalize_return_code(
            protector_result.get("return_code")
            if isinstance(protector_result, dict)
            else None
        ),
        "error_category": protectors.get("error_category"),
    }
    if key_protectors["return_code"] == NOT_ACTIVATED:
        key_protectors.update(
            {"status": "not_applicable", "count": None, "items": None}
        )
    elif key_protectors["status"] == "available":
        safe_items = []
        raw_items = protectors.get("items")
        if isinstance(raw_items, list):
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                safe_items.append(
                    {
                        key: item.get(key)
                        for key in (
                            "protector_id", "protector_type_code",
                            "protector_type_label", "status", "return_code",
                            "error_category",
                        )
                    }
                )
        key_protectors["items"] = safe_items
    conversion_code = normalized["conversion_status"]["return_code"]
    decisive_not_activated = conversion_code == NOT_ACTIVATED
    if decisive_not_activated:
        volume_status = "not_managed_by_bitlocker"
    elif record.get("volume_status") == "provider_record_missing":
        volume_status = "provider_record_missing"
    elif normalized["conversion_status"]["status"] == "available":
        volume_status = "metadata_collected"
    elif record.get("providers", {}).get("win32_encryptable_volume") == "failed":
        volume_status = (
            "inaccessible"
            if record.get("volume_status") == "inaccessible"
            else "provider_unsupported"
        )
    elif any(field["status"] == "volume_disappeared" for field in normalized.values()):
        volume_status = "volume_disappeared"
    elif any(
        field["status"] == "access_denied" for field in normalized.values()
    ):
        volume_status = "inaccessible"
    elif any(field["status"] == "unsupported" for field in normalized.values()):
        volume_status = "provider_unsupported"
    else:
        volume_status = "query_failed"
    errors = record.get("errors")
    if not isinstance(errors, list):
        errors = []
    else:
        errors = [
            {
                key: error.get(key)
                for key in ("field", "provider", "category", "return_code")
                if key in error
            }
            for error in errors
            if isinstance(error, dict)
        ]
    for field_name, value in normalized.items():
        if value["status"] not in {"available", "not_applicable"}:
            errors.append(
                {
                    "field": field_name,
                    "provider": value["provider"],
                    "category": value["status"],
                    "return_code": value["return_code"],
                }
            )
    if key_protectors["status"] not in {"available", "not_applicable"}:
        errors.append(
            {
                "field": "key_protectors",
                "provider": key_protectors["provider"],
                "category": key_protectors["error_category"] or "query_failed",
                "return_code": key_protectors["return_code"],
            }
        )
    safe_identity = record.get("identity")
    if not isinstance(safe_identity, dict):
        safe_identity = {}
    return {
        "scope_token": record.get("scope_token"),
        "observation_time_utc": record.get("observation_time_utc"),
        "identity": {
            key: safe_identity.get(key)
            for key in (
                "drive_letter", "mount_point", "volume_guid",
                "persistent_volume_id", "file_system",
                "capacity_bytes", "drive_type_code", "drive_type_label",
                "volume_type", "boot_volume", "system_volume",
            )
        },
        "volume_status": volume_status,
        "providers": _safe_volume_providers(record.get("providers")),
        "status": normalized,
        "key_protectors": key_protectors,
        "bitlocker_cmdlet": _safe_cmdlet_fields(record.get("bitlocker_cmdlet")),
        "errors": errors,
    }


def _safe_cmdlet_fields(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    allowed = (
        "MountPoint", "VolumeType", "CapacityGB", "VolumeStatus",
        "ProtectionStatus", "LockStatus", "EncryptionPercentage",
        "EncryptionMethod", "MetadataVersion", "WipePercentage",
        "AutoUnlockEnabled", "AutoUnlockKeyStored",
    )
    return {key: value[key] for key in allowed if key in value}


def _safe_provider_results(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    allowed = ("status", "error_category", "records_returned", "module_version")
    return {
        name: {key: result[key] for key in allowed if key in result}
        for name, result in value.items()
        if isinstance(result, dict)
    }


def _safe_volume_providers(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    allowed = (
        "volume_inventory", "win32_encryptable_volume",
        "get_bitlocker_volume",
    )
    return {
        key: value.get(key)
        for key in allowed
        if isinstance(value.get(key), str)
    }


def _safe_runtime(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    allowed = (
        "os_caption", "os_version", "os_build", "operating_system_sku",
        "product_type", "os_drive",
    )
    return {key: value.get(key) for key in allowed}


def _provider_error_category(stderr: str) -> str:
    folded = stderr.casefold()
    if "access is denied" in folded or "unauthorized" in folded:
        return "access_denied"
    if "not recognized" in folded or "not found" in folded:
        return "unsupported"
    return "provider_failure"


def run_powershell(
    request: dict[str, Any],
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    runner: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    """Invoke a fixed UTF-8 PowerShell program; request data is supplied on stdin."""
    encoded_bootstrap = base64.b64encode(
        POWER_SHELL_BOOTSTRAP.encode("utf-16le")
    ).decode("ascii")
    stdin_payload = json.dumps(
        {"script": POWER_SHELL_SCRIPT, "request": request},
        ensure_ascii=True,
    )
    executable = os.environ.get("WINDIR", r"C:\Windows") + r"\System32\WindowsPowerShell\v1.0\powershell.exe"
    try:
        completed = runner(
            [
                executable,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                encoded_bootstrap,
            ],
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "provider_failure": {
                "category": "timeout",
                "message": f"PowerShell provider timed out after {timeout_seconds} seconds.",
            }
        }
    except OSError as exc:
        return {
            "provider_failure": {
                "category": "provider_unavailable",
                "exception_type": type(exc).__name__,
            }
        }
    if completed.returncode != 0:
        return {
            "provider_failure": {
                "category": _provider_error_category(completed.stderr or ""),
                "exit_code": completed.returncode,
            }
        }
    try:
        parsed = json.loads(completed.stdout)
    except (json.JSONDecodeError, TypeError):
        return {
            "provider_failure": {
                "category": "malformed_json",
                "message": "PowerShell provider output was not valid JSON.",
            }
        }
    if not isinstance(parsed, dict):
        return {
            "provider_failure": {
                "category": "malformed_json",
                "message": "PowerShell provider output was not a JSON object.",
            }
        }
    return parsed


def collect_bitlocker(
    volumes: list[str] | None = None,
    all_volumes: bool = False,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    provider: Callable[[dict[str, Any], int], dict[str, Any]] = run_powershell,
) -> dict[str, Any]:
    """Collect non-secret BitLocker metadata for explicitly selected local volumes."""
    started = utc_now()
    scope = {
        "mode": "all_local_volumes" if all_volumes else "explicit",
        "requested_volumes": [] if all_volumes else list(volumes or []),
    }
    if all_volumes == bool(volumes):
        timestamps = _collection_time_metadata(started, utc_now())
        return {
            "artifact_id": ARTIFACT_ID,
            **timestamps,
            "selected_volume_scope": scope,
            "status": "failed",
            "runtime": {},
            "providers": {},
            "volumes": [],
            "unmatched_scope": [],
            "counts": {"selected": 0, "metadata_collected": 0},
            "errors": [{"category": "invalid_scope"}],
            "limitations": _limitations(),
        }
    raw = provider(
        {"all_volumes": all_volumes, "volumes": list(volumes or [])},
        timeout_seconds,
    )
    errors: list[dict[str, Any]] = []
    raw_volumes = raw.get("volumes", [])
    if not isinstance(raw_volumes, list):
        raw_volumes = []
        errors.append({"category": "malformed_provider_record"})
    volume_records = [
        _normalize_wmi_volume(item)
        for item in raw_volumes
        if isinstance(item, dict)
    ]
    if len(volume_records) != len(raw_volumes):
        errors.append({"category": "malformed_provider_record"})
    unmatched = raw.get("unmatched_scope", [])
    if not isinstance(unmatched, list):
        unmatched = []
        errors.append({"category": "malformed_provider_record"})
    provider_failure = raw.get("provider_failure")
    provider_results = _safe_provider_results(raw.get("provider_results"))
    if provider_failure:
        failure = provider_failure if isinstance(provider_failure, dict) else {}
        errors.append(
            {
                "provider": "PowerShell",
                "category": failure.get("category", "provider_failure"),
                "message": "PowerShell returned no usable safe structured result.",
            }
        )
        provider_results = {
            "volume_inventory": {"status": "failed", "error_category": failure.get("category")},
            "win32_encryptable_volume": {"status": "not_attempted", "error_category": None},
            "get_bitlocker_volume": {"status": "not_attempted", "error_category": None},
        }
    for token in unmatched:
        errors.append(
            {
                "field": "selected_volume",
                "category": "volume_not_present",
                "scope_token": token,
            }
        )
    raw_errors = raw.get("errors", [])
    if isinstance(raw_errors, list):
        for error in raw_errors:
            if isinstance(error, dict):
                errors.append(
                    {
                        key: error.get(key)
                        for key in ("provider", "category")
                        if key in error
                    }
                )
    for provider_name, result in provider_results.items():
        if not isinstance(result, dict):
            continue
        if result.get("status") in {"failed", "partial"}:
            errors.append(
                {
                    "provider": provider_name,
                    "category": result.get("error_category")
                    or "incomplete_provider",
                }
            )
    required_failed = any(
        provider_results.get(name, {}).get("status") == "failed"
        for name in ("volume_inventory", "win32_encryptable_volume")
    )
    partial = bool(errors) or bool(unmatched) or any(
        item.get("volume_status") not in {
            "metadata_collected", "not_managed_by_bitlocker"
        }
        or bool(item.get("errors"))
        for item in volume_records
    ) or any(
        result.get("status") == "partial"
        for result in provider_results.values()
        if isinstance(result, dict)
    )
    if required_failed and not volume_records:
        status = "failed"
    elif partial:
        status = "partial"
    else:
        status = "success"
    counts = {
        "selected": len(volume_records),
        "metadata_collected": sum(
            item["volume_status"] == "metadata_collected"
            for item in volume_records
        ),
        "not_managed_by_bitlocker": sum(
            item["volume_status"] == "not_managed_by_bitlocker"
            for item in volume_records
        ),
        "provider_record_missing": sum(
            item["volume_status"] == "provider_record_missing"
            for item in volume_records
        ),
        "inaccessible": sum(
            item["volume_status"] == "inaccessible"
            for item in volume_records
        ),
        "query_failed": sum(
            item["volume_status"] == "query_failed"
            for item in volume_records
        ),
        "volume_disappeared": sum(
            item["volume_status"] == "volume_disappeared"
            for item in volume_records
        ),
        "volume_not_present": len(unmatched),
        "volumes_with_errors": sum(bool(item["errors"]) for item in volume_records),
        "protectors_reported": sum(
            item["key_protectors"]["count"] or 0 for item in volume_records
        ),
    }
    timestamps = _collection_time_metadata(started, utc_now())
    return {
        "artifact_id": ARTIFACT_ID,
        **timestamps,
        "selected_volume_scope": scope,
        "status": status,
        "runtime": _safe_runtime(raw.get("runtime")),
        "providers": provider_results,
        "volumes": volume_records,
        "unmatched_scope": unmatched,
        "counts": counts,
        "errors": errors,
        "limitations": _limitations(),
    }


def _limitations() -> list[str]:
    return [
        "Collection is a live observation; BitLocker state may change during the run.",
        "A missing Win32_EncryptableVolume record is not proof that a volume is unencrypted.",
        "Encryption percentage is rounded status and does not prove every physical sector is encrypted or plaintext unrecoverable.",
        "Conversion status, protection status, lock status, percentage, and auto-unlock are separate observations.",
        "No secret-bearing key-protector object, recovery password, external key, PIN, password, raw key, key package, or recovery file is collected.",
        "No BitLocker state-changing method is invoked; provider errors may limit visibility.",
    ]


def write_json(path: str | Path, document: dict[str, Any], overwrite: bool = False) -> Path:
    destination = Path(path).expanduser().resolve()
    if destination.is_dir():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        destination = destination / f"BitLocker-{stamp}.json"
    if not destination.parent.is_dir():
        raise FileNotFoundError(f"Output directory does not exist: {destination.parent}")
    payload = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if not overwrite:
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception as write_error:
            try:
                destination.unlink()
            except FileNotFoundError:
                pass
            except OSError as cleanup_error:
                raise OSError(
                    f"JSON writing failed ({write_error}) and the incomplete file "
                    f"could not be removed ({cleanup_error})."
                ) from write_error
            raise
        return destination
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return destination


def _volume_result_document(
    document: dict[str, Any], volume: dict[str, Any]
) -> dict[str, Any]:
    counts = {
        key: 0 for key in document.get("counts", {})
    }
    counts["selected"] = 1
    volume_status = volume.get("volume_status")
    if volume_status in counts:
        counts[volume_status] = 1
    counts["volumes_with_errors"] = int(bool(volume.get("errors")))
    protector_count = volume.get("key_protectors", {}).get("count")
    counts["protectors_reported"] = protector_count or 0
    counts["volume_not_present"] = document.get("counts", {}).get(
        "volume_not_present", 0
    )
    return {
        **{
            key: value
            for key, value in document.items()
            if key not in {"volumes", "counts", "errors", "unmatched_scope"}
        },
        "volumes": [volume],
        "unmatched_scope": document.get("unmatched_scope", []),
        "counts": counts,
        "errors": [
            *document.get("errors", []),
            *volume.get("errors", []),
        ],
    }


def _volume_output_name(volume: dict[str, Any], index: int, stamp: str) -> str:
    identity = volume.get("identity")
    if not isinstance(identity, dict):
        identity = {}
    identifier = identity.get("drive_letter") or identity.get("volume_guid")
    if not identifier:
        identifier = identity.get("mount_point") or f"Volume-{index:02d}"
    safe_identifier = re.sub(r"[^A-Za-z0-9-]+", "-", str(identifier)).strip("-")
    safe_identifier = safe_identifier[:80] or f"Volume-{index:02d}"
    return f"BitLocker-{safe_identifier}-{index:02d}-{stamp}.json"


def write_volume_results(
    directory: str | Path,
    document: dict[str, Any],
    overwrite: bool = False,
) -> list[Path]:
    """Write a separate safe JSON result for every selected volume."""
    destination = Path(directory).expanduser().resolve()
    if not destination.is_dir():
        raise NotADirectoryError(f"Output location must be an existing folder: {destination}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    volumes = document.get("volumes")
    if not isinstance(volumes, list) or not volumes:
        target = destination / f"BitLocker-collection-{stamp}.json"
        return [write_json(target, document, overwrite=overwrite)]

    targets = [
        destination / _volume_output_name(volume, index, stamp)
        for index, volume in enumerate(volumes, start=1)
    ]
    if len(set(targets)) != len(targets):
        raise ValueError("Volume identities generated duplicate output file names.")
    if not overwrite:
        existing = [target for target in targets if target.exists()]
        if existing:
            raise FileExistsError(
                "Output file already exists; use --overwrite to replace it: "
                + ", ".join(str(path) for path in existing)
            )
    return [
        write_json(
            target,
            _volume_result_document(document, volume),
            overwrite=overwrite,
        )
        for target, volume in zip(targets, volumes)
    ]


def _split_volume_arguments(values: list[str] | None) -> list[str]:
    return [part.strip() for value in values or [] for part in value.split(",") if part.strip()]


def _selection_from_args(
    volume_arguments: list[str] | None,
) -> tuple[list[str] | None, bool]:
    if volume_arguments:
        return _split_volume_arguments(volume_arguments), False
    return None, True


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only BitLocker status and non-secret volume metadata."
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--volume", action="append",
        help="Local drive letter, mount point, or volume GUID; repeat or comma-separate.",
    )
    scope.add_argument(
        "--all-volumes", action="store_true",
        help="Explicitly include all discoverable local volumes (the default).",
    )
    parser.add_argument("--output", help="Existing output folder for per-volume JSON files.")
    parser.add_argument("--overwrite", action="store_true", help="Explicitly permit replacing existing output files.")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="PowerShell timeout in seconds (default: 90).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    try:
        args = parser.parse_args(raw_args)
        if args.timeout <= 0:
            print("--timeout must be greater than zero.", file=sys.stderr)
            return EXIT_FAILURE
        selected, all_volumes = _selection_from_args(args.volume)
        if not all_volumes and not selected:
            print("Select at least one local volume or enter ALL.", file=sys.stderr)
            return EXIT_FAILURE
        output_value = args.output
        if not output_value and sys.stdin.isatty():
            entered = input("Enter the folder where per-volume JSON results should be saved (press Enter for A25): ").strip()
            output_value = entered or None
        document = collect_bitlocker(
            volumes=selected,
            all_volumes=all_volumes,
            timeout_seconds=args.timeout,
        )
        destination = output_value or Path(__file__).resolve().parent
        written = write_volume_results(
            destination, document, overwrite=args.overwrite
        )
    except KeyboardInterrupt:
        print("A25 collection cancelled.", file=sys.stderr)
        return EXIT_FAILURE
    except FileExistsError as exc:
        print(f"Output already exists; use --overwrite to replace it: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"A25 collection/output failure: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    except Exception as exc:
        print(f"A25 unexpected failure ({type(exc).__name__}).", file=sys.stderr)
        return EXIT_FAILURE
    print(f"A25 {document['status']}: wrote {len(written)} result file(s):")
    for output_path in written:
        print(output_path)
    return {
        "success": EXIT_SUCCESS,
        "partial": EXIT_PARTIAL,
        "failed": EXIT_FAILURE,
    }[document["status"]]


def _run_with_integrity_manifest(main):
    import builtins
    import datetime as _integrity_datetime
    import hashlib as _integrity_hashlib
    import json as _integrity_json
    import os as _integrity_os
    import secrets as _integrity_secrets
    import sys as _integrity_sys
    from pathlib import Path as _IntegrityPath

    arguments = _integrity_sys.argv[1:]
    if any(argument in {"-h", "--help"} for argument in arguments):
        return main()

    launcher_output_response = None
    launcher_output_directory = None
    collector_directory = _IntegrityPath(_integrity_sys.argv[0]).resolve().parent
    artifact_id = collector_directory.name.split(" ", 1)[0]
    artifact_display_name = collector_directory.name.split(" - ", 1)[1]
    default_output_directory = collector_directory / f"{artifact_display_name}_Output"
    output_option_by_id = {
        "A01": "--output-dir", "A02": "--output", "A03": "--output",
        "A04": "--output", "A05": "--output", "A06": "--output",
        "A17": "--output-dir", "A18": "--output-dir", "A23": "--output",
        "A25": "--output", "A30": "--output", "A31": "--output",
        "A40": "--output", "A41": "--output", "A42": "--output",
        "A46": "--output", "A47": "--output", "A48": "--output",
        "A51": "--output-dir", "A52": "--output-dir",
        "A59": "--output-dir", "A66": "--output-dir",
        "A68": "--output-dir", "X14": "--output-dir",
        "X15": "--output-dir", "X16": "--output-dir",
        "X18": "--output-dir", "X20": "--output-dir",
        "X22": "--output-dir", "X23": "--output-dir",
        "X26": "--output-dir", "X29": "--output-dir",
        "X32": "--output-dir",
    }
    has_output = any(
        argument.partition("=")[0] in {
            "-o", "--out", "--output", "--output-dir", "--output-directory"
        }
        for argument in arguments
    )
    if not has_output:
        output_option = output_option_by_id.get(artifact_id)
        if output_option is None:
            raise RuntimeError(f"No launcher output option is configured for {artifact_id}.")
        selected_folder = ""
        if _integrity_os.environ.get("CUSTOS_LAUNCHER_OUTPUT_PROMPT") == "1":
            selected_folder = input(
                f"Enter a custom output folder, or press Enter for the default [{default_output_directory}]: "
            ).strip().strip("\"'")
        output_directory = _IntegrityPath(
            _integrity_os.path.expandvars(
                _integrity_os.path.expanduser(selected_folder)
            )
        ) if selected_folder else default_output_directory
        output_directory = output_directory.resolve()
        output_directory.mkdir(parents=True, exist_ok=True)
        launcher_output_directory = output_directory
        if artifact_id in {
            "A01", "A17", "A18", "A23", "A25", "A30", "A31",
            "A40", "A41", "A42", "A46", "A47", "A48", "A51",
            "A52", "A59", "A66", "A68",
        }:
            launcher_output_response = str(output_directory)
        else:
            arguments.extend((output_option, str(output_directory)))
            _integrity_sys.argv[:] = [_integrity_sys.argv[0], *arguments]

    def utc_now():
        return _integrity_datetime.datetime.now(
            _integrity_datetime.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")

    def snapshot(directory):
        if not directory.is_dir():
            return {}
        result = {}
        skipped = {".git", ".venv", "venv", "__pycache__", "output & validation"}
        def raise_walk_error(error):
            raise error
        for current, folders, filenames in _integrity_os.walk(
            directory, onerror=raise_walk_error
        ):
            folders[:] = [name for name in folders if name.casefold() not in skipped]
            for filename in filenames:
                path = _IntegrityPath(current) / filename
                if path.is_symlink():
                    continue
                info = path.stat()
                result[path] = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        return result

    collector_directory = _IntegrityPath(_integrity_sys.argv[0]).resolve().parent
    output_options = {
        "-o": False, "--out": False, "--output": False,
        "--output-dir": True, "--output-directory": True,
        "--destination": True, "--dest": True,
    }
    selected = None
    for index, argument in enumerate(arguments):
        option, separator, value = argument.partition("=")
        if option in output_options:
            if separator:
                selected = (value, output_options[option])
            elif index + 1 < len(arguments) and not arguments[index + 1].startswith("-"):
                selected = (arguments[index + 1], output_options[option])
    if selected is None:
        configured = next((
            value for name, value in _integrity_os.environ.items()
            if name.startswith("CUSTOS_") and "OUTPUT" in name and value.strip()
        ), None)
        if configured:
            selected = (configured, False)
    if selected is None or not selected[0].strip():
        output_root = default_output_directory
    else:
        value, is_directory = selected
        output_root = _IntegrityPath(
            _integrity_os.path.expandvars(
                _integrity_os.path.expanduser(value.strip().strip("\"'"))
            )
        )
        if not output_root.is_absolute():
            output_root = _IntegrityPath.cwd() / output_root
        if not is_directory and output_root.suffix and not output_root.is_dir():
            output_root = output_root.parent
        output_root = output_root.resolve()

    if launcher_output_directory is not None:
        output_root = launcher_output_directory

    before = snapshot(output_root)
    started_at = utc_now()
    original_input = builtins.input

    def tracked_input(prompt=""):
        nonlocal output_root, before, launcher_output_response
        is_output_prompt = any(
            word in prompt.casefold() for word in ("output", "destination", "save")
        )
        if is_output_prompt and launcher_output_response is not None:
            response = launcher_output_response
            launcher_output_response = None
        elif is_output_prompt and not _integrity_sys.stdin.isatty():
            response = str(default_output_directory)
        else:
            response = original_input(prompt)
            if is_output_prompt and not response.strip():
                response = str(default_output_directory)
        if is_output_prompt:
            value = response.strip().strip("\"'")
            if value:
                output_root = _IntegrityPath(
                    _integrity_os.path.expandvars(
                        _integrity_os.path.expanduser(value)
                    )
                )
                if not output_root.is_absolute():
                    output_root = _IntegrityPath.cwd() / output_root
                output_root = output_root.resolve()
                before = snapshot(output_root)
        return response

    result = 0
    failure = None
    builtins.input = tracked_input
    try:
        result = main()
    except BaseException as error:
        failure = error
        result = error.code if isinstance(error, SystemExit) and isinstance(error.code, int) else 1
    finally:
        builtins.input = original_input

    ended_at = utc_now()
    artifact_id = collector_directory.name.split(" ", 1)[0]
    artifact_display_name = collector_directory.name.split(" - ", 1)[1]
    run_timestamp = _integrity_datetime.datetime.now(
        _integrity_datetime.timezone.utc
    ).strftime("%Y%m%dT%H%M%S.%fZ")
    manifest_path = output_root / f"{artifact_display_name}_Hash & Timestamp Report.json"
    outputs = []
    verification_errors = 0
    for path, metadata in snapshot(output_root).items():
        if path == manifest_path or before.get(path) == metadata:
            continue
        try:
            info = path.stat()
            current = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            if current != metadata:
                raise RuntimeError(f"Output changed before SHA-256 calculation: {path}")
            digest = _integrity_hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            info = path.stat()
            if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != current:
                raise RuntimeError(f"Output changed during SHA-256 calculation: {path}")
        except (OSError, RuntimeError) as error:
            verification_errors += 1
            print(f"SHA-256 verification failed for {path}: {error}", file=_integrity_sys.stderr)
            outputs.append({
                "path": path.relative_to(output_root).as_posix(),
                "size_bytes": metadata[0],
                "sha256": None,
                "verification_status": "failed",
                "error": str(error),
            })
            continue
        outputs.append({
            "path": path.relative_to(output_root).as_posix(),
            "size_bytes": metadata[0],
            "sha256": digest.hexdigest(),
            "verification_status": "verified",
        })
    outputs.sort(key=lambda item: item["path"].casefold())
    verification_status = "failed" if verification_errors else "verified" if outputs else "not_run"
    if verification_errors and result == 0:
        result = 1
    report = {
        "artifact_id": artifact_id,
        "collector": _IntegrityPath(_integrity_sys.argv[0]).name,
        "hash_algorithm": "SHA-256",
        "verification_status": verification_status,
        "verification_method": "File size, modification time, and creation time remained unchanged during SHA-256 calculation.",
        "collection_started_at_utc": started_at,
        "collection_ended_at_utc": ended_at,
        "collection_status": "partial" if result == 1 else "completed" if result == 0 else "failed",
        "collection_exit_code": result,
        "output_directory": str(output_root),
        "outputs": outputs,
    }
    if failure is not None and not isinstance(failure, SystemExit):
        report["error"] = {"type": type(failure).__name__, "message": str(failure)}

    if not output_root.is_dir() and result != 0:
        output_root = default_output_directory
        output_root.mkdir(parents=True, exist_ok=True)
        manifest_path = output_root / manifest_path.name
        report["output_directory"] = str(output_root)
        report["outputs"] = []
    else:
        output_root.mkdir(parents=True, exist_ok=True)
    temporary_path = manifest_path.with_name(
        f".{manifest_path.name}.{_integrity_secrets.token_hex(4)}.tmp"
    )
    report = _canonical_integrity_report(report)
    result = report["collection_exit_code"]
    try:
        with temporary_path.open("x", encoding="utf-8", newline="\n") as stream:
            _integrity_json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            _integrity_os.fsync(stream.fileno())
        _integrity_os.replace(temporary_path, manifest_path)
    finally:
        temporary_path.unlink(missing_ok=True)
    if failure is not None:
        raise failure.with_traceback(failure.__traceback__)
    return result


if __name__ == "__main__":
    raise SystemExit(_run_with_integrity_manifest(main))
