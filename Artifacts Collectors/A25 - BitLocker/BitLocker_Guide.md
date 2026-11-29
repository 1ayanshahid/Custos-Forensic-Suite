# A25 — BitLocker status and configuration collector

A25 performs a read-only, point-in-time inventory of all discoverable local
volumes by default and writes one result JSON file per volume.
BitLocker encrypts volume contents at rest and can use protectors to control
access to the volume encryption key. The collector records status and
non-secret protector metadata; it never asks for unlock material.

## What A25 reads and excludes

The primary status and protector provider is Microsoft's
`Win32_EncryptableVolume` WMI/CIM class in
`root\CIMV2\Security\MicrosoftVolumeEncryption`. A fixed PowerShell program
queries `Win32_Volume` to discover local volumes, including volumes without
drive letters. When the BitLocker PowerShell module is available, A25 queries
only the explicitly selected lettered volumes and records a strict allowlist
of non-secret `Get-BitLockerVolume` fields. The complete cmdlet object is
never serialized and its `KeyProtector` property is never accessed.

The only BitLocker WMI methods invoked are:

- `GetConversionStatus`
- `GetProtectionStatus`
- `GetLockStatus`
- `GetEncryptionMethod`
- `GetVersion`
- `IsAutoUnlockEnabled`
- `IsAutoUnlockKeyStored`
- `GetKeyProtectors` (IDs only, with `KeyProtectorType = 0`)
- `GetKeyProtectorType` (numeric type only, called once per returned ID)

`GetKeyProtectors` returns protector IDs, not their associated secrets.
Protector IDs and documented numeric protector-type codes are retained.
Methods that retrieve numerical passwords, external-key contents, key
packages, or other unlocking material are not invoked. A25 does not invoke
any enable, disable, protect, encrypt, decrypt, pause, resume, lock, unlock,
or configuration-changing operation. `manage-bde -status` is documented as
a manual comparison reference and is not run by the collector.

## Providers and requirements

- Windows PowerShell (`powershell.exe`), CIM, `Win32_Volume`, and the
  `Win32_EncryptableVolume` provider.
- Existing project interpreter:
  `E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe`
- Python standard library only; no pip packages are required.
- The BitLocker PowerShell module and `Get-BitLockerVolume` are optional.
  When absent, A25 reports that provider as unavailable and uses WMI/CIM.
- Administrator access is recommended for the broadest provider visibility.
  The launcher requests standard UAC approval. A successful elevation does
  not guarantee every volume or field is accessible.

Microsoft's `Win32_EncryptableVolume` documentation lists Windows Vista
Enterprise/Ultimate and Windows Server 2008 as its documented minimums;
support depends on the installed Windows edition, provider registration,
volume type and servicing state. The current `Get-BitLockerVolume` reference
is for current Windows/Windows Server module documentation; the module may
not be installed or available on every edition. A25 checks providers at
runtime and reports unavailable, access-denied and query-failure outcomes
instead of assuming support. Validate the actual target Windows edition and
build using the `runtime` object and provider outcomes.

The PowerShell bootstrap and collector script are fixed, run with `-NoProfile`
and `-NonInteractive`, and receive the script and volume selectors through
standard input as JSON data. Selectors are not interpolated into executable
PowerShell source. The Python subprocess uses an argument list, `shell=False`,
UTF-8 decoding and a 90-second default timeout. No scripts are written to
disk.

## Running the collector

Double-click [launch.bat](./launch.bat). It checks its current administrator
token, requests the normal Windows UAC approval if necessary, then runs
Python. A25 automatically selects all discoverable local volumes; the only
interactive question is where to save the results. Enter an existing folder,
or press Enter to save in the A25 folder. If UAC is cancelled, collection
does not start.

Command Prompt examples:

```bat
"E:\FYP Custos Forensic Suite\artifacts\A25 - BitLocker\launch.bat" --output "E:\Evidence Folder"
"E:\FYP Custos Forensic Suite\artifacts\A25 - BitLocker\launch.bat" --timeout 120 --output "E:\Evidence Folder"
"E:\FYP Custos Forensic Suite\artifacts\A25 - BitLocker\launch.bat" --volume C: --volume D: --output "E:\Evidence Folder"
"E:\FYP Custos Forensic Suite\artifacts\A25 - BitLocker\launch.bat" --volume "\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}" --output "E:\Evidence Folder"
```

By default A25 collects every discoverable local volume that has a drive
letter; no volume prompt or `--all-volumes` argument is required. Hidden
no-drive-letter system and recovery volumes are excluded from the default
per-volume files. `--all-volumes` uses the same drive-letter-only default.
`--volume` is an optional command-line override accepting drive letters,
mount points, or the `Win32_Volume` `DeviceID` volume GUID, including an
explicitly named no-letter volume. Repeat it or use comma-separated values.
A selector must match a currently discoverable local volume. A25 does not
assume that the operating-system volume is C:. Network volumes are excluded.
Local removable, fixed, optical and RAM-disk volumes are considered when
they have drive letters; unsupported volumes can still have no BitLocker
provider record.

Direct Python examples (these do not elevate):

```bat
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" "E:\FYP Custos Forensic Suite\artifacts\A25 - BitLocker\collector.py" --output "E:\Evidence Folder"
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" "E:\FYP Custos Forensic Suite\artifacts\A25 - BitLocker\collector.py" --volume D: --output "E:\Evidence Folder"
```

Each selected volume result is written as a separate UTF-8 JSON file in the
selected existing folder, named
`BitLocker-<volume>-<number>-<UTC timestamp>.json`. Default collection
does not create files for hidden volumes without drive letters. If a no-letter
volume is deliberately selected by GUID on the command line, its filename
uses a sanitized volume GUID.
`--output` accepts an existing folder; output folders are not created.
Existing result files are refused. Use `--overwrite` only when replacement
is intended. If no volumes or no usable provider results are returned, A25
writes a timestamped collection-level JSON file describing the outcome.

Exit codes:

- `0` — all selected-volume observations completed without reported errors.
- `1` — partial visibility, unsupported/missing provider records, volume
  selection misses, or per-field errors.
- `2` — invalid scope/arguments, complete required-provider failure, timeout
  that prevents a usable result, or output failure.

The launcher keeps its result visible and returns the collector exit code.
The launcher itself returns `2` if the fixed project Python or collector is
missing, and returns `1223` when UAC is cancelled or elevation fails.

## Output file and JSON field guide

A25 creates one UTF-8 JSON file per discovered selected volume. Each volume
file contains one entry in its `volumes` array plus collection metadata and
per-volume counts. If no volume records can be produced, a collection-level
JSON file preserves the provider failure or unmatched-selection outcome.
Files contain no raw PowerShell error text, raw provider objects,
`manage-bde` text, protector-object dumps, or secret values.

Top-level properties:

- `artifact_id` — constant `A25`.
- `collection_started_at_utc`, `collection_ended_at_utc` — ISO-8601 UTC
  collection boundaries; they are not encryption or configuration-change
  times.
- `collection_started_at_local`, `collection_ended_at_local` — those same
  instants in local ISO 8601 with explicit offsets.
- `collection_time_zone_id`, `collection_time_zone_id_source`,
  `collection_time_zone_id_error`, `collection_clock_adjusted` — detected
  Windows zone ID/source, lookup error if any, and backward-clock clamp
  indicator. Per-volume provider observation times remain separate. See
  [`COLLECTION_TIMESTAMPS.md`](../COLLECTION_TIMESTAMPS.md).
- `selected_volume_scope.mode` — `explicit` or `all_local_volumes`.
- `selected_volume_scope.requested_volumes` — selectors provided by the
  caller; empty when all local volumes were requested.
- `status` — collection-wide `success`, `partial`, or `failed`.
- `runtime` — selected OS caption, version, build, SKU, product type and
  system drive as returned by `Win32_OperatingSystem`. A missing value means
  that it was unavailable, not that the OS has no such value.
- `providers` — outcome for local volume inventory, `Win32_EncryptableVolume`
  and optional `Get-BitLockerVolume`. Each outcome has `status`,
  `error_category`, and, where applicable, `records_returned` and optional
  `module_version`. `unavailable` for the optional cmdlet does not prevent
  WMI collection.
- `volumes` — exactly one record for the volume represented by this file.
- `unmatched_scope` — explicit selectors that did not match a local volume
  at collection time. Their absence does not prove whether the volume existed
  earlier.
- `counts.selected` is `1` for a per-volume file; volume-status counts
  describe that record. `volume_not_present` is collection-wide.
  `metadata_collected`, `not_managed_by_bitlocker`,
  `provider_record_missing`, `inaccessible`, `query_failed`,
  `volume_disappeared`, and `volumes_with_errors` describe the record;
  `protectors_reported` counts its successfully enumerated protector IDs.
  Failed protector enumeration does not increment the protector count as if
  it were zero.
- `errors` — sanitized provider/selection summaries. Raw exception messages
  and provider stderr are intentionally excluded.
- `limitations` — run-wide caveats included in every result.

Each volume record contains:

- `scope_token` — selected selector or `ALL`.
- `observation_time_utc` — time that volume was processed, in UTC.
- `identity.drive_letter`, `mount_point`, `volume_guid`,
  `persistent_volume_id` — local volume identifiers. Drive letter and
  persistent ID may be null, including for a no-letter volume.
- `identity.file_system`, `capacity_bytes`, `drive_type_code`,
  `drive_type_label` — values from `Win32_Volume`; zero is preserved.
- `identity.volume_type` — `OperatingSystem` when its drive letter matches
  the reported Windows system drive, `RemovableData`,
  `FixedDataOrOther`, or null when not established. The latter values do not
  assert BitLocker support.
- `identity.boot_volume`, `system_volume` — the corresponding WMI booleans;
  these labels have their Windows meaning and are not interchangeable.
- `volume_status` — `metadata_collected`,
  `not_managed_by_bitlocker` (WMI explicitly returned
  `FVE_E_NOT_ACTIVATED` for conversion status),
  `provider_record_missing` (not proof of unencrypted status),
  `provider_unsupported`, `inaccessible`, `query_failed`, or
  `volume_disappeared`.
- `providers` — provider name/outcome strings for volume inventory, WMI and
  optional cmdlet. The optional cmdlet is `not_applicable` for volumes
  without drive letters; a selected lettered volume with no cmdlet record is
  reported as a partial provider result, not inferred to be unencrypted.
- `status` — normalized WMI observations. Each field has:
  - `value` — exact returned numeric, string, or Boolean value; null if
    unavailable.
  - `label` — readable mapping for documented numeric enumerations, otherwise
    null or `UNKNOWN_<value>`.
  - `provider` — `Win32_EncryptableVolume`.
  - `status` — `available`, `not_applicable`, `unavailable`,
    `unsupported`, `access_denied`, `volume_disappeared`, or
    `provider_failure`.
  - `return_code` — original unsigned WMI method result code where returned;
    zero remains zero. Recognized access-denied and unsupported return codes
    keep those categories; other nonzero codes remain `provider_failure`.
- Normalized WMI fields are `conversion_status`,
  `encryption_percentage`, `encryption_flags`, `wiping_status`,
  `wiping_percentage`, `protection_status`, `lock_status`,
  `encryption_method`, `self_encryption_drive_method`, `metadata_version`,
  `auto_unlock_enabled`, `auto_unlock_key_stored`, and
  `auto_unlock_protector_id`. The latter is the safe protector identifier
  returned by `IsAutoUnlockEnabled`, not key material.
- `key_protectors.status` — `available`, `not_applicable`, or a failure/
  unavailable value. `count` is an integer only after successful ID
  enumeration; a successful empty enumeration has `count: 0` and `items: []`.
  If enumeration fails, count and items are null.
- Each `key_protectors.items` entry contains only `protector_id`,
  `protector_type_code`, `protector_type_label`, `status`, `return_code`, and
  `error_category`. Protector type `NumericalPassword` names a protector
  category; the numerical recovery password is never requested or returned.
- `bitlocker_cmdlet` — null if no cmdlet record was returned, otherwise only
  the allowlisted fields `MountPoint`, `VolumeType`, `CapacityGB`,
  `VolumeStatus`, `ProtectionStatus`, `LockStatus`,
  `EncryptionPercentage`, `EncryptionMethod`, `MetadataVersion`,
  `WipePercentage`, `AutoUnlockEnabled` and `AutoUnlockKeyStored`. The
  cmdlet's `KeyProtector` property is excluded.
- `errors` — field-level errors with field/provider/category and an optional
  return code; arbitrary provider exception text is never copied.

Null means not returned or not established. `false`, numeric zero and an
empty list are preserved when successfully returned. `unsupported`,
`inaccessible`, `not_applicable` and provider failure are distinct from
successfully returned false/zero/empty values.

## Interpreting the status fields

- **Conversion/encryption status** describes whether conversion is fully
  decrypted, fully encrypted, in progress or paused.
- **Protection status** describes whether the volume encryption key is
  currently protected. `Unprotected` does not mean the volume is decrypted:
  protection can be suspended while data remains encrypted.
- **Lock status** describes current content accessibility. Locked and
  encrypted are separate properties; the operating-system volume is normally
  accessible.
- **Encryption percentage** is a rounded provider value. Microsoft advises
  using conversion status to determine full encryption/decryption because
  rounding can report 0 or 100 before conversion is fully complete. It does
  not identify used-space-only versus full-volume encryption or prove every
  physical sector is encrypted or plaintext is unrecoverable.
- **Auto-unlock enabled** describes a volume's auto-unlock configuration.
  **Auto-unlock key stored** reports whether related unlock information exists
  on the currently running OS volume; it is not the same as this volume's
  auto-unlock state, and A25 never reads that key.
- **Protector ID/type** identifies a protector and its category. It is not
  the protector credential or recovery secret.
- `encryption_flags` preserves the raw `GetConversionStatus` bit mask; it is
  not a percentage or protection-state label.

Illustrative, synthetic excerpt only:

```json
{
  "artifact_id": "A25",
  "status": "success",
  "volumes": [
    {
      "identity": {
        "drive_letter": "D:",
        "volume_guid": "\\\\?\\Volume{example}\\",
        "capacity_bytes": 1000000000
      },
      "volume_status": "metadata_collected",
      "status": {
        "conversion_status": {
          "value": 1,
          "label": "FullyEncrypted",
          "provider": "Win32_EncryptableVolume",
          "status": "available",
          "return_code": 0
        },
        "encryption_percentage": {
          "value": 100,
          "label": null,
          "provider": "Win32_EncryptableVolume",
          "status": "available",
          "return_code": 0
        },
        "protection_status": {
          "value": 0,
          "label": "Unprotected",
          "provider": "Win32_EncryptableVolume",
          "status": "available",
          "return_code": 0
        }
      },
      "key_protectors": {
        "status": "available",
        "count": 0,
        "items": []
      }
    }
  ]
}
```

This example shows why 100% encryption and protection being on are distinct.
All identifiers and values above are illustrative; the example contains no
real volume or secret.

## Coverage table

| Information | Provider/API | Meaning | Availability | Limitation |
|---|---|---|---|---|
| Local volume discovery and identity | `Win32_Volume` in `root\cimv2` | Drive letter, mount point, GUID, filesystem, capacity, drive type and system/boot flags | Windows CIM provider; permissions vary | No network volumes; provider may not enumerate every special/raw volume |
| Persistent volume ID | `Win32_EncryptableVolume` property | Provider's persistent volume identifier | When the class record exposes it | Missing record/field is not proof of no BitLocker |
| Conversion state, percentage, wiping | `GetConversionStatus` | Encryption/decryption/wipe progress | BitLocker WMI provider and accessible volume | Rounded percentage; locked/inaccessible volumes may fail |
| Protection state | `GetProtectionStatus` | Whether encryption key is protected now | BitLocker WMI provider | Not the same as encrypted/decrypted |
| Lock state | `GetLockStatus` | Current content accessibility | BitLocker WMI provider | Not the same as encryption or protection status |
| Encryption algorithm and metadata version | `GetEncryptionMethod`, `GetVersion` | Numeric method/version codes and known labels | Supported metadata/provider | Unknown codes retained without guessed labels |
| Auto-unlock flags | `IsAutoUnlockEnabled`, `IsAutoUnlockKeyStored` | Auto-unlock configuration and safe key-stored Boolean | Provider support differs by volume | Key material is never returned |
| Protector IDs and types | `GetKeyProtectors`, `GetKeyProtectorType` | Count and documented type of each protector | WMI methods on an activated volume | IDs/type only; failed enumeration is not an empty list |
| Additional status summary | `Get-BitLockerVolume` selected properties | Human-readable cmdlet observations and volume type/capacity | Optional BitLocker PowerShell module | Lettered volumes only here; `KeyProtector` object excluded |
| Manage-BDE comparison | `manage-bde -status [drive]` (manual) | Human-readable status reference | Windows manage-bde availability | Localized console text; not parsed or retained by A25 |

## Validation

Perform validation manually on an authorized test system. Do not change
BitLocker state to manufacture a test:

1. Compare selected fields with `manage-bde -status D:`. Compare status
   meanings, not localized line formatting. A25 does not parse or save that
   text.
2. If available, compare with `Get-BitLockerVolume` by selecting only safe
   properties. Do not display the full cmdlet object. For example:

   ```powershell
   Get-BitLockerVolume -MountPoint 'D:' |
     Select-Object MountPoint,VolumeType,CapacityGB,VolumeStatus,ProtectionStatus,
       LockStatus,EncryptionPercentage,EncryptionMethod,MetadataVersion,
       WipePercentage,AutoUnlockEnabled,AutoUnlockKeyStored
   ```

   Do not select or print `KeyProtector`.
3. Check existing encrypted, unencrypted, locked, unlocked and
   suspended-protection examples where authorized. Record states that are
   unavailable for manual validation as untested; do not modify protection
   state to manufacture a test.
4. Compare the returned volume GUID and drive letter with `Win32_Volume` and
   `Win32_EncryptableVolume`; include a no-drive-letter volume if the system
   has one.
5. Check provider outcomes, field-level errors, zero/one/multiple visible
   drive-letter volumes, and volumes whose status queries fail. Do not
   interpret missing metadata as proof that a volume is unencrypted.
6. Review output and console text to ensure no recovery secrets or
   secret-bearing protector objects are present. Review the fixed method
   allowlist and confirm no secret-retrieval or state-changing method is
   invoked.
7. Test launching from another working directory, quoted paths with spaces,
   UAC approval/cancellation and already-elevated launch on a controlled
   Windows machine. These interactive UAC checks are manual.
8. Validate that all observation timestamps end in `Z`, parse the JSON with a
   UTF-8 decoder, compare counts, and confirm `--overwrite` is required to
   replace an existing output.

Record separately which live comparisons, volume states, and manual UAC
scenarios were actually performed.

## Common errors and limitations

- **`provider_unsupported` or `provider_record_missing`:** confirm Windows
  edition/build and the `Win32_EncryptableVolume` namespace/provider. Neither
  result proves a volume is unencrypted.
- **`provider_unavailable` in an older collection-level result:** A25's
  earlier PowerShell invocation put the full encoded collector in the Windows
  command line, which exceeded Windows' command-line length limit. The
  current version sends its fixed script and scope data on standard input;
  rerun the updated `launch.bat`.
- **`inaccessible` / `access_denied`:** rerun with authorized administrator
  access, approve the UAC prompt, and retain the field error; do not convert
  it to “off.” A non-elevated direct Python run may not have access to the
  BitLocker CIM provider.
- **`volume_not_present`:** confirm the selector matches a currently mounted
  local volume's drive letter, mount point or volume GUID.
- **No `Get-BitLockerVolume`:** the optional PowerShell module is unavailable;
  the WMI provider is still queried.
- **`partial`:** inspect provider outcomes, each volume status, and field
  errors. Administrator access does not guarantee every volume is visible.
- **Timeout:** use `--timeout` with a larger positive number if appropriate;
  no secret material is retrieved while retrying.
- **Output exists:** choose a new path or deliberately add `--overwrite`.
- **UAC cancelled:** no elevated collection starts; approve the Windows
  prompt only if authorized.

This is a live read-only status query, not a disk image or atomic snapshot.
Volume state may change during collection. Provider fields can be unsupported
or unavailable, including fields for no-letter or locked volumes. A25 does
not query TPM details, BitLocker event logs, remote machines, keys, recovery
files, key packages, or historical encryption/configuration timestamps.

## Official references

- [Microsoft: Get-BitLockerVolume](https://learn.microsoft.com/en-us/powershell/module/bitlocker/get-bitlockervolume)
- [Microsoft: Win32_EncryptableVolume](https://learn.microsoft.com/en-us/windows/win32/secprov/win32-encryptablevolume)
- [Microsoft: GetConversionStatus](https://learn.microsoft.com/en-us/windows/win32/secprov/getconversionstatus-win32-encryptablevolume)
- [Microsoft: GetProtectionStatus](https://learn.microsoft.com/en-us/windows/win32/secprov/getprotectionstatus-win32-encryptablevolume)
- [Microsoft: GetLockStatus](https://learn.microsoft.com/en-us/windows/win32/secprov/getlockstatus-win32-encryptablevolume)
- [Microsoft: GetEncryptionMethod](https://learn.microsoft.com/en-us/windows/win32/secprov/getencryptionmethod-win32-encryptablevolume)
- [Microsoft: GetVersion](https://learn.microsoft.com/en-us/windows/win32/secprov/getversion-win32-encryptablevolume)
- [Microsoft: GetKeyProtectors](https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectors-win32-encryptablevolume)
- [Microsoft: GetKeyProtectorType](https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectortype-win32-encryptablevolume)
- [Microsoft: IsAutoUnlockEnabled](https://learn.microsoft.com/en-us/windows/win32/secprov/isautounlockenabled-win32-encryptablevolume)
- [Microsoft: IsAutoUnlockKeyStored](https://learn.microsoft.com/en-us/windows/win32/secprov/isautounlockkeystored-win32-encryptablevolume)
- [Microsoft: manage-bde -status](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/manage-bde-status)
- [Microsoft: Win32_Volume](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/vdswmi/win32-volume)
