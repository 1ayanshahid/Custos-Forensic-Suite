# A39 — User Profile Information

When run through `launch.bat`, generated output files are prefixed with `<Artifact Name>_`; the standardized hash/timestamp report is `<Artifact Name>_Hash & Timestamp Report.json`. Raw acquired data files retain their source names.


## Entry point and destination

Run `collector.py --output-dir <empty-or-absent-directory>`. If omitted, the
legacy `--case-root` path is used directly. No `Evidence`, `DERIVED`, `Output`,
artifact-name, or run-ID directory is appended. Existing non-empty destinations
are rejected with a nonzero exit code.

## Outputs and schema

| File | Format and fields |
|---|---|
| `UserProfileInformation_<run_id>.json` | Acquisition object: `module`, `version`, `artifact`, `run_id`, `started_utc`, `completed_utc`, `case_root` (strings); `administrator` (boolean); `computer_name`, `collector_user`, `collector_user_profile` (nullable strings); `sources` (object); `limitations` (string array). |
| `<Artifact Name>_Hash & Timestamp Report.json` | Saved-output paths, sizes, SHA-256 hashes, and timestamps. No separate verification report is generated. |

`sources.local_accounts` is a status object with an `accounts` array from
`Win32_UserAccount` (`Name`, `Domain`, `SID`, `LocalAccount`, `Disabled`,
`Lockout`, `PasswordRequired`, `PasswordExpires`, `SIDType`, `Status`).
`sources.profile_list_registry.profiles` contains SID, the original
`ProfileImagePath`, registry values and per-profile status/errors.
`sources.profile_directories.directories` contains SID, original and expanded
paths, existence/type booleans, filesystem timestamps in nanoseconds when
available, status and errors. The collector profile field prefers
`CUSTOS_ORIGINAL_PROFILE` over `USERPROFILE`.

## Collection and limitations

Uses read-only PowerShell/CIM account enumeration, 64-bit HKLM ProfileList
registry reads, and profile-directory metadata inspection. Windows, Python
standard library, PowerShell/CIM, and administrator rights are required.
Records current state only; ProfileList and account inventories need not map
one-to-one. Directory timestamps are not activity proof. No user documents or
browser data are acquired, and this live collection is not atomic.

## Reading and validating results

### Detailed field reading and validation workflow

Read the inventory by source and status. `accounts`, `profiles`, and `directories` represent different provider views; compare SIDs and resolved profile paths rather than matching display names alone. `registry_path` and each source status show where account/profile data originated. `command_exit_code` and `errors` distinguish an unavailable provider from a genuine zero-result query. The hash/timestamp report checks generated output files, not whether Windows' account/profile data is complete.

Validate representative entries against read-only account/profile queries such as the documented CIM/registry sources on the same host and collection time. Check SID, profile path, loaded/special flags, and account status where returned; reconcile counts and errors per source. Profiles can remain after accounts are removed, and accounts may have no local profile. Do not equate a profile directory with an interactive login or a human identity without corroboration.


**Start with:** `UserProfileInformation_<run_id>.json` and the hash/timestamp report. Check each documented status, count, source/profile scope, error, and limitation before interpreting records.

**Validate the run:** From the suite root, parse the primary JSON with the shared environment (for example, `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>\UserProfileInformation_<run_id>.json"`). Compare summary counts with the corresponding records and per-file outcomes, then check saved-output paths, sizes, and SHA-256 values in the hash/timestamp report; do not assume a parsed report or successful JSON parse proves a complete collection.

**Artifact-specific cross-check:** Read the report by SID and profile path, and distinguish loaded, existing, and unavailable profiles using the documented status fields. Corroborate representative entries with `Win32_UserProfile`/the matching Windows profile metadata on the same host. A profile record is not proof of an interactive logon or a particular person's activity.

Preserve the acquired originals. A zero count, empty array, unavailable source, or prior-run screenshot is not proof that the artifact never existed; interpret it only within the source and scope documented above.



## Output layout
The selected output directory contains `UserProfileInformation_<run_id>.json`
and `<Artifact Name>_Hash & Timestamp Report.json`. No separate acquisition-
manifest or verification report is generated.
