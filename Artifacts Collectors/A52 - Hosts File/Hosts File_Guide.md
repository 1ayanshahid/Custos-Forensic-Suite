# A52 — Hosts File

A52 preserves the local Windows Hosts file as an unchanged byte stream and separately writes a JSON interpretation of the acquired copy and its observed filesystem metadata. It does not edit the source file.

## What the Hosts file is

Windows uses the Hosts file as one local input to name resolution. A conventional entry has an IP address followed by one or more names, for example `127.0.0.1 localhost`. Lines may also contain comments beginning with `#`. The file is not the complete source of Windows name-resolution behavior.

A52 records syntax and address observations only. It does not resolve any name, contact any listed address, query the DNS cache, flush the cache, determine whether Windows uses an entry, or label entries as benign or malicious.

## Acquisition and source discovery

With no `--source` override, A52 calls the documented Windows `GetWindowsDirectoryW` and `GetSystemDirectoryW` APIs and checks whether its process is running under WOW64 using `IsWow64Process`. It constructs the native `<Windows directory>\System32\drivers\etc\hosts` path. For a 32-bit process on 64-bit Windows, it opens that native location through the documented `Sysnative` virtual alias to avoid file-system redirection into `SysWOW64`. It records both the canonical native path and the path used to open the file. It does not search the disk or consult an unverified TCP/IP registry override.

On Windows, A52 opens the source using `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT`, checks the opened handle's attributes and file identity, and refuses to read a reparse point. It reads the handle in bounded chunks (1 MiB by default) into a temporary staging file inside the selected output folder. The source is observed before and after through the opened handle and by path. A change in size, write time, file identity, or path identity is reported. Unchanged observations cannot prove an atomic snapshot. Reading may update last-access time depending on Windows and volume policy; A52 does not set source metadata.

The staged acquisition is copied in binary mode to the `hosts` output and compared byte-for-byte with the staging bytes in chunks. Parsing uses the acquired staging file, not a second read of the live source. The source's comments, whitespace, capitalization, duplicate entries, encoding bytes, and line endings are never normalized in the saved `hosts` copy. A decoding failure does not discard an acquired copy.

A `--source` override is available for authorized fixture testing or an explicitly selected source. It does not prompt for a source path. On non-Windows systems it permits fixture testing; default Windows source discovery remains Windows-only.

## Requirements and launch

- Windows for default source discovery and native file metadata APIs.
- Python 3.10 or later; A52 uses only the Python standard library.
- The configured project interpreter: `E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe`.
- Administrator access may be needed to read the source in some configurations. The launcher uses the standard Windows UAC prompt and does not bypass it or install packages.

Double-click [`launch.bat`](./launch.bat) to start collection. If elevation is required, approve UAC; then the elevated console asks:

> Enter a custom save folder, or press Enter to save in this artifact folder.

Press Enter to save in the A52 folder. Enter an existing destination folder to use it. The launcher prompts only for the save folder, not the source or parsing options. The collector refuses to use the source directory as its output directory and never overwrites the source.

Command Prompt examples (quote paths containing spaces):

```bat
cd /d "E:\FYP Custos Forensic Suite\artifacts\A52 - Hosts File"
launch.bat
launch.bat --output-dir "D:\Evidence\Hosts File_Output"
launch.bat --source "C:\Lab Fixtures\hosts" --output-dir "D:\Evidence\Hosts File_Output"
```

Direct Python invocation:

```bat
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" "E:\FYP Custos Forensic Suite\artifacts\A52 - Hosts File\collector.py" --output-dir "D:\Evidence\Hosts File_Output"
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" "E:\FYP Custos Forensic Suite\artifacts\A52 - Hosts File\collector.py" --source "C:\Lab Fixtures\hosts" --output-dir "D:\Evidence\Hosts File_Output"
```

`--output-dir` suppresses the save-path prompt. If omitted in an interactive run, the collector prompts once; Enter selects the artifact folder. In a noninteractive direct invocation without `--output-dir`, the artifact folder is used. The destination folder must already exist. Errors are reported; there is no fallback to another folder.

An explicitly supplied but empty `--output-dir=` is invalid and fails; it is not treated as if the option had been omitted.

The launcher follows A51's `%~dp0`, administrator check, inline PowerShell `RunAs`, argument packaging, output relay, and exit-code style, adapted to a standard-library collector. A52 does not import or invoke A51. User arguments are serialized to a temporary Base64 JSON payload rather than interpolated into executable PowerShell code. The elevated child waits for the collector, relays its output to the launching window, and returns its exit code. UAC cancellation starts no collection.

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Acquisition, saved-copy comparison, and parsing completed without reported issues. |
| `1` | Partial acquisition or interpretation; review JSON statuses, warnings, and errors. |
| `2` | Acquisition failed, source discovery/output setup failed, or UAC was cancelled. |

## Output names and collision protection

The normal pair is:

- `hosts` — acquired bytes with no added extension.
- `hosts_metadata.json` — UTF-8 structured metadata and interpretation.

If either standard output name already exists, A52 chooses a matching unique pair such as `hosts_YYYYMMDD_HHMMSS_<suffix>` and `hosts_metadata_YYYYMMDD_HHMMSS_<suffix>.json`. The pair always uses the same timestamp and suffix. `--overwrite` explicitly allows replacing the standard output pair only; it never permits overwriting the source Hosts path. A destination folder equal to the source folder is rejected to protect its authoritative `hosts` entry.

## Understanding the report

Read `status`, `acquisition_status`, and `parsing_status` separately:

- Overall `status` is `success`, `partial`, or `failed`.
- `acquisition_status` describes obtaining the original bytes and observing source stability: `success`, `partial`, `failed`, or `not_started`.
- `parsing_status` describes interpreting the acquired copy: `success`, `partial`, `failed`, or `not_attempted`.
- For example, `acquisition_status: "success"` plus `parsing_status: "failed"` means the original copy may still be valid and preserved, but no reliable text interpretation was produced.
- `bytes_acquired: 0` can mean a successfully acquired empty file or a failure. Use the statuses and errors to distinguish them.
- A nonempty `errors` list does not automatically mean the original copy is unusable. Read each error's operation and category.

The `hosts` file is authoritative for the exact byte stream acquired. JSON line text is a decoded view and can be unavailable or partial. `saved_copy_verification.verified: true` means direct chunked byte comparison found the saved copy identical to the staging bytes acquired from the source. It does not certify that the source itself was stable before or during collection.

### Top-level JSON fields

| Field | How to read it |
|---|---|
| `artifact_id` | Constant identifier `A52`. |
| `collection_started_at_utc`, `collection_ended_at_utc` | Collection boundaries as ISO-8601 UTC strings ending in `Z`. |
| `collection_started_at_local`, `collection_ended_at_local` | The same collection instants expressed in the computer's local timezone. Each ISO-8601 timestamp includes both date and clock time plus its numeric UTC offset, such as `2026-10-11T22:46:55+05:00`. Use the UTC fields for unambiguous cross-system comparison. |
| `status` | Overall `success`, `partial`, or `failed`; see the interpretation above. |
| `acquisition_status` | Result for source access, byte acquisition, and source-change observations. |
| `parsing_status` | Result for decoding and line interpretation. |
| `source_path` | Path passed to the source open operation; may use `Sysnative` under WOW64 or be null if discovery failed. |
| `canonical_source_path` | Native System32 path or the explicit override path. |
| `source_resolution` | API paths, resolution method, WOW64 observations, and configuration discrepancy details. |
| `hosts_output_path` | Actual path of the binary copy; null when no copy was written. |
| `metadata_output_path` | Actual JSON output path. |
| `filesystem_metadata` | Before/after handle observations, before/after path observations, and reparse-point result. |
| `bytes_acquired` | Number of source bytes actually read into staging; may be less than expected after a read failure. |
| `source_change_observations` | `source_changed`, reasons detected by comparing observations, and a constant reminding that unchanged observations do not establish atomicity. |
| `saved_copy_verification` | Byte-comparison result, byte count compared, reason, and optional comparison error. No hashes are computed. |
| `content_interpretation` | Encoding assessment, line-ending counts, physical line count, classification counts, line records, duplicate/conflict observations, warnings, and parser errors. |
| `errors` | Acquisition, decode, output, or source-discovery errors. Each normally has `category`, `operation`, `message`, and `native_code`; decoding errors can also have `byte_offset`. |
| `limitations` | Interpretation boundaries and environmental caveats. |

### `source_resolution`

| Field | How to read it |
|---|---|
| `source_path` | The actual path used for opening. Under WOW64, `Sysnative` is a Windows virtual alias for native System32. |
| `canonical_source_path` | Canonical native path before any redirection-avoidance alias. |
| `source_resolution_method` | Windows APIs used, or explicit override. |
| `windows_directory` | Value from `GetWindowsDirectoryW`, or null for an override/API failure. |
| `reported_system_directory` | Value from `GetSystemDirectoryW`; it may reflect process architecture. |
| `canonical_system_directory` | Derived native `<Windows directory>\System32`. |
| `access_system_directory` | System directory path used for access; `Sysnative` when WOW64 was detected. |
| `wow64_process` | True/false from `IsWow64Process`, or null if not applicable/unavailable. |
| `wow64_detection_method` | Method or reason the value is not available. |
| `configuration_discrepancy` | Null when none observed; otherwise the differing reported/native paths and explanation. |
| `configuration_check` | States that no TCP/IP `DatabasePath` override was consulted, or that the check was not applicable/completed. |

### `filesystem_metadata`

The keys `before_acquisition`, `after_acquisition`, `path_before_open`, and `path_after_acquisition` each contain a metadata object or null if that observation was unavailable:

| Metadata field | How to read it |
|---|---|
| `size_bytes` | Observed file length in bytes. |
| `creation_time_utc` | Filesystem creation time where supported. |
| `last_write_time_utc` | Last-write time at that observation. |
| `last_access_time_utc` | Last-access time if exposed; reading can affect it under OS/volume policy. |
| `file_attributes_raw` | Original Windows attribute bitmask, or null when unavailable. |
| `file_attribute_labels` | Known labels derived from the bitmask; unknown bits are retained as hexadecimal labels. |
| `reparse_point` | Whether the path/handle was reported as a reparse point. A source reparse point is refused, not followed. |
| `file_id` | File index/identifier if exposed; it is not a hash. |
| `volume_id` | Volume serial/device identifier if exposed; it is not a hash. |
| `metadata_source` | API used to obtain the metadata. |
| `number_of_links` | Windows handle link count when returned; absent where unsupported. |

Known attribute labels include `readonly`, `hidden`, `system`, `directory`, `archive`, `device`, `normal`, `temporary`, `sparse_file`, `reparse_point`, `compressed`, `offline`, `not_content_indexed`, `encrypted`, `integrity_stream`, and `no_scrub_data`. Attributes describe filesystem metadata; they do not imply that A52 changed file state.

### `saved_copy_verification`

| Field | How to read it |
|---|---|
| `verified` | True only when staging and output bytes matched in a direct comparison. |
| `bytes_compared` | Bytes compared before completion or first difference. |
| `reason` | Null on success; otherwise `acquisition_not_available`, `byte_difference`, or `comparison_read_error`. |
| `error` | Optional structured error when the comparison itself could not read a file. |

### `content_interpretation`

| Field | How to read it |
|---|---|
| `status` | `success`, `partial` when warnings exist, or `failed` when decoding/reading fails. |
| `encoding` | Encoding choice and evidence. A recognized BOM is evidence; unmarked UTF-8 decoding success is explicitly uncertain. |
| `line_ending_counts` | Counts of `CRLF`, `LF`, `CR`, and final `none` endings among decoded physical lines. This is interpretation only; the byte copy remains unchanged. |
| `physical_line_count` | Number of decoded physical lines. A trailing line ending does not invent another line. |
| `classification_counts` | Number of `blank`, `comment_only`, `mapping_candidate`, and `malformed` records. |
| `records` | One ordered record for each decoded physical line; source order and line numbers are retained. The JSON formatter inserts a blank line between record objects to make each new line record easier to distinguish. |
| `duplicate_mappings` | Repeated observations of a case-insensitive hostname token with the same normalized address. Records are not removed. |
| `conflicting_name_mappings` | Same case-insensitive name observed with different normalized addresses. This does not predict which resolver result wins. |
| `warnings` | Parser observations such as malformed syntax, NUL characters, or duplicate names on one line. |
| `errors` | Strict decoding or acquired-copy read failures. On such failure, the preserved binary copy remains authoritative. |

### Each line record

| Field | How to read it |
|---|---|
| `line_number` | One-based physical line number in the decoded view. |
| `line_text` | Decoded line content excluding its terminator, preserving text whitespace and capitalization as represented by the selected decoder. |
| `line_ending` | `CRLF`, `LF`, `CR`, or `none`; original bytes remain in `hosts`. |
| `classification` | `blank`, `comment_only`, `mapping_candidate`, or `malformed`. |
| `address_token` | First whitespace-separated token on a non-comment line. |
| `address_valid` | True/false when an address token exists; null on blank/comment-only lines. |
| `address_family` | `IPv4` or `IPv6` only when `ipaddress.ip_address` accepts the token. |
| `normalized_address` | Canonical address string used only for duplicate/conflict comparison; the original token remains in `address_token`. |
| `hostname_tokens` | Every remaining whitespace-separated token before an inline `#` comment; aliases are not discarded. |
| `inline_comment` | The `#` and all remaining comment text, or null. Comment whitespace is retained in this decoded field. |
| `syntax_warnings` | Per-line syntax observations such as `invalid_address_token`, `no_hostname_or_alias_token`, or `unexpected_hostname_token`. |

Blank means whitespace-only. Comment-only means the first non-space/tab character is `#`. A mapping candidate has a valid IP address and at least one name token. Invalid address lines and valid-address lines without names are `malformed` but remain represented; A52 never silently drops a decoded line. Hosts syntax analysis does not resolve names or assert effective resolver behavior.

### Encoding and null/false/zero interpretation

A52 recognizes UTF-8, UTF-16 LE/BE, and UTF-32 LE/BE byte-order marks and strictly decodes the acquired copy after the BOM. Without a BOM, it tries strict UTF-8 conservatively. Successful unmarked decoding is not proof of the encoding. A strict decoding error is reported; replacement characters are not silently inserted. The binary copy is still retained when it was acquired.

JSON `null` means unavailable, unknown, or not applicable as documented for that field. It differs from `false`, `0`, and an empty string. `reparse_point: false` is an observed negative; `source_path: null` can mean discovery failed. Missing `hosts_output_path` means no copy was written, while an existing zero-byte `hosts` file plus successful acquisition is an acquired empty file. Inspect the associated status and error fields before drawing conclusions.

### Illustrative examples (not collected evidence)

Successful candidate line:

```json
{
  "line_number": 4,
  "line_text": "192.0.2.10 example.test alias.test  # local note",
  "line_ending": "CRLF",
  "classification": "mapping_candidate",
  "address_token": "192.0.2.10",
  "address_valid": true,
  "address_family": "IPv4",
  "normalized_address": "192.0.2.10",
  "hostname_tokens": ["example.test", "alias.test"],
  "inline_comment": "# local note",
  "syntax_warnings": []
}
```

Malformed line still preserved:

```json
{
  "line_number": 5,
  "line_text": "not-an-address example.test",
  "line_ending": "LF",
  "classification": "malformed",
  "address_token": "not-an-address",
  "address_valid": false,
  "address_family": null,
  "normalized_address": null,
  "hostname_tokens": ["example.test"],
  "inline_comment": null,
  "syntax_warnings": ["invalid_address_token"]
}
```

These examples demonstrate JSON field meanings only. The original file copy, not the decoded examples, preserves exact bytes.

## Coverage table

| Information | Source/method | Meaning | Availability or limitation |
|---|---|---|---|
| Windows directory | `GetWindowsDirectoryW` | Runtime Windows installation directory | API can fail; no drive letter assumed. |
| System directory and WOW64 | `GetSystemDirectoryW`, `IsWow64Process`, `Sysnative` alias | Select native System32 Hosts path from 32-bit or 64-bit Python | Alias used only when WOW64 is detected; API discrepancy is recorded. |
| Source attributes and identifiers | `CreateFileW` with open-reparse-point flag; `GetFileInformationByHandle`; `os.lstat` | Size, times, attributes, reparse state, file/volume identifiers | Some metadata may be unavailable; a reparse point is refused. |
| Original Hosts bytes | Chunked binary `ReadFile` and staging file | Unmodified acquired byte stream | Read/access failure or source change is recorded; staging is not an atomic snapshot guarantee. |
| Saved-copy validation | Chunked direct byte comparison | Confirms output matches acquired staging bytes | No hash is calculated; comparison failure is explicit. |
| BOM and decoding | Python `codecs`, strict `io.TextIOWrapper` | Encoding evidence and decoded view of acquired copy | Unmarked UTF-8 is a conservative assumption, not conclusive identification. |
| Addresses | Python `ipaddress.ip_address` | IPv4/IPv6 syntax validation and normalized comparison key | Does not query or contact an address. |
| Lines and comments | Ordered decoded physical-line parser | Blank/comment/mapping/malformed observations, aliases, inline comments | Parsing is an interpretation; malformed decoded lines remain records. |
| Duplicate/conflicting names | Case-insensitive textual grouping | Repeated or different-address observations for the same name | Does not determine Windows resolver precedence or actual use. |

## Validation

The disposable `test_a52_hosts_file.py` suite uses temporary fixture files and does not modify the live Hosts file. Run it with:

```bat
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" -m unittest discover -s "E:\FYP Custos Forensic Suite\artifacts\A52 - Hosts File" -p "test_a52_hosts_file.py" -v
```

Practical/manual validation:

1. Compare default discovery with the Windows directory reported by the system; verify the report does not assume `C:`. On a 32-bit Python/64-bit Windows setup, verify `wow64_process`, canonical System32, and `Sysnative` access path.
2. Use only a disposable file with `--source` for CRLF, LF, CR, mixed endings, tabs, leading/trailing spaces, blank/comment-only lines, inline comments, multiple aliases, IPv4, IPv6, duplicates, conflicts, malformed addresses, and missing names.
3. Test BOM-marked UTF-8/16/32 and invalid byte sequences. Confirm parser errors do not alter the `hosts` output.
4. Compare source fixture and `hosts` output directly byte-for-byte, including BOM, capitalization, comments, whitespace, duplicates, and line endings. A52 itself also records its chunked comparison; no hashes are used.
5. Test missing and unreadable fixture sources, a source that changes during acquisition, and a reparse-point source where permitted. Confirm missing is not reported as an empty successful file and reparse targets are not followed.
6. Press Enter for the default folder; test a custom existing destination containing spaces, an invalid/unwritable path, an existing output pair, and `--overwrite`. Confirm the source cannot be selected as the output folder or overwritten.
7. Parse `hosts_metadata.json` with a UTF-8 JSON parser; verify UTC timestamps, local filesystem times, pair suffix consistency, counts, source-change result, and saved-copy verification.
8. Launch from another working directory. Manually verify UAC approval, cancellation, already-elevated execution, argument/path forwarding, output visibility, and exit-code propagation. Those interactive UAC checks are separate from automated fixture tests.
9. Confirm collection performs no DNS query, cache flush, ping, reachability probe, resolver change, or source write. Compare the source's supported metadata before/after while accounting for possible OS-controlled last-access updates.
10. Review every emitted JSON key against this README. Ensure other artifact folders and A51 remain unchanged.

## Common issues

| Symptom | Meaning/remedy |
|---|---|
| Python interpreter missing | Restore/configure the existing project `.venv` manually; the launcher does not install dependencies. |
| Access denied | Use the approved UAC flow or an account authorized to read the source/destination. |
| Default source discovery fails | Review the JSON discovery error; confirm Windows API availability and Windows directory state. An explicit authorized `--source` override is available for testing. |
| Source is missing | No empty Hosts file is created. The metadata report marks acquisition failed and records the missing-source error. |
| Reparse point refused | Select/inspect an authorized regular file explicitly; A52 will not follow the reparse point automatically. |
| Output folder invalid/unwritable | Choose an existing writable directory; A52 does not silently fall back. |
| Parsing failed but `hosts` exists | The binary acquisition may still be intact; inspect the strict decoding/read error and use the original bytes as authoritative. |
| Partial result/source-change warning | Source metadata or byte count changed during observation, or one operation could not complete. The report does not claim a stable snapshot. |
| Output names have timestamp suffixes | At least one standard output filename already existed; the matching pair avoids overwriting it. |

## Official references

- [Microsoft `GetWindowsDirectoryW`](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectoryw)
- [Microsoft `GetSystemDirectoryW`](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemdirectoryw)
- [Microsoft `IsWow64Process`](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process)
- [Microsoft file system redirector and Sysnative](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector)
- [Microsoft `CreateFileW`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
- [Microsoft `GetFileInformationByHandle`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileinformationbyhandle)
- [Microsoft Hosts-file overview](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/hosts)
- [Python `codecs`](https://docs.python.org/3/library/codecs.html)
- [Python `ipaddress`](https://docs.python.org/3/library/ipaddress.html)
