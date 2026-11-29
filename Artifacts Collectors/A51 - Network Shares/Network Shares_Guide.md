# A51 — Network Shares

A51 performs a read-only inventory of local shares hosted by this Windows computer and network resources visible to the collector's current execution context. These are separate categories: a hosted share is offered by this computer; a mapped resource refers to a remote path and is not a hosted local share.

The collector does not browse remote servers, test remote reachability, open remote files, or enumerate shared-directory contents. It queries visible server-side SMB permissions, sessions, and open-file metadata without opening those files. Results are a live, non-atomic observation.

## What A51 inventories

### Hosted local shares

A51 calls pywin32 `win32net.NetShareEnum(None, 502, resume_handle, preferred_buffer)` against the local computer. Information level 502 returns share name, original type flags, remark, legacy permissions value, maximum/current uses, local path, reserved value, and the security descriptor pointer when exposed. The API's resume handle is followed until enumeration finishes, with a bounded retry for too-small buffers. For every returned share, A51 calls `NetShareGetInfo(None, share_name, 502)` to enrich the record. An enrichment error is attached to that share; it does not drop the enumerated record.

Level 502 includes a password-bearing member in the native structure. A51 never emits it. pywin32 level 503 was checked in the installed environment and returned `ValueError("This information level is not supported")`; A51 therefore does not depend on that level. No raw security descriptor or password is serialized.

Share types preserve the numeric `share_type_flags_raw` and decode the documented base type and `STYPE_SPECIAL`/`STYPE_TEMPORARY` bits. A share ending in `$` is marked as having a hidden-style name, but that suffix alone does not make it administrative. The conservative `administrative_share` indicator requires the special flag and a conventional administrative name (`ADMIN$` or a disk share whose name ends in `$`). `IPC$` has IPC type and the special flag but is not a disk administrative share.

Disk shares usually have a local path. IPC shares may have an empty path; that is not necessarily an error and is marked not applicable. A share's security descriptor is share-level security only. It does not show effective access without considering the backing directory's NTFS permissions and other policy. A51 does not inspect those directories or contents.

### Connected resources and remembered mappings

A51 uses the installed pywin32 `win32wnet.WNetOpenEnum`, `WNetEnumResource`, `WNetCloseEnum`, and `WNetGetConnection` wrappers with only `RESOURCE_CONNECTED` and `RESOURCE_REMEMBERED` scopes. It never uses `RESOURCE_GLOBALNET`, so it does not browse network neighborhoods or discover remote shares. The wrapper owns native resource-buffer allocation and decoding. A51 requests at most 64 entries per call and reduces that batch after `ERROR_MORE_DATA`; an unresolved error marks the category incomplete rather than returning a successful empty inventory.

Connected results and remembered results are saved separately and are not merged. A remembered entry is labelled `remembered_not_confirmed_connected`; its persistence does not prove it is currently connected. If a local device name is present, A51 calls `WNetGetConnectionW` to obtain the currently associated remote name where available. `ERROR_NOT_CONNECTED` on a remembered mapping is expected and does not assert reachability or trigger a connection.

The WNet results are limited to resources visible to this process's user/logon context. Elevated and ordinary processes can have different mapped-drive views. A51 records the account, domain when available, process/session identifiers, and elevation state; it does not query other users, impersonate, retrieve tokens, or change `EnableLinkedConnections`. An empty result means only that this API returned no records in the queried context.

### Supplemental CIM, legacy mappings, and SMB observations

This is the single merged A51 collector, replacing Tayyab's duplicate A51. The same `network_shares.json` includes these independent categories in addition to the original hosted-share and mapping inventories:

- `cim_local_shares`: `Win32_Share` Name, Path, Description, Type, and AllowMaximum.
- `net_use`: selected legacy `net use` mapping lines in `records` (lines beginning with OK or containing a UNC path), plus the complete command text in `raw_output`.
- `smb_connections`: `Get-SmbConnection` ServerName, ShareName, UserName, and Dialect.
- `smb_share_access`: for every `Get-SmbShare` result, queries `Get-SmbShareAccess` by share name and scope. Records share name/scope, account name, Allow/Deny type, and access right. These are share permissions, not NTFS permissions; special and administrative shares are included.
- `smb_sessions`: `Get-SmbSession` session ID, client computer, client username, dialect, and open-file count.
- `smb_open_files`: `Get-SmbOpenFile` file ID, session ID, client computer, client username, and path. File contents are not read.

Each supplemental category has status, enumeration_complete, count, records, errors, and raw_output. PowerShell runs noninteractively with terminating errors and a 60-second timeout per provider. Nonzero exit codes, malformed JSON, unavailable commands, access-denied queries, and timeouts are recorded as failed observations, never successful empty results. Successful empty inventories remain successful. For SMB share access, a failure on one share is recorded while successful results for other shares are retained. The nine categories contribute to overall success/partial/failed and completeness. Existing NetAPI/WNet fields remain unchanged; counts.total_records counts all category observations, not deduplicated entities. CIM and WNet observations are not silently merged because provider scope and timing differ. User names, paths, and raw mapping text may be sensitive.

Only one main result and the existing combined `Network Shares_Hash & Timestamp Report.json` are written per run; supplemental sources write no separate files. Windows PowerShell, CIM, net.exe, and the SmbShare module are needed for these supplemental sources; unavailable or access-denied queries are reported without discarding successful observations from other providers. `Get-SmbSession` and `Get-SmbOpenFile` may require administrative rights. No live collection is used to validate permissions beyond the current invocation; status reflects the queried execution context.

## Requirements and installation

- Windows 10/11 or compatible Windows Server.
- Python 3.10+ at `E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe`.
- The existing environment must contain pywin32 modules `win32net`, `win32netcon`, `win32security`, and `win32wnet`. This environment was inspected and has them installed. A51 does not install dependencies or modify the virtual environment.
- If they are missing, install manually into the existing environment, then retry:

```bat
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" -m pip install pywin32
```

The implementation uses the pywin32 WNet wrappers because these documented interfaces are exposed by the installed binding; it does not duplicate their native structures with ctypes. No dependency is installed automatically.

Administrator elevation may provide access to more hosted-share information, but can change which network mappings are visible. UAC cancellation or failure starts no collection. A51 does not bypass UAC. The launcher checks administrator membership before running and, if necessary, uses the standard Windows UAC `runas` verb.

## Double-click use and save location

Double-click [`launch.bat`](./launch.bat). It runs the fixed local inventory without asking which categories to collect. The only interactive collection question is:

> Enter a custom save folder, or press Enter to save in this artifact folder.

Press Enter to save under this A51 folder. Enter an existing custom folder path to save there. If UAC is needed, the save-folder prompt appears after administrator approval, in the elevated PowerShell window. The custom folder must already exist and be accessible; A51 reports invalid or unwritable destinations and does not silently switch to another folder. It always writes a file named `network_shares.json`. If that file already exists, A51 chooses a unique UTC-timestamped filename without asking another question. No existing report is overwritten unless `--overwrite` is explicitly supplied on the command line.

The launcher follows A48's established `%~dp0`, administrator-check, inline PowerShell UAC, argument-file, exit-code, and interactive visibility pattern, adapted to A51. It uses the fixed project Python interpreter, checks required pywin32 imports before elevation, preserves arguments and the caller's working directory through elevation, waits for the collector, and returns its exit code. When launched without arguments and not already elevated, it requests UAC first, then asks for the optional save folder in the elevated PowerShell window; pressing Enter selects the A51 folder. This ensures the path prompt is not hidden behind the UAC transition. Elevated collector stdout/stderr is captured to a temporary log and printed in the original launcher window after the elevated process exits, so collection results, saved path, and output errors are visible alongside the exit code. If output cannot be retrieved, the launcher reports that explicitly. UAC cancellation and elevation-start failures have separate messages. The argument encoder uses `sys.argv[1:]` to exclude Python's `-c` marker while retaining every argument passed by the caller. If Python or pywin32 is missing, it explains the manual remedy and installs nothing. A51 does not import or invoke A48 or another artifact.

## Command-line use

From Command Prompt, quote paths containing spaces:

```bat
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" "E:\FYP Custos Forensic Suite\artifacts\A51 - Network Shares\collector.py" --output-dir "D:\Network Shares_Output"
```

When `--output-dir` is provided, the collector does not prompt. Without it, an interactive terminal prompts for the custom folder; pressing Enter chooses the artifact folder. In a noninteractive direct invocation without `--output-dir`, the artifact folder is the default.

```bat
"E:\FYP Custos Forensic Suite\artifacts\A51 - Network Shares\launch.bat" --output-dir "D:\Network Shares_Output"
```

Explicit replacement is deliberate:

```bat
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" "E:\FYP Custos Forensic Suite\artifacts\A51 - Network Shares\collector.py" --output-dir "D:\Network Shares_Output" --overwrite
```

`--overwrite` replaces only `network_shares.json` in the selected folder. Without it, an existing base report causes a unique timestamped filename to be selected. The launcher owns no save-path prompt; the Python collector owns the single prompt.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | All three categories completed successfully, including valid empty results. |
| `1` | Partial inventory: at least one category was accessible, but an enumeration or field query was incomplete or failed. |
| `2` | Failed inventory or output operation; no category produced an accessible result, or argument/output handling failed. |

The report's top-level `status` uses `success`, `partial`, or `failed`. Each category has its own status and `enumeration_complete`.

## JSON output and reading the result

The UTF-8 report is named `network_shares.json` (or a unique timestamped variant). Arrays of object records have a blank line between individual records to make large reports easier to scan; this remains valid JSON. The report has UTC collection start/end times and local times with numeric UTC offsets. Every share/mapping record also has its own UTC and local observation time.

### A quick guide to understanding a report

Read the report from the outside in:

1. **Check `status` first.** `success` means the categories were collected without a reported failure; `partial` means some collection or record-level information was incomplete; `failed` means no category produced an accessible result or the run could not complete. Then check `enumeration_complete` and each category's own status: the overall result can be partial even when a category's listing finished, for example if a record's optional detail could not be read.
2. **Read `counts` before opening the records.** The three counts are intentionally separate: `hosted_shares` are served by this computer; `connected_resources` are connections visible now to this process; `remembered_mappings` are remembered entries and are not proof of a current connection. A count of zero with category `status: "success"` and `enumeration_complete: true` means that provider returned no records in this execution context. A zero count with failure/incomplete status is not evidence that the category is empty.
3. **Open the matching entry in `categories`.** For example, read `categories.hosted_shares.records` for local shares; do not combine these with either mapping category. `count` is the number of records retained in that category. Each record is an observation; the whole report is not an atomic snapshot.
4. **Read each record as raw value, interpretation, and availability.** Fields ending in `_raw` retain provider values; nearby labels/booleans are the collector's documented interpretation. A null is not zero or false. Use `field_statuses` and `errors` to understand why a value is unavailable, not returned, unsupported, not applicable, or failed. A record can still be useful when one enrichment field has an error.
5. **Interpret shares carefully.** `share_name: "IPC$"` with `share_type: "interprocess_communication"` is an IPC share, not a disk path. A `$` ending indicates a hidden-style name, not by itself an administrative share. `maximum_uses: null` together with `maximum_uses_is_unlimited: true` means the raw maximum value was the documented unlimited sentinel; it is not missing data. `current_uses: 0` is an actual provider-reported zero at observation time.
6. **Interpret mappings carefully.** A record under `connected_resources` is reported in WNet's connected scope. A record under `remembered_mappings` is remembered; `mapping_state: "remembered_not_confirmed_connected"` must not be read as connected. Neither category proves remote reachability or an active SMB session.
7. **Use `providers_attempted`, `limitations`, and errors to qualify conclusions.** These tell you which APIs ran, whether enumeration completed, and what this run could not establish. An empty mapping list describes only the recorded execution account/logon context, not other users or sessions. Timestamps are ISO-8601: `Z` denotes UTC; a local timestamp includes its UTC offset.

For example, if the report says `status: "success"`, `enumeration_complete: true`, `counts.hosted_shares: 5`, and both mapping counts are zero, read this as: five hosted-share records were returned, and the queried connected and remembered WNet scopes returned no records for this execution context. It does **not** mean there are no mappings for other users, and it does not mean remote servers were checked.

Illustrative abbreviated example (invented names and values; no credentials):

```json
{
  "artifact_id": "A51",
  "collection_started_at_utc": "2026-10-11T15:00:00.000000Z",
  "collection_started_at_local": "2026-10-11T20:00:00.000000+05:00",
  "collection_ended_at_utc": "2026-10-11T15:00:01.000000Z",
  "collection_ended_at_local": "2026-10-11T20:00:01.000000+05:00",
  "status": "partial",
  "counts": {
    "hosted_shares": 1,
    "connected_resources": 0,
    "remembered_mappings": 1,
    "total_records": 2
  },
  "categories": {
    "hosted_shares": {
      "status": "success",
      "enumeration_complete": true,
      "count": 1,
      "records": [
        {
          "share_name": "ARCHIVE$",
          "share_type": "disk_tree",
          "special_share": true,
          "administrative_share": true,
          "maximum_uses_raw": 4294967295,
          "maximum_uses": null,
          "maximum_uses_is_unlimited": true,
          "errors": []
        }
      ]
    },
    "connected_resources": {
      "status": "success",
      "enumeration_complete": true,
      "count": 0,
      "records": [],
      "pages": 0,
      "errors": []
    },
    "remembered_mappings": {
      "status": "partial",
      "enumeration_complete": true,
      "count": 1,
      "records": [
        {
          "local_name": "Z:",
          "remote_name": "\\\\fileserver\\archive",
          "enumeration_source": "remembered",
          "mapping_state": "remembered_not_confirmed_connected",
          "errors": []
        }
      ],
      "pages": 1,
      "errors": []
    }
  }
}
```

The example is illustrative only, abbreviated, and not a collected result.

### Every top-level JSON field

| Field | Meaning |
|---|---|
| `artifact_id` | Constant `A51`. |
| `collection_started_at_utc`, `collection_ended_at_utc` | Collection boundaries in UTC ISO-8601, trailing `Z`. |
| `collection_started_at_local`, `collection_ended_at_local` | Same instants in local time with explicit UTC offset. |
| `machine_identity` | `computer_name`, `hostname`, and `identity_source` used for local machine identification. No remote server identity is inferred. |
| `execution_context` | Account/domain when available, account source, `is_elevated`, process ID, session ID, and a note delimiting mapping visibility. Null means the value could not be obtained. |
| `status` | `success`, `partial`, or `failed` across all collection categories. |
| `enumeration_complete` | True only if all three category enumerations completed without incomplete status. A record-field enrichment failure can still make status partial. |
| `providers_attempted` | One provider-result summary for local shares, connected resources, and remembered mappings. |
| `counts` | Separate counts for hosted shares, connected resources, remembered mappings, and their total. Records are not merged across categories. |
| `categories` | Separate outcome objects for `hosted_shares`, `connected_resources`, and `remembered_mappings`. |
| `limitations` | Scope and interpretation cautions included by the collector. |
| `output_path` | Actual absolute output file, including timestamp suffix when selected. |

Each object in `providers_attempted` contains:

| Field | Meaning |
|---|---|
| `provider` | Provider family used. |
| `api` | Exact API(s) and share information level or WNet scope. |
| `status` | Category result: success, partial, or failed. |
| `enumeration_complete` | Whether provider enumeration reached its normal end. |
| `records_returned` | Number of retained records for that category. |
| `pages` | NetAPI pages or WNet enumeration calls; null when not supplied. |
| `reported_total_entries` | NetAPI reported total count; null for WNet categories. |
| `errors` | Provider enumeration errors. |

Each category object contains:

| Field | Meaning |
|---|---|
| `status` | `success`, `partial`, or `failed` for this category. |
| `enumeration_complete` | Whether that API enumeration ended normally. |
| `count` | Number of category records retained. |
| `records` | Share or network-resource objects. |
| `reported_total_entries` | Hosted shares only: NetAPI-reported total; may be null if unavailable. |
| `pages` | Number of pages/calls returned by the provider. |
| `errors` | Category-level errors. Individual enrichment errors remain on affected records. |

### Hosted share record fields

| Field | Meaning |
|---|---|
| `share_name` | Share name as returned by NetAPI. `$` suffix is reported separately; does not itself prove administrative status. |
| `share_type_flags_raw` | Original DWORD share-type bitmask. |
| `share_type_base_value` | Base type bits, or null if unavailable. |
| `share_type` | Verified label: `disk_tree`, `print_queue`, `device`, `interprocess_communication`, or null for unknown/unavailable. |
| `share_type_flags` | Recognized additional flags: `special`, `temporary`. |
| `unknown_share_type_bits_hex` | Unrecognized bits preserved in hexadecimal, or null if raw type unavailable. |
| `hidden_share_name_indicator` | Whether the returned share name ends in `$`; this describes the name convention, not access control. |
| `special_share` | Boolean based on `STYPE_SPECIAL`; null if unavailable. |
| `administrative_share` | Conservative boolean derived from `STYPE_SPECIAL` plus a conventional administrative name; not merely a `$` suffix. |
| `administrative_share_basis` | Explanation of the conservative classification. |
| `local_path` | Backing path when returned. May be empty/not applicable for IPC shares. It is not recursively inspected. |
| `remark` | Share description/comment, preserving empty strings. |
| `current_uses` | Current provider-reported use count; an observation, not historical activity. Zero is meaningful. |
| `maximum_uses_raw` | Original maximum-use value, including the documented `0xFFFFFFFF` unlimited sentinel. |
| `maximum_uses` | Ordinary maximum-use value, or null when the raw value is the unlimited sentinel. |
| `maximum_uses_is_unlimited` | True when the raw sentinel denotes unlimited. |
| `legacy_permissions_value` | Original level-502 `permissions` member. Do not treat it as a complete effective-access calculation. |
| `reserved_value` | Original reserved field if returned. |
| `security_descriptor` | Nested interpreted result below; raw descriptor bytes are never emitted. |
| `information_level` | NetAPI information level, `502`. |
| `provider` | pywin32 NetAPI provider used. |
| `observed_at_utc`, `observed_at_local` | Record observation instant, in UTC and local time with offset. |
| `execution_account` | Account name from collector context, if available. |
| `field_statuses` | Status for local path, security descriptor, SMB extended fields, and intentionally omitted password member. |
| `errors` | Per-share query/interpretation errors. A share remains in output if enrichment fails. |

Nested `security_descriptor` fields:

| Field | Meaning |
|---|---|
| `status` | `available`, `partially_interpreted`, `not_returned_by_provider`, or `unavailable`. |
| `sddl` | SDDL representation of returned descriptor using owner/group/DACL information flags. |
| `owner_sid`, `group_sid` | SID strings when the descriptor permits safe interpretation. |
| `dacl_present` | Whether the security descriptor's control flags say a DACL is present. |
| `dacl_is_null` | True for a present null DACL; this is distinct from an absent DACL. |
| `dacl_ace_count` | Number of DACL ACEs when an ACL is returned; null for absent/null/unreadable DACLs. |
| `interpretation_errors` | SDDL, owner/group, or DACL interpretation errors; they do not remove the share. |

### Connected/remembered resource record fields

| Field | Meaning |
|---|---|
| `scope_value` | Original WNet scope value. |
| `resource_type_value` | Original WNet resource type value. |
| `display_type_value` | Original WNet display-type value. |
| `usage_flags_value` | Original WNet usage bitmask. |
| `local_name` | Local device/mapping name, often a drive letter; may be null. |
| `remote_name` | Provider-reported remote resource path; not proof the server is reachable. |
| `comment` | Provider comment, possibly null or empty. |
| `provider_name` | Network provider name, if returned. |
| `scope`, `resource_type`, `display_type` | Readable labels for the numeric WNet values, or null if no known label. |
| `usage_flags` | Recognized WNet usage labels from the raw bitmask. |
| `enumeration_source` | `connected` or `remembered`; categories are retained separately. |
| `mapping_state` | `reported_connected` for connected scope, otherwise `remembered_not_confirmed_connected`. |
| `also_seen_in_connected_scope` | Whether the same local/remote/provider tuple was also returned from connected scope. It does not collapse either record. |
| `execution_account`, `execution_session_id` | Context needed to interpret visibility. |
| `observed_at_utc`, `observed_at_local` | Record observation time in UTC and local time with offset. |
| `wnet_get_connection_remote_name` | Name returned by `WNetGetConnectionW` for a local device, or null when not applicable/unavailable. |
| `field_statuses.connection_query` | `available`, `not_connected`, `failed`, or `not_applicable`. |
| `errors` | Record-specific WNet query errors; a remembered mapping that is not connected remains a valid record. |

### Values and errors

`null` means unavailable, unknown, not returned, or not applicable as described; it is not the same as zero, `false`, or an empty string. `current_uses: 0`, a false attribute/flag, and `remark: ""` are preserved as actual values. `unsupported`, `access_denied`, `provider_failure`, `missing_or_not_connected`, `not_connected`, `malformed_provider_output`, `pagination_failure`, `pagination_incomplete`, and `buffer_limit_exceeded` identify different provider outcomes. Errors include an operation, explanatory message, and native code where available. A category with no records and successful enumeration is different from a category whose provider failed.

## Coverage table

| Information | API/provider | Meaning | Availability or limitation |
|---|---|---|---|
| Local hosted shares | pywin32 `NetShareEnum`, level 502 | Local share identity, type, remark, uses, path, permission member, and security-descriptor pointer. | Local computer only; resume handle followed; API access/provider limitations appear in status/errors. |
| Share enrichment | pywin32 `NetShareGetInfo`, level 502 | Per-share refresh/enrichment. | Share records remain if a query fails or the share changes/disappears. |
| Security descriptor to SDDL | pywin32 `win32security.ConvertSecurityDescriptorToStringSecurityDescriptor` | SDDL and safely readable owner/group/DACL summaries. | Descriptor may not be returned or conversion may fail. |
| Connected resources | pywin32 `win32wnet.WNetOpenEnum(RESOURCE_CONNECTED)`, `WNetEnumResource`, `WNetCloseEnum`; `WNetGetConnection` for applicable local names | Existing connections visible to current process/logon context. | No global browsing; context-specific; resource buffering is managed by pywin32, with A51 reducing its requested batch after `ERROR_MORE_DATA`. |
| Remembered resources | pywin32 `win32wnet.WNetOpenEnum(RESOURCE_REMEMBERED)`, `WNetEnumResource`, `WNetCloseEnum` | Persistent/remembered resource entries visible to current context. | Not proof of active connection; kept separate from connected list. |
| Local device mapping target | `WNetGetConnectionW` | Current remote name associated with a local device where supported. | Query does not test remote reachability or connect. Not-connected is retained as a state. |
| Execution identity | Windows `GetUserNameW`, process/session APIs, `IsUserAnAdmin` | Account, session/process context, and elevation state. | Does not query any other user/session; values can be unavailable. |
| Machine identity | `COMPUTERNAME`, `socket.gethostname` | Local machine names. | No DNS lookup or remote server identity inference. |
| Supplemental SMB configuration | None in the core collector | No guessed SMB scope, caching, encryption, CA, or ABE properties. | These may be added later only through a verified read-only provider. |

`Get-SmbShare`, `Get-SmbMapping`, `net share`, and `net use` below are validation comparators, not collector dependencies. Their displayed scopes and filtering may differ from NetAPI/WNet results.

## Validation instructions

Use only existing, authorized shares and mappings. Do not create shares, change ACLs, map drives, or disconnect resources to make fixtures.

1. Compare hosted shares with read-only `Get-SmbShare` and `net share`. Check `ADMIN$`, drive administrative shares, IPC shares, and hidden `$`-suffix names where present. These tools may format/filter records differently.
2. Compare supported share configuration with `Get-SmbShare -Name <share>` and inspect the share security descriptor only through read-only APIs. Compare the share DACL separately from the backing folder ACL; do not infer effective access from either alone.
3. Compare mappings with `Get-SmbMapping` and `net use`. Note that WNet connected and remembered scopes are caller-context/provider records and may not exactly equal SMB cmdlet or legacy command views.
4. Run normally and elevated (with the same account where possible); compare `execution_context` fields and explain any drive mappings absent from the elevated context. Never conclude no other user's mappings exist.
5. Verify a successful empty category has `status: success`, `enumeration_complete: true`, and `count: 0`; contrast with a mocked/provider failure which must remain failed or partial.
6. Test NetAPI page/resume handling, buffer growth, repeated-resume protection, and short-result detection with mocked APIs; do not alter live shares.
7. Mock `NetShareGetInfo` access-denied or missing-share errors and confirm the enum record remains with a record-level error.
8. Use in-memory security-descriptor fixtures for SDDL conversion, owner/group, DACL absent, null DACL, and ACL ACE-count interpretation. No real ACL is changed.
9. Mock connected and remembered WNet records separately, including a remembered mapping whose `WNetGetConnection` returns not-connected. Confirm it is not labelled connected. Mock `ERROR_MORE_DATA` and confirm A51 reduces the requested batch, retains returned records, and closes the enumeration handle.
10. Review collector calls to ensure it does not use `RESOURCE_GLOBALNET`, `NetSessionEnum`, `Get-SmbSession`, `Get-SmbOpenFile`, remote file opens, or reachability probes.
11. Press Enter in the launcher prompt to test the default artifact folder. Test a custom existing directory containing spaces, a nonexistent/unwritable directory, and an existing filename. Confirm unique naming and no silent fallback.
12. Parse the output with a UTF-8 JSON parser; verify UTC and local timestamps and blank lines between records.
13. Launch from another working directory; test UAC approval, cancellation, and already-elevated execution manually. Verify forwarded output path, argument quoting, and collector exit code.
14. Confirm A51 runs without importing other artifacts and that A48/other artifact folders remain unchanged. Compare all emitted report fields to this README.

Read-only comparison examples:

```powershell
Get-SmbShare | Select-Object Name, Path, Description, ShareState, ScopeName, EncryptData, FolderEnumerationMode
Get-SmbMapping | Select-Object LocalPath, RemotePath, Status, Persistent
net share
net use
```

PowerShell cmdlets can expose SMB-specific configuration absent from NetAPI level 502, may use different authorization/scope, and may not represent all provider resources. `net share` and `net use` are localized command-line views; they are for human comparison, not parsed by A51.

## Common problems and limitations

| Situation | Explanation/remedy |
|---|---|
| pywin32 import failure | Install pywin32 manually into the configured project `.venv`; the launcher prints the exact command. |
| Access denied or failed local share enumeration | Retry only with appropriate authorization. The report preserves failures and obtained records. |
| Level 503 not supported | A51 uses the verified pywin32 level 502 interface instead. |
| No connected/remembered resources | Means none were returned in this process's queried context; it says nothing about other users or sessions. |
| Remembered mapping is not connected | Expected for a persistent mapping that is not currently active; no connection attempt is made. |
| UAC shows different credential prompt | If another administrator identity is used, mappings may differ; inspect report execution context. |
| Custom output rejected | Choose an existing writable directory. A51 does not create it or fall back. |
| Existing report | A unique filename is chosen automatically; use `--overwrite` only when replacement is intentional. |
| Share DACL is absent/unavailable | NetAPI/provider may not expose it. Do not assume a missing field means unrestricted or denied access. |

Share/mapping providers can change during collection. A successful collection is not an atomic state snapshot, proof of reachability, or proof of effective access. Administrative share names/flags, current-use counts, and cloud/provider labels are observations only.

## Official references

- [NetShareEnum](https://learn.microsoft.com/en-us/windows/win32/api/lmshare/nf-lmshare-netshareenum) — levels, pagination/resume handles, local server behavior, and the distinction from WNet enumeration.
- [NetShareGetInfo](https://learn.microsoft.com/en-us/windows/win32/api/lmshare/nf-lmshare-netsharegetinfo) — per-share levels.
- [SHARE_INFO_502](https://learn.microsoft.com/en-us/windows/win32/api/lmshare/ns-lmshare-share_info_502) — fields and share type flags.
- [Network Share Functions](https://learn.microsoft.com/en-us/windows/win32/netshare/network-share-functions) — `STYPE_SPECIAL`, `STYPE_TEMPORARY`, and share types.
- [WNetOpenEnumW](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetopenenumw) — connected, remembered, and global scope definitions.
- [WNetEnumResourceW](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetenumresourcew) — resource enumeration and `NETRESOURCE` results; pywin32 owns native buffer conversion.
- [WNetCloseEnum](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetcloseenum) — enumeration handle cleanup.
- [WNetGetConnectionW](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetgetconnectionw) — local-device target lookup.
- [NETRESOURCEW](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/ns-winnetwk-netresourcew) — WNet result fields.
- [Get-SmbShare](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbshare) and [Get-SmbMapping](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbmapping) — read-only comparison providers.
- [pywin32 documentation](https://pywin32.readthedocs.io/) — Python Windows bindings used for NetAPI, WNet, and security-descriptor interpretation.
