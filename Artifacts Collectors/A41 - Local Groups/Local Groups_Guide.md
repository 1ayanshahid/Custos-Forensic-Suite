# A41 — Local Groups

A41 collects local Windows security groups and their **direct** members. Its primary source is pywin32 NetAPI: `NetLocalGroupEnum`, `NetLocalGroupGetInfo`, and paginated `NetLocalGroupGetMembers`. A fixed, non-interactive `Get-LocalGroup` call is an independent comparison source and supplies group SIDs that NetAPI's local-group information structures do not expose. Those PowerShell records are kept separately and are never joined to NetAPI records by name.

The collector does not create or modify groups or members. It does not enumerate domain groups, recursively expand nested membership, calculate effective access, authenticate as members, or perform additional SID/name lookups against trusted domains.

The project handbook and Tools & Artifact Details documents at the paths supplied for this project were not accessible in this environment. This implementation follows the explicit A41 scope in the task and the official Windows/pywin32 references below.

Every newly generated timestamp retains its explicit UTC value and includes a companion local-time value. The local value uses the collecting host's configured timezone and an ISO 8601 numeric UTC offset (for example, `+05:00`); UTC remains the unambiguous comparison value. The tagged report was backfilled from its UTC values using the host's configured timezone at update time; it does not establish which timezone was configured during its original collection.

JSON is pretty-printed as UTF-8 with a blank line between consecutive object records in arrays, such as group and member records. The extra whitespace is only for readability; it does not change the JSON data.

## Scope and membership

- **Local groups** are security groups stored on the selected computer. `NetLocalGroupEnum` and `NetLocalGroupGetMembers` receive a null server name, which Microsoft documents as the local computer. The collector does not accept a remote computer target.
- **Domain groups** are maintained by domain controllers. A member name containing a domain/computer component is only the value returned for that direct member; it does not mean A41 queried that domain.
- The collector reads Windows `ProductType`. It proceeds only for `WinNT` workstations and `ServerNT` member/standalone servers. `LanmanNT` domain controllers are rejected; an unknown or unreadable scope is a failure, not an empty local inventory.
- **Direct membership** means the member rows returned for this one local group. If one of those rows is itself a group, its members are not expanded. A direct member list is not a complete group-membership graph, effective permissions, or a logon token.
- Every provider-returned row is retained. A repeated SID/name is not silently deduplicated. Group records from different providers are not merged. The optional provider comparison uses case-insensitive name sets only to flag differences; it does not assign a PowerShell SID to a NetAPI group by display name.
- Empty membership is reported as complete only when a successful first member-enumeration page returns no entries and a zero resume handle. Access denied, a missing group, unsupported levels, invalid provider results, and a failed continuation are not treated as empty membership.
- If member pagination stops after returning rows, those rows remain in `members`; `observed_member_count` is provided and `direct_member_count` is null because the full count is not known. The same rule applies to partially enumerated groups through `observed_group_count` and `complete_group_count`.

## APIs and verified binding behavior

| Operation | Implementation |
|---|---|
| Enumerate local groups | `win32net.NetLocalGroupEnum(None, level, resume_handle)`; level 1 returns names/comments, fallback level 0 returns names. |
| Query group comment | `win32net.NetLocalGroupGetInfo(None, group_name, 1)`. |
| Enumerate each group's direct members | `win32net.NetLocalGroupGetMembers(None, group_name, level, resume_handle)`; level 2 is preferred, followed by levels 1 and 0 only when the current level is unsupported before any page succeeds. |
| Preserve member SID/type/name | Member level 2 returns `sid`, `sidusage`, and `domainandname`; level 1 returns `sid`, `sidusage`, and an unqualified `name`; level 0 returns SID only. |
| Convert a returned SID to text | `win32security.ConvertSidToStringSid`; this formats a supplied SID and does not search for its account name. |
| Obtain group SIDs and independently compare group names | Fixed `Get-LocalGroup` query selects only `Name`, `Description`, and `SID`; its results are a separate output collection. |
| Verify machine scope/name | Read local ProductType registry value and `win32api.GetComputerName()`. |

The installed environment was observed as Python 3.12.10, 64-bit, with pywin32 312. The binding's actual live call shapes and fields were checked: group enumeration returned `(records, total_hint, resume_handle)`, and level-2 member enumeration returned `(records, total_hint, resume_handle)` with SID objects, integer SID-use values, and qualified names. The level-1 `NetLocalGroupGetInfo` result contained `name` and `comment`. The implementation records information levels actually tried/selected in JSON. Other pywin32 or Windows combinations may differ; failures are surfaced.

The NetAPI local-group structures do not include the group SID. A41 does not call `LookupAccountName` or `LookupAccountSid`, because account resolution can consult trusted domains. `Get-LocalGroup` returns group SID values where available; these remain in `supplemental_group_validation.groups`, separate from the primary records. Built-in classification there uses the documented `S-1-5-32-<RID>` BUILTIN domain SID form, never an English group name. NetAPI primary group records therefore show the group SID as unavailable rather than guessing a linkage.

Member level 2's `domainandname` is kept as the provider-returned qualified name. A41 does not perform another lookup to decide whether the name is local, domain-backed, deleted, or reachable. The SID and original SID-use number remain the more useful identity evidence when name resolution is unavailable. Unknown SID-use values are kept numerically and labeled `unknown_provider_sid_type`.

### Information coverage

| Information | API/information level | Meaning | Availability or limitation |
|---|---|---|---|
| Local group names and comments | `NetLocalGroupEnum`, level 1 (`LOCALGROUP_INFO_1`) | Group name and comment from the local group database; groups are retained even when empty. | Level 0 fallback contains names only and is tried only if level 1 is unsupported before enumeration begins. |
| Group description/comment | `NetLocalGroupGetInfo`, level 1 | Read the group's current comment, including a genuinely empty string. | Group remains in output on access denial, disappearance, unsupported level, or malformed response. |
| Group SID and built-in identity | `Get-LocalGroup`, selected `Name`, `Description`, `SID` properties | Independent local-group-provider records and SID-based BUILTIN-domain classification. | Optional provider; records remain separate because primary NetAPI group structures do not expose a SID and cannot be reconciled by name alone. |
| Direct group members | `NetLocalGroupGetMembers`, level 2 (`LOCALGROUP_MEMBERS_INFO_2`) | SID, SID-use value, and provider-returned domain-qualified member name. | Preferred level; every page is requested until resume handle zero or an explicit error. |
| Direct member fallback | `NetLocalGroupGetMembers`, level 1 (`LOCALGROUP_MEMBERS_INFO_1`) | SID, SID-use value, and unqualified member name. | Tried only when the preferred level is unsupported before any page has been collected. |
| SID-only member fallback | `NetLocalGroupGetMembers`, level 0 (`LOCALGROUP_MEMBERS_INFO_0`) | Preserves the member SID without a name or SID-use value. | Last fallback under the same unsupported-before-first-page condition. |
| Member SID text | `ConvertSidToStringSid` | Converts a provider-returned SID value to its string representation. | Does not look up an account or contact a trusted domain; conversion failures are recorded on the retained member row. |
| SID-use label | `SID_NAME_USE` values returned by the member provider | Labels documented integer values such as user, group, alias, deleted account, computer, or well-known group. | Original numeric value is retained; unknown numeric values remain visible and are labeled `unknown_provider_sid_type`. |
| Enumeration pagination | NetAPI resume handles and returned total-entry hint | Resume handle zero establishes successful completion; page counts and timestamps document observations. | Total-entry hints are not treated as authoritative counts. Failed continuation leaves observed rows and makes completeness false. |
| Machine/local-database scope | Local `ProductType` registry value and local computer name | Allows workstations and member/standalone servers; rejects domain controllers and unknown/unreadable roles. | No remote server name is passed to NetAPI. A domain-controller or unverified scope fails before group enumeration. |
| Independent member comparison | `Get-LocalGroupMember` (manual validation only) | A separate reference for selected direct-membership comparisons. | Not invoked by A41; it may resolve names using Windows account authorities and its result is not substituted for NetAPI rows. |

### Official references

- [NetLocalGroupEnum](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netlocalgroupenum) — local target, levels 0/1, resume handles, and page-count behavior.
- [LOCALGROUP_INFO_1](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-localgroup_info_1) — group name and comment.
- [NetLocalGroupGetInfo](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netlocalgroupgetinfo) — level 1 group information.
- [NetLocalGroupGetMembers](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netlocalgroupgetmembers) — levels 0–3, pagination, and return behavior.
- [LOCALGROUP_MEMBERS_INFO_0](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-localgroup_members_info_0) — SID-only member record.
- [LOCALGROUP_MEMBERS_INFO_1](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-localgroup_members_info_1) — SID, SID-use value, and unqualified name.
- [LOCALGROUP_MEMBERS_INFO_2](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-localgroup_members_info_2) — SID, SID-use value, and domain-qualified name.
- [LOCALGROUP_MEMBERS_INFO_3](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-localgroup_members_info_3) — name-only qualified member record; not needed by A41's SID-preserving fallback.
- [ConvertSidToStringSid](https://learn.microsoft.com/en-us/windows/win32/api/sddl/nf-sddl-convertsidtostringsida) — converts a supplied SID into string form without resolving its account name.
- [SID_NAME_USE](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-sid_name_use) — documented numeric SID-use values preserved from member records.
- [Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids) — SID forms and the BUILTIN domain.
- [Get-LocalGroup](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/get-localgroup) and [Get-LocalGroupMember](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/get-localgroupmember) — optional comparison references. The LocalAccounts module is unavailable in 32-bit PowerShell on 64-bit Windows and is not installed on every Windows configuration.
- [pywin32 `win32netgroup.cpp`](https://github.com/mhammond/pywin32/blob/main/win32/src/win32net/win32netgroup.cpp) and [pywin32 NetAPI demo](https://github.com/mhammond/pywin32/blob/main/win32/Demos/win32netdemo.py) — binding call/return conventions used in addition to the Microsoft API contract.

## Requirements and launcher

- Supported environment: Windows workstation or member/standalone server with a conventional local SAM. Domain controllers are out of scope and rejected.
- Python: 64-bit Windows Python 3.10 or newer. Run the project-root `setup_environment.bat` once to create `.venv` and install the pinned dependencies from `requirements-dev-lock.txt`.
- Dependency: pywin32, installed by the project setup script. A41 checks its required imports but does not install packages itself.
- Administrator access is required by the launcher policy. `launch.bat` checks for elevation and uses the standard UAC prompt if necessary. It waits for the elevated launcher, keeps the collector output visible, and propagates exit codes 0/1/2. Approval does not guarantee that all group/member fields can be read.
- PowerShell `Get-LocalGroup` is optional and only provides independent group metadata/SID records. If the command/module is absent, times out, or returns invalid output, the error is reported. NetAPI remains primary. A41 does not call `Get-LocalGroupMember` during collection, avoiding extra account-resolution work; use it as an independent manual comparison when available.

Run the project-root `setup_environment.bat` before the first artifact launcher. It only prepares Python dependencies; it does not install optional external tools or grant administrator permissions.

## Running A41

Double-click `launch.bat`. Without a supplied destination, it prompts for a JSON filename or an existing output folder. Press Enter for a new timestamped JSON file in the A41 artifact folder. Entering an existing folder creates a new timestamped file there.

From this artifact folder, Command Prompt examples:

```bat
launch.bat
launch.bat --output "D:\Case Files\Local Groups.json"
launch.bat --output "D:\Case Files\Local Groups_Output"
launch.bat --output "D:\Case Files\Local Groups.json" --overwrite
```

The collector can also be called directly from this artifact folder:

```bat
..\..\.venv\Scripts\python.exe collector.py --output "D:\Case Files\Local Groups.json"
```

An existing JSON file is never replaced unless `--overwrite` is explicitly supplied. Exit codes are `0` success, `1` partial collection, and `2` failure. A partial result still contains its collected records and errors.

## Files and JSON output

Files created for this artifact:

- `collector.py` — reusable collector, providers, normalization, JSON writer, and command-line entry point.
- `launch.bat` — the only launcher; checks pywin32/admin state and performs inline UAC relaunch.
- `README.md` — this guide.
- `Local Groups-<UTC timestamp>.json` — default output, or a timestamped file under a selected existing directory.

### Top-level JSON fields

| Field | Meaning |
|---|---|
| `artifact_id` | Always `A41`. |
| `local_time_basis` | States that local timestamp fields use the collecting host's configured timezone and include a numeric UTC offset. |
| `collection_started_at_utc`, `collection_ended_at_utc` | UTC collection bounds in ISO 8601 form ending with `Z`. |
| `collection_started_at_local`, `collection_ended_at_local` | Same collection bounds displayed in the host-configured local timezone with numeric UTC offset. |
| `scope` | Target is the local computer only; includes computer name, detected ProductType/classification, and local-SAM scope description. |
| `status` | `success`, `partial`, or `failed`. Success requires complete non-empty group enumeration, complete membership queries, no group errors, and a matching successful supplemental group comparison. |
| `providers` | API/provider names, roles, attempted information levels, pagination observations, and provider status. |
| `group_enumeration_complete` | Whether NetAPI group enumeration reached resume handle zero without error or invalid entries. |
| `group_count` | Compatibility count equal to the number of primary NetAPI group records observed. |
| `observed_group_count` | Primary group records retained, including partial enumeration results. |
| `complete_group_count` | Exact primary group count only when enumeration is complete; otherwise null. |
| `groups` | Primary NetAPI group records with direct members and per-group completeness. |
| `supplemental_group_validation` | Separate `Get-LocalGroup` provider status, selected group records, SIDs, and error. These are not merged into `groups`. |
| `group_set_comparison` | Case-insensitive name-set comparison. Lists names appearing in only one provider; it is not an identity join. |
| `errors` | Scope, provider, enumeration, group, and member-field failures that affect collection. |
| `warnings` | Non-fatal conditions such as successful fallback levels or unavailable optional-provider data. |
| `limitations` | Collection boundaries and cautions applicable to the run. |
| `output_path` | Resolved JSON path added by `collect_local_groups`. |

### Primary group record fields

| Field | Meaning |
|---|---|
| `group_name` | Group name as returned by NetAPI; it is not a SID and is not used to merge provider records. |
| `description` | Group comment, preserving a real empty string. Null means no usable comment was returned. |
| `group_sid`, `group_sid_source`, `group_sid_type` | Null in the primary NetAPI record because the supported NetAPI group structures do not return group SID/type. Supplemental SID data is separate. |
| `builtin_classification` | `not_available` for primary records when no SID is exposed; no name-based inference is performed. |
| `provider` | Primary provider name. |
| `enumeration_information_level`, `metadata_information_level` | NetAPI levels used for the group row and metadata query. Metadata level is null if its query failed. |
| `observed_at_utc`, `observed_at_local` | UTC observation time and the same instant in the host-configured local timezone with numeric UTC offset. |
| `metadata_status` | `available`, `unavailable`, `not_returned_by_information_level`, `partial`, or an error category. |
| `membership_status` | `success` for completed membership pages (including an empty group); `partial` when rows were retained but enumeration stopped; `failed`, `unsupported_information_level`, or `not_started` otherwise. |
| `membership_complete` | True only when that group's member enumeration reached resume handle zero successfully. |
| `direct_member_count` | Count of direct member rows only when membership enumeration is complete; otherwise null. A completed empty group has zero. |
| `observed_member_count` | Number of member rows retained so far, even when enumeration is incomplete. |
| `member_enumeration` | Per-group tried/selected information levels, page details, status, completeness, total hint, and last resume handle. |
| `members` | Every direct member row returned and normalized; no recursive expansion or deduplication. |
| `errors` | Metadata, membership, and member-field errors associated with this group. |

Each group page in `pages` records `information_level`, `entries_read`, `invalid_entries`, `total_entries_hint` (a provider hint, not the count authority), `resume_handle`, and paired `observed_at_utc` / `observed_at_local` timestamps. Member pages record the same fields except `invalid_entries`.

### Direct-member record fields

| Field | Meaning |
|---|---|
| `sid` | Text form of provider SID if it could be converted. SID conversion does not resolve a name. |
| `original_provider_name` | Exact `domainandname` (level 2) or `name` (level 1) value supplied by NetAPI. |
| `resolved_account_name` | Name portion parsed from that provider-returned name; A41 performs no additional account lookup. |
| `domain_or_computer` | Prefix before the first backslash when the provider supplied a qualified name; it is not evidence that the prefix was queried. |
| `qualified_name` | Qualified provider name where one was returned; null for level-1 unqualified names. |
| `sid_type_value` | Original numeric SID-use value where returned; unfamiliar numeric values are preserved. |
| `sid_type_label` | Verified label (`user`, `group`, `domain`, `alias`, `well_known_group`, `deleted_account`, `invalid`, `unknown`, `computer`, `label`, or `logon_session`), `not_returned`, or `unknown_provider_sid_type`. |
| `resolution_status` | `provider_name_available_no_additional_lookup`, `sid_preserved_name_unavailable`, `name_available_sid_unresolved`, `sid_and_name_unavailable`, or `provider_record_invalid`. |
| `provider`, `information_level` | Provider and member structure level used. |
| `observed_at_utc`, `observed_at_local` | UTC time when the containing page was observed and the same instant in the host-configured local timezone with numeric UTC offset. |
| `errors` | SID-conversion or malformed-member-field errors. The member row is retained if it cannot be fully normalized. |

### Supplemental group record fields

Each item in `supplemental_group_validation.groups` contains `group_name`, `description`, `group_sid`, `group_sid_source`, `group_sid_type`, `builtin_classification`, `provider`, `information_level`, and paired `observed_at_utc` / `observed_at_local` timestamps. `builtin_classification` recognizes only the documented `S-1-5-32-<RID>` BUILTIN alias SID form as `built_in_alias`; it does not infer a specific group role from a display name. `group_sid_type.label` identifies the LocalAccounts provider object, not a SID_NAME_USE lookup.

### Values, errors, and interpretation

- `null` means unavailable or not returned; it is not equivalent to an empty string or zero. An empty `description` is preserved as an empty string.
- `total_entries_hint` is provider context only. Use resume-handle completion and the `*_complete` fields to determine whether counts are complete.
- Common error categories include `access_denied`, `unsupported_information_level`, `group_disappeared_or_not_found`, `incomplete_enumeration`, `provider_failure`, `unexpected_provider_result`, `unexpected_provider_record`, `unexpected_provider_field`, `unexpected_provider_value`, `pagination_no_progress`, and `provider_group_set_mismatch`.
- An unresolved/deleted member may still have a SID and SID-use value. A41 retains these rather than requiring a readable account name.
- SID-use `group` does not cause recursive member expansion. `well_known_group` labels the provider's type for that SID; it does not prove local origin.
- A successful membership enumeration is a point-in-time provider result. The host can change while A41 collects groups and members.

Illustrative primary-group excerpt (synthetic, no real account identities):

```json
{
  "group_name": "Example Operators",
  "description": "",
  "group_sid": null,
  "membership_status": "success",
  "membership_complete": true,
  "direct_member_count": 1,
  "observed_member_count": 1,
  "members": [
    {
      "sid": "S-1-5-21-100-200-300-1001",
      "original_provider_name": "LAB-PC\\ExampleUser",
      "resolved_account_name": "ExampleUser",
      "domain_or_computer": "LAB-PC",
      "qualified_name": "LAB-PC\\ExampleUser",
      "sid_type_value": 1,
      "sid_type_label": "user",
      "resolution_status": "provider_name_available_no_additional_lookup"
    }
  ]
}
```

Illustrative incomplete group excerpt: `membership_complete: false`, `direct_member_count: null`, and `observed_member_count: 1` means one row was collected, but the full membership count is unknown.

## Validation

Development-time fixture tests used fake providers and made no Windows group, account, or membership changes. All 13 fixture tests passed before the test file was removed at the user's request. The test source is not shipped, so those fixtures cannot be rerun from this artifact folder.

For manual live comparisons, run A41 and inspect `Get-LocalGroup` shortly afterward:

```powershell
Get-LocalGroup | Select-Object Name, Description, SID
```

Compare a selected direct membership with:

```powershell
Get-LocalGroupMember -Name "Administrators" |
    Select-Object Name, SID, ObjectClass, PrincipalSource
```

`Get-LocalGroupMember` may resolve names through Windows account authorities. This is a validation reference only; A41 does not invoke it or use its resolved names as a substitute for NetAPI member records.

Command Prompt provides secondary, localized/formatted references:

```bat
net localgroup
net localgroup "Administrators"
```

Do not parse `net localgroup` output in the collector. Compare group names and descriptions, and compare member SIDs as well as names where available. Check the same machine close together in time. Membership changes, access controls, localization, and provider name resolution can explain differences; report them rather than silently treating providers as interchangeable.

Manual authorized lab checks should also include launching from a different current directory, a destination path containing spaces and `&`, UAC approval/cancellation, already-elevated launch, and return-code preservation. Confirm that no groups, members, accounts, permissions, or policies changed. Do not manufacture cases by modifying real groups or memberships.

## Common limitations and remedies

- **Missing pywin32:** rerun the project-root `setup_environment.bat`; the artifact launcher never installs dependencies.
- **Access denied:** approve UAC if appropriate. Some group/member access checks may still deny data while elevated; A41 preserves an error and does not report an inaccessible group as empty.
- **PowerShell provider unavailable:** `Get-LocalGroup` comparison/SID data will be unavailable; NetAPI records remain, with an explicit warning and partial status because cross-provider SID comparison could not be performed.
- **Unsupported information level:** the collector attempts the documented lower fallback before any page has been accepted. A failure after pagination has started makes the enumeration incomplete; collected rows remain.
- **Provider mismatch:** name-set differences are reported. The two providers' records are preserved separately and are not merged by display name.
- **No group SID in primary record:** this is a NetAPI structure limitation, not a failed SID conversion. Check the separate `Get-LocalGroup` validation records for SID data.
- **Changed/disappeared group:** a group enumerated initially is retained even if its later metadata or member query fails. A changing group may produce a partial, non-atomic observation.
