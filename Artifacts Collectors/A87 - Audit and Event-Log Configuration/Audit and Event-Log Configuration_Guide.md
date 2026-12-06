# A87 - Audit and Event-Log Configuration

A87 is a standalone, read-only collector of local Windows system audit
policy, selected supporting policy configuration, and locally registered
event-channel configuration. It collects **configuration**, not Security,
System, Application, or other event records. It does not depend on any other
Custos collector or saved artifact output.

> Reference-material note: the uploaded nine-artifact guide named in the task
> was not available in the workspace or supplied files that could be opened
> for this implementation. Field semantics below are therefore tied to the
> installed Windows interfaces and the official Microsoft references at the
> end of this README. This limitation is not concealed.

## What the observations mean

Audit policy says which classes of successful or failed activity Windows is
configured to audit. A **category** groups one or more **subcategories**.
Subcategory GUIDs are the stable comparison keys; localized display names
can differ between Windows languages and releases. A87 queries current
system audit policy, not every per-user policy, a domain policy definition,
or an earlier policy state.

An event channel is a registered destination/configuration for events. A87
enumerates all local registered channel names the provider exposes, including
Admin, Operational, Analytic, and Debug types. A configured or enabled channel
does not prove that events were generated, retained, or available at the time
of an incident. A87 does not read channel files or event records.

The computer is queried sequentially. The report is an observation, not an
atomic snapshot or a policy/channel-change timestamp. On domain-joined
systems, domain management may influence local effective policy; A87 does
not contact a domain controller or infer the originating Group Policy Object.
The narrow registry observation is supporting context only, not proof of
effective policy or its source.

## Providers and requirements

The collector uses Python `ctypes` against documented Windows APIs:

* Audit policy: `AuditEnumerateCategories`,
  `AuditEnumerateSubCategories`, `AuditLookupCategoryNameW`,
  `AuditLookupSubCategoryNameW`, `AuditQuerySystemPolicy`, and `AuditFree`
  from Advapi32.
* Event channels: `EvtOpenChannelEnum`, `EvtNextChannelPath`,
  `EvtOpenChannelConfig`, `EvtGetChannelConfigProperty`, and `EvtClose`
  from Wevtapi.
* Context: `NetGetJoinInformation` and `NetApiBufferFree`; read-only registry
  access for `SCENoApplyLegacyAuditPolicy` and the time-zone identifier.

Native audit allocations and Event Log handles are released in `finally`
blocks. Property buffers are sized using the documented
`ERROR_INSUFFICIENT_BUFFER` response. Only the documented channel property
IDs 0 through 20 are used. The collector does not call
`EvtSetChannelConfigProperty` or `EvtSaveChannelConfig`.

No third-party Python packages, tools, Windows features, or downloads are
required. Use the existing interpreter:

```text
E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe
```

Administrator access can help with audit and channel visibility but does not
guarantee every query will succeed. The audit query requires the relevant
audit-policy access (for example, `SeSecurityPrivilege` or
`AUDIT_QUERY_SYSTEM_POLICY` access). Access denied and unsupported values are
reported as errors/statuses, never converted to `false`, zero, or empty
strings.

## Launch and destination

Double-click or run this launcher from Command Prompt, even with a different
current directory:

```bat
"E:\FYP Custos Forensic Suite\artifacts\A87 - Audit and Event-Log Configuration\launch.bat"
```

The batch file checks the administrator token and, if necessary, requests
standard Windows UAC approval using an inline PowerShell relaunch. Collection
starts only in the elevated process. Cancelling UAC stops collection. The
launcher uses the project's existing Python interpreter and does not install
or repair dependencies.

After elevation, unless `--output-dir` was supplied, the launcher asks only:

> Enter a custom save folder, or press Enter to save in this artifact folder.

Press Enter to use the A87 folder. To pass a destination and skip the prompt:

```bat
"E:\FYP Custos Forensic Suite\artifacts\A87 - Audit and Event-Log Configuration\launch.bat" --output-dir "E:\Lab Results\Audit Configuration"
```

When invoked directly, the collector also supports:

```bat
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" "E:\FYP Custos Forensic Suite\artifacts\A87 - Audit and Event-Log Configuration\collector.py" --output-dir "E:\Lab Results\Audit Configuration"
```

Direct Python invocation does not elevate or prompt. The output folder is
created if needed; an invalid or unwritable destination is an explicit
failure. If either standard filename already exists, A87 selects a matched
UTC-stamped pair, optionally adding a numeric suffix. Existing results are
not overwritten. `--overwrite` explicitly opts into replacing the standard
pair:

```bat
"E:\FYP Custos Forensic Suite\artifacts\A87 - Audit and Event-Log Configuration\launch.bat" --output-dir "E:\Lab Results\Audit Configuration" --overwrite
```

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | Collection completed with success status. |
| 1 | Partial collection; inspect section/property errors and completeness. |
| 2 | Collection failed or the output could not be written. |
| 3 | Launcher/provider/interpreter unavailable; collection did not start. |
| 4 | UAC approval was cancelled; collection did not start. |

## Output files

Both reports are generated from the same normalized in-memory dataset:

1. `audit_event_log_configuration.json` (or a matching timestamped name)
   contains the structured report.
2. `audit_event_log_configuration_readable.txt` (or the matching readable
   timestamped name) presents the same records and values for review.

JSON is UTF-8, indented, valid JSON, and includes a blank line between
complete audit-subcategory records and between complete event-channel
records. The readable report gives each record a heading, puts property
details on separate lines, and adds a blank separator after each record.
Spacing is formatting only; it does not omit or merge records.

No original XML or CSV files are generated. The reports include output paths,
provider methods, observation timestamps, counts, completion flags, errors,
status, and interpretation limitations.

## Coverage table

| Information | API/property | Meaning and units | Availability or limitation |
|---|---|---|---|
| Audit category/subcategory identities | `AuditEnumerateCategories`, `AuditEnumerateSubCategories` | GUID identities; display labels from `AuditLookup*NameW` | Names are localized. A failed category/subcategory enumeration marks the inventory incomplete. |
| System audit flags | `AuditQuerySystemPolicy`; `AUDIT_POLICY_INFORMATION.AuditingInformation` | Raw DWORD; documented audit success/failure flags | Requires audit-policy read access. Failures retain the enumerated GUID and do not mean auditing is disabled. |
| Advanced-audit override setting | HKLM `...\Control\Lsa\SCENoApplyLegacyAuditPolicy` | Raw registry value/type; DWORD 1 suppresses legacy category-level policy application | Supporting context, not proof of effective policy or originating GPO. Missing key/value differs from explicit 0. |
| Domain and host context | `NetGetJoinInformation`, Windows identity/platform APIs | Join-state enum, machine/account, OS and architecture strings | Local observation only; does not identify the policy source or contact a domain controller. |
| Channel list | `EvtOpenChannelEnum`, `EvtNextChannelPath` | Local channel names | All registered names returned by the local provider; enumeration failure yields an incomplete inventory. |
| Enabled/type/isolation/publisher/classic/access | `EvtChannelConfigEnabled` through `EvtChannelConfigAccess` | Verified Boolean, UInt32, or String `EVT_VARIANT` values | Per-channel access denial, missing channels, nulls, and unexpected types remain explicit. |
| Log retention, auto-backup, maximum size and backing path | `EvtChannelLoggingConfigRetention`, `AutoBackup`, `MaxSize`, `LogFilePath` | Boolean settings, UInt64 bytes, path string | Maximum is configured limit, not current size; path is not expanded or checked. |
| Publishing settings | `EvtChannelPublishingConfig*` and `EvtChannelPublishingConfigFileMax` | Provider's UInt32/UInt64 codes/masks, GUID, and buffer settings | Level/keywords/control/buffer/latency/clock/SID properties queried for Analytic/Debug; FileMax is queried for all channel types. |
| Publisher list | `EvtChannelPublisherList` | String array | A successful empty list differs from a denied or unsupported property. |
| Collection time | Python UTC/local clock and Windows time-zone registry name | ISO-8601 UTC (`Z`) and local timestamps with numeric UTC offsets | Observation timestamps only; sequential observations are not atomic. |

## JSON field and subfield dictionary

The following describes every top-level field and all emitted nested
structures. Fields not returned by Windows are `null` where a value would
otherwise be expected; a per-property `status` or `error` distinguishes
unavailable from an explicit false, zero, empty string, or empty list.

### Report-level fields

| Field | Meaning |
|---|---|
| `artifact_id` | Constant `A87`. |
| `source_mode` | Live local audit-policy and event-channel configuration. |
| `scope` | Local machine only; this is not an event-history acquisition. |
| `host_context` | `computer_name`; execution `execution_account`; OS `windows_version` and `windows_release`; `architecture`; `collector_process_bits`; actual `time_zone_identifier`; `local_observation_time`; nullable `elevated`; `domain_join`. |
| `host_context.domain_join` | `status`; numeric `join_status`; readable `join_status_name`; `domain_joined` (true only when NetGetJoinInformation reports domain); and `domain_or_workgroup_name`. On API failure, contains a structured `error`. |
| `collection_timestamps` | Start/end UTC ISO-8601 timestamps (`Z`); start/end local ISO-8601 timestamps with numeric UTC offsets; `time_zone_identifier`; `observation_note`. These are not change times. |
| `providers` | `native_api_status`, selected `audit_policy` and `event_channels` methods, and `fallbacks_used` (empty because no command fallback is selected). |
| `audit_policy` | Audit provider, method, requested scope, status, enumeration/query/name completeness, observed counts, subcategory `records`, section `errors`, and query time bounds. |
| `supporting_policy_observations` | The separately sourced advanced-audit override registry observation and a limitation string. |
| `event_channels` | Event provider, method, requested scope, enumeration and configuration completeness, count, channel `records`, section `errors`, query time bounds, and status. |
| `counts` | Number of category GUIDs, audit subcategory records, and channel records observed. Partial counts are not guaranteed complete totals. |
| `enumeration_completeness` | Separate booleans for category/subcategory enumeration, audit-policy queries, event-channel enumeration, and channel configuration property coverage. |
| `overall_status` | `success`, `partial`, or `failed`; see Status interpretation below. |
| `errors` | Top-level provider-initialization errors. More detailed errors are in their section, record, or property. |
| `limitations` | Explicit interpretation/coverage limits. |
| `output_paths` | Absolute paths to the JSON and readable report. |

### Audit subcategory record

Each `audit_policy.records[]` item contains:

| Field | Meaning |
|---|---|
| `category_guid`, `category_name` | Parent category identity and localized display name. |
| `subcategory_guid`, `subcategory_name` | Stable subcategory GUID and localized display name. |
| `provider` | Audit policy query API. |
| `observation_time` | `utc` and local time with offset for this record's query. |
| `policy.status` | `success` or `query_failed`. A failed query does not mean auditing is disabled. |
| `policy.auditing_information` | Original unsigned flag value returned by `AuditQuerySystemPolicy`. |
| `policy.auditing_information_hex` | Same original flags in eight-digit hexadecimal. |
| `policy.value_context` | States that the value came from a successful `AuditQuerySystemPolicy` observation and is interpreted as observed system policy, not as an input to a policy-setting function. |
| `policy.set_input_semantics` | For raw value `0`, explains that `POLICY_AUDIT_EVENT_UNCHANGED` is the meaning when zero is supplied to `AuditSetSystemPolicy`; it is not used as the state interpretation of this query. Null for other values. |
| `policy.state` | Query-state interpretation: `no_auditing`, `success_only`, `failure_only`, `success_and_failure`, or `unknown_flags`. Raw query values `0` and `4` both represent no success/failure auditing in the observed state; their raw values remain distinct. |
| `policy.success_auditing`, `policy.failure_auditing` | Boolean for recognized query states; false/false for raw values `0` and `4`, null for unknown combinations or query failure. |
| `policy.unknown_bits` | Hex flags preserved; zero for recognized values. |
| `policy.returned_subcategory_guid`, `policy.returned_category_guid` | GUIDs returned in `AUDIT_POLICY_INFORMATION` for cross-check against the requested/enumerated identities. |
| `errors[]` | Name lookup/query errors and returned-GUID discrepancies associated with this record. |

The `AUDIT_POLICY_INFORMATION` documentation cautions that
`AuditingInformation` meanings depend on which function uses the structure.
A87 records this value specifically as a successful
`AuditQuerySystemPolicy` result. For that observed-state interpretation, raw
`0` is reported as `no_auditing` (success=false, failure=false), consistent
with the independent `auditpol /get` validation that showed “No Auditing”.
Raw `4` (`POLICY_AUDIT_EVENT_NONE`) is also reported as no auditing. The
original integer and hexadecimal value are retained so these two provider
values remain distinguishable. Separately, raw `0` means
`POLICY_AUDIT_EVENT_UNCHANGED` when supplied as an input to
`AuditSetSystemPolicy`; that set-operation instruction is explicitly
identified in `set_input_semantics` and is never applied to the query result.
A87 never calls a policy-setting API. Unknown combinations retain their raw
integer/hex flags but do not receive guessed boolean meanings.

### Supporting policy observation

`supporting_policy_observations.advanced_audit_policy_override` contains:

* `key_path` and `value_name`: the exact queried HKLM location and
  `SCENoApplyLegacyAuditPolicy`.
* `registry_view`: the 64-bit registry view was requested.
* `status`: `observed`, `not_present`, or `query_failed`.
* `registry_type`, `raw_value`: provider type and original returned value.
* `normalized_value`: true/false only for a DWORD 1/0; otherwise null.
* `interpretation`: enabled override, override not enabled by this value, raw
  unrecognized value/type, or no explicit value at the queried path.
* `observation_time`; and `error` if a read failed.

This value is not substituted for the native audit-policy query and does not
identify a GPO or prove effective policy. A missing value is not the same as
an explicit zero.

### Event-channel record and properties

Each `event_channels.records[]` record contains the original `name`, provider,
`observation_time`, `configuration_open_status`, numeric `channel_type_code`,
readable `channel_type_name`, `properties`, and record `errors[]`.

The provider's documented type codes are 0 Admin, 1 Operational, 2 Analytic,
and 3 Debug. For Admin/Operational channels, A87 queries common and logging
properties, publisher list, and the documented FileMax property. For
Analytic/Debug channels, it also queries the remaining documented publishing
properties. If the channel type cannot be read,
those type-dependent properties are marked not queried rather than assigned
invented values.

Every queried property is represented by a `properties` entry keyed by the
field name below. Its subfields are:

* `property_id`: documented `EVT_CHANNEL_CONFIG_PROPERTY_ID`.
* `status`: `success`, `null`, `type_mismatch`, `access_denied`,
  `channel_disappeared`, `unsupported`, `unsupported_or_invalid_property`,
  `query_failed`, `unsupported_variant_representation`,
  `not_applicable_by_documented_channel_type`, or
  `not_queried_channel_type_unavailable`.
* `expected_variant_type`: expected native `EVT_VARIANT` type.
* `exact_integer_encoding`: `base10_string` for successfully decoded UInt64
  values; otherwise null. This ensures JavaScript and other JSON consumers do
  not round values above 2^53.
* `variant_type`, `variant_type_value`: returned type name and original
  numeric type flags (including array bit).
* `is_array`, `count`: original array indicator/count where returned.
* `raw_value`: copied provider value without pointer addresses. For UInt64,
  exact decimal digits are emitted as a JSON string.
* `value`: normalized interpretation only where type-checked. UInt64 values
  are decimal strings; Boolean fields
  are normalized only from a Boolean variant containing 0 or 1. Unknown enum
  codes remain available in `raw_value`; an unverified label is not invented.
* `interpretation_warning`: mismatch, unknown enum, or decode limitation.
* `error`: native error object for a property query failure, otherwise null.
  When present it includes `provider`, numeric `code`, hexadecimal `hex`,
  `name` when recognized, and localized Windows `message`.

| Field (property ID) | Documented expected type | Meaning / interpretation |
|---|---|---|
| `enabled` (0) | Boolean | Configured enabled flag; not proof that events exist. |
| `isolation` (1) | UInt32 | Raw code plus Application (0), System (1), or Custom (2) label when recognized. |
| `channel_type` (2) | UInt32 | Raw code plus Admin/Operational/Analytic/Debug label when recognized. |
| `owning_publisher` (3) | String | Provider name that defined the channel. |
| `classic_event_log` (4) | Boolean | Provider's classic-channel indicator. |
| `access` (5) | String | Channel access/security descriptor text; not a proof the collector can read it. |
| `retention` (6) | Boolean | Original channel retention setting; preserved separately from auto-backup. `true` means do not overwrite old records when full; `false` permits overwrite behavior. |
| `auto_backup` (7) | Boolean | Original automatic-backup-on-full setting; not merged with retention. The provider value is reported, not treated as proof a backup exists. |
| `max_size_bytes` (8) | UInt64 | Configured maximum log size in bytes, not current file size or retained event count. `raw_value` and `value` are exact base-10 strings to avoid JSON consumer rounding. |
| `log_file_path` (9) | String | Configured backing path; A87 does not expand variables or test path/file access. |
| `publishing_level` (10) | UInt32 | Original publishing level code. |
| `publishing_keywords` (11) | UInt64 | Original keyword mask as an exact base-10 string to avoid JSON consumer rounding. |
| `publishing_control_guid` (12) | Guid | Provider control GUID string. |
| `publishing_buffer_size` (13) | UInt32 | Configured buffer size value; provider unit/meaning is not inferred beyond the property name. |
| `publishing_min_buffers` (14) | UInt32 | Configured minimum buffer count. |
| `publishing_max_buffers` (15) | UInt32 | Configured maximum buffer count. |
| `publishing_latency` (16) | UInt32 | Configured latency value; raw provider value retained. |
| `publishing_clock_type` (17) | UInt32 | Original clock type code; no unverified mapping is applied. |
| `publishing_sid_type` (18) | UInt32 | Original SID type code; no unverified mapping is applied. |
| `publisher_list` (19) | String array | Registered provider list; a successful empty array remains `[]`. |
| `publishing_file_max` (20) | UInt32 | Original FileMax publishing property value; queried for every channel type where the API exposes it. |

`EVT_VARIANT` low type bits are checked against the expected property type;
the array bit is preserved separately. A null variant is `status: null`, not
a failed query. UInt64 values are emitted as exact decimal strings, not JSON
numbers, to prevent precision loss in consumers that use IEEE-754 numbers.

## Status and unavailable values

* **success** means the enumeration and selected queries completed without
  reported coverage errors. A successful empty inventory is distinct from a
  failed enumeration.
* **partial** means identities or some configuration were obtained but one
  or more enumerations, labels, policy queries, property queries, or
  interpretations were incomplete. Inspect the record/property status and
  error details.
* **failed** means both principal configuration sources could not be
  initialized/queried. A failed provider does not imply disabled auditing,
  absent channels, or an empty system.
* `false`, `0`, `""`, and `[]` are valid returned values and are kept as
  distinct values. `null`, `query_failed`, `access_denied`, unsupported or
  type mismatch statuses, and not-applicable properties are not equivalent.

`channel_count` and subcategory counts are observed counts only when the
corresponding enumeration says it completed. Per-property failures do not
discard the channel identity.

## Illustrative examples (not collected evidence)

The following simplified record illustrates shapes only; GUIDs and values
are fictional and are not claims about this computer.

```json
{
  "category_guid": "00000000-0000-0000-0000-000000000001",
  "category_name": "Example category (localized)",
  "subcategory_guid": "00000000-0000-0000-0000-000000000002",
  "subcategory_name": "Example subcategory (localized)",
  "provider": "AuditQuerySystemPolicy",
  "policy": {
    "status": "success",
    "auditing_information": 3,
    "auditing_information_hex": "0x00000003",
    "state": "success_and_failure",
    "success_auditing": true,
    "failure_auditing": true,
    "unknown_bits": "0x00000000"
  }
}
```

Equivalent readable excerpt:

```text
Audit subcategory 1: Example subcategory (localized)
  Category GUID: 00000000-0000-0000-0000-000000000001
  Category name: Example category (localized)
  Subcategory GUID: 00000000-0000-0000-0000-000000000002
  Policy.status: success
  Policy.state: success_and_failure
  Policy.success_auditing: true
  Policy.failure_auditing: true

----------------------------------------------------------
```

Illustrative channel property (fictional):

```json
{
  "name": "Example-Provider/Operational",
  "channel_type_code": 1,
  "channel_type_name": "Operational",
  "properties": {
    "enabled": {
      "property_id": 0,
      "status": "success",
      "expected_variant_type": "Boolean",
      "variant_type": "Boolean",
      "raw_value": 1,
      "value": true
    },
    "max_size_bytes": {
      "property_id": 8,
      "status": "success",
      "expected_variant_type": "UInt64",
      "variant_type": "UInt64",
      "exact_integer_encoding": "base10_string",
      "raw_value": "1048576",
      "value": "1048576"
    },
    "publishing_level": {
      "property_id": 10,
      "status": "not_applicable_by_documented_channel_type",
      "expected_variant_type": "UInt32",
      "raw_value": null,
      "value": null
    }
  }
}
```

Equivalent readable excerpt:

```text
Event channel 1: Example-Provider/Operational
  Channel type code: 1
  Channel type name: Operational
  enabled:
    status: success
    raw_value: 1
    value: true
  max_size_bytes:
    status: success
    raw_value: 1048576
    value: 1048576
  publishing_level:
    status: not_applicable_by_documented_channel_type

----------------------------------------------------------
```

## Accuracy checking

A87 does not change audit policy, channels, registry values, services, or
logs. Never use `auditpol /set`, `/clear`, or `/restore` for validation.

1. Run A87 and, close in time, collect the independent read-only auditpol
   CSV view:

   ```bat
   auditpol /get /category:* /r
   ```

   Compare by subcategory GUID where present, not only localized text.
   `auditpol` and native APIs can have different presentation/scope and the
   CSV headers/display names can be localized. Do not assume their fields
   are identical or parse translated human-readable output as if it were
   invariant.

2. For selected channels, obtain the read-only XML configuration:

   ```bat
   wevtutil.exe gl "Microsoft-Windows-WinRM/Operational" /f:xml
   ```

   Replace the sample with an actual `name` from A87. Compare only fields
   that both providers document. Review the channel in Event Viewer
   (Applications and Services Logs > channel Properties) as another
   independent observation. Investigate differences rather than selecting
   whichever value looks plausible.

3. Use fixtures/mocks for disabled/enabled states, zero/false versus missing
   registry values, not-applicable channel properties, Unicode/localized
   names, unknown enum/flag values, access denial, unsupported property
   errors, insufficient buffers, enumeration interruption, and provider
   failure. Never change actual policy or channels to make test cases.

4. Validate that native Boolean variants are only rendered as booleans,
   sizes and keyword masks remain exact decimal strings, enum codes are preserved,
   query failures never become false/zero, native buffers and handles close
   on every path, JSON parses, and the readable output agrees with the JSON.

5. Run the focused regression test for raw audit-policy value zero from
   Command Prompt:

   ```bat
   "E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" -m unittest discover -s "E:\FYP Custos Forensic Suite\artifacts\A87 - Audit and Event-Log Configuration" -p "test_audit_policy_zero_semantics.py" -v
   ```

   It uses a fixture only and does not query or change Windows audit policy.

6. Test default and custom output folders, paths containing spaces,
   timestamped collision handling, `--overwrite`, launcher behavior from a
   different working directory, and UAC approval/cancellation/already
   elevated cases. UAC interactions require manual Windows validation.

No live comparison should be interpreted as an atomic snapshot: values can
change between A87, auditpol, wevtutil, and Event Viewer.

## Explicit exclusions and interpretation cautions

A87 does not collect EVTX files or event records; recover historical policy
or channel configuration; enumerate remote hosts or domain controllers;
collect all per-user audit settings; export broad security policy; test the
existence/readability of configured log paths; or infer incident activity.
It never enables/disables logging, changes policy/registry/channel settings,
clears or archives logs, starts tracing, restarts a service, generates events,
or opens/copies event-log contents.

An enabled audit subcategory/channel is a configuration observation, not
proof of generated evidence. A disabled or missing configuration field is
not proof that no relevant activity occurred in the past. Maximum size is
not current file size or retained event count; retention and auto-backup are
separate provider properties, not guaranteed retention periods.

## Official Microsoft references

* [AuditEnumerateCategories](https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditenumeratecategories)
* [AuditEnumerateSubCategories](https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditenumeratesubcategories)
* [AuditLookupCategoryNameW](https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditlookupcategorynamew)
* [AuditLookupSubCategoryNameW](https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditlookupsubcategorynamew)
* [AuditQuerySystemPolicy](https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditquerysystempolicy)
* [AUDIT_POLICY_INFORMATION and auditing flags](https://learn.microsoft.com/windows/win32/api/ntsecapi/ns-ntsecapi-audit_policy_information)
* [AuditFree](https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditfree)
* [EvtOpenChannelEnum](https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtopenchannelenum)
* [EvtNextChannelPath](https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtnextchannelpath)
* [EvtOpenChannelConfig](https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtopenchannelconfig)
* [EvtGetChannelConfigProperty](https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtgetchannelconfigproperty)
* [EVT_CHANNEL_CONFIG_PROPERTY_ID values and property types](https://learn.microsoft.com/windows/win32/api/winevt/ne-winevt-evt_channel_config_property_id)
* [EVT_VARIANT](https://learn.microsoft.com/windows/win32/api/winevt/ns-winevt-evt_variant)
* [EVT_VARIANT_TYPE](https://learn.microsoft.com/windows/win32/api/winevt/ne-winevt-evt_variant_type)
* [EVT_CHANNEL_TYPE](https://learn.microsoft.com/windows/win32/api/winevt/ne-winevt-evt_channel_type)
* [EVT_CHANNEL_ISOLATION_TYPE](https://learn.microsoft.com/windows/win32/api/winevt/ne-winevt-evt_channel_isolation_type)
* [Event channel manifest schema](https://learn.microsoft.com/windows/win32/wes/eventmanifestschema-channeltype-complextype)
* [Getting and setting a channel's configuration properties](https://learn.microsoft.com/windows/win32/wes/getting-and-setting-a-channel-s-configuration-properties)
* [auditpol get and CSV report output](https://learn.microsoft.com/windows-server/administration/windows-commands/auditpol-get)
* [wevtutil](https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil)
* [NetGetJoinInformation](https://learn.microsoft.com/windows/win32/api/lmjoin/nf-lmjoin-netgetjoininformation)
* [Microsoft guidance for SCENoApplyLegacyAuditPolicy](https://learn.microsoft.com/windows-server/windows-security/security-auditing-settings-not-applied-when-deploy-domain-based-policy)
