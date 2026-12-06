# A84 - BITS Transfer Jobs

A84 is a standalone, read-only collector for **currently existing local
Background Intelligent Transfer Service (BITS) jobs**. It uses Windows
PowerShell's structured `BitsTransfer` provider and saves job metadata and the
associated file list. It does not import or call another Custos collector,
require a RAM image, download tools, or install Python packages.

> Reference note: the requested uploaded nine-artifact collection guide was
> not accessible in the available workspace during implementation. This
> README therefore grounds property meanings and limitations in the installed
> Windows provider and the official Microsoft references linked below.

## What BITS evidence does and does not mean

BITS transfers files in the background. Windows and applications commonly use
it for legitimate updates and other transfers. A job, name, URL, state, or
error is not by itself evidence of malicious activity.

This collector queries the **live BITS job inventory**. It is not a complete
history of past transfers. Jobs removed from the service may no longer be
visible. A URL does not prove that the remote resource was reached, a byte
count does not prove destination contents remain, and a `Transferred` state
does not prove that a downloaded file was later used.

A84 makes no BITS changes. It does not create, resume, suspend, cancel,
complete, remove, or reconfigure jobs; add files; trigger transfers; open
local or remote file contents; execute notification commands; perform DNS
lookups/network probes; start or restart BITS intentionally; impersonate job
owners; or query remote computers.

## Provider and verified environment

### Selected method

The collector runs a fixed, embedded Windows PowerShell 5.1-compatible script
through `powershell.exe` using a subprocess argument list and `shell=False`.
The script uses:

- `Get-Service BITS` to observe service state without starting it.
- `Get-Module -ListAvailable BitsTransfer` to inspect the installed module.
- `Get-BitsTransfer -AllUsers` for the requested all-user inventory.
- `Get-BitsTransfer` as a **clearly labeled current-user fallback only if**
  all-user enumeration fails.
- `Get-CimInstance Win32_OperatingSystem` and Windows identity APIs for
  execution context.
- Explicit property-by-property reads of documented/known `BitsJob` and
  file values, with per-property status and nested `FileList` records.

The installed provider on the implementation system was Windows PowerShell
5.1.26100.9549 with BitsTransfer module 2.0.0.0 on Windows 11 Pro; BITS was
already running. `Get-BitsTransfer` was available and accepts `-AllUsers`.
The module's default formatted view showed `JobId`, `DisplayName`,
`TransferType`, `JobState`, and `OwnerAccount`. The captured successful
BitsTransfer 2.0.0.0 report supplied for this review confirms one real
`Custos-BITS-Test` record with one file and the provider's actual property
names and raw values. It showed `OwnerAccount` serialized as an object with a
`Value` string, `NotifyCmdLine` as a two-item list, and
`TransferCompletionTime` as `/Date(-62135596800000)/`. These observed values
are the basis for the corrections; the captured report is not overwritten by
this change. An earlier unelevated all-user probe returned `E_ACCESSDENIED`;
the collector preserves that failure and labels any successful fallback as
current-user-only. Runtime reports identify the installed Windows build,
PowerShell/module version, service state, and returned provider property
names.

The supplied BitsJob property list also included `InternalErrorCode`,
`ErrorCondition`, `TransientErrorCount`, `RetryTimeout`, `RetryInterval`,
`MaxDownloadTime`, `Dynamic`, and policy/security-related fields. A84 keeps
selected non-secret extra values in `provider_specific_properties`, separate
from standardized BITS fields. It does not alias similarly named properties
without documented equivalence:

| Observed provider property | Standard field not inferred | Reason |
|---|---|---|
| `InternalErrorCode` | `ErrorCode` | BITS documents error code retrieval through `IBackgroundCopyError`; the BitsJob property name alone does not establish the same code domain. |
| `TransientErrorCount` | `ErrorCount` | BITS `GetErrorCount` counts transfer attempts that resulted in errors, with specific caveats; a transient-only named value is not assumed equivalent. |
| `RetryTimeout` | `NoProgressTimeout` | BITS `GetNoProgressTimeout` has a documented retry-window meaning and seconds unit; no equivalence to this BitsJob property has been verified. |
| `RetryInterval` | `MinimumRetryDelay` | BITS `GetMinimumRetryDelay` is a documented minimum wait in seconds; the provider property's name does not prove identical semantics or units. |
| `ErrorCondition` | `ErrorContext` | `ErrorContext` remains read from its own provider property; no equivalence with `ErrorCondition` is assumed. |

The extra fields above remain raw with property-read statuses, and a warning
identifies each unverified near-match. Sensitive/unreviewed data such as
custom headers and certificate material is not copied into the extension
dictionary.

BITS COM APIs such as `IBackgroundCopyJob::GetProgress`, `GetTimes`,
`GetOwner`, `GetProxySettings`, and `IBackgroundCopyFile` are documented by
Microsoft. A84 does **not** add a second COM provider: the PowerShell
BitsTransfer module already returns `BitsJob` objects and associated file
metadata for the chosen method, and a supplemental COM layer would introduce
duplicate, non-atomic reads without a demonstrated local need. When a
property is not exposed by the actual `BitsJob`/file object, A84 records it
as unsupported rather than assuming COM access succeeded.

The PowerShell provider talks to BITS through Microsoft’s module/COM
implementation. BITS may be activated by provider activity on systems where
it is demand-started. A84 does not explicitly start the service: it checks
the current service state and skips enumeration unless BITS is already
`Running`. All-user visibility requires sufficient administrator access;
administrator elevation still does not guarantee every property is readable.

### Requirements and manual setup

- Supported local Windows installation with the Windows PowerShell
  `BitsTransfer` module and BITS service.
- Existing project interpreter:
  `E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe`.
- Administrator approval is requested by the launcher to enable
  `Get-BitsTransfer -AllUsers`. No dependency installation or feature
  activation is attempted by A84.
- If all-user enumeration is denied, the collector tries `Get-BitsTransfer`
  for the launcher execution account. If that succeeds, results are marked
  `partial`, `actual_scope: current_user_fallback`, and
  `all_users_enumeration_succeeded: false`. They are never represented as
  all-user results.

## Launching and saving reports

Double-click or run from Command Prompt, including when the current working
directory is elsewhere:

```bat
"E:\FYP Custos Forensic Suite\artifacts\A84 - BITS Transfer Jobs\launch.bat"
```

The launcher checks the administrator token. If needed, it requests standard
Windows UAC approval; cancellation or failure stops collection. When elevated,
the launcher asks only:

> Enter a custom save folder, or press Enter to save in this artifact folder.

Press Enter to save in:

```text
E:\FYP Custos Forensic Suite\artifacts\A84 - BITS Transfer Jobs
```

Use a custom path by entering it at the prompt, or skip the prompt with
`--output-dir`:

```bat
"E:\FYP Custos Forensic Suite\artifacts\A84 - BITS Transfer Jobs\launch.bat" --output-dir "E:\Lab Results\BITS"
```

If either standard output file already exists, A84 chooses a matching UTC
timestamped pair, for example
`bits_transfer_jobs_20261013T230000Z.json` and
`bits_transfer_jobs_readable_20261013T230000Z.txt`. It never silently
overwrites existing results. `--overwrite` explicitly permits replacing the
standard pair:

```bat
"E:\FYP Custos Forensic Suite\artifacts\A84 - BITS Transfer Jobs\launch.bat" --output-dir "E:\Lab Results\BITS" --overwrite
```

Direct Python use does not request UAC; it is useful only when the caller
already has the intended token:

```bat
"E:\FYP Custos Forensic Suite\.venv\Scripts\python.exe" "E:\FYP Custos Forensic Suite\artifacts\A84 - BITS Transfer Jobs\collector.py" --output-dir "E:\Lab Results\BITS"
```

Options:

- `--output-dir DIR`: destination directory. Relative paths are resolved from
  the current working directory. The directory is created if needed; an
  invalid destination fails without fallback.
- `--overwrite`: allow replacement of the standard two filenames.
- `--help`: show command-line help.

Exit codes:

| Code | Meaning |
|---|---|
| `0` | All-user query and requested record details succeeded. |
| `1` | Partial coverage, such as current-user fallback, property/file errors, or unsupported requested properties. |
| `2` | Collection/query/output failure. A failed query is not an empty successful result. |
| `3` | Launcher prerequisite/admin-check failure or unavailable elevated relaunch. |
| `4` | UAC approval was cancelled; collection did not start. |

## Output files and formatting

1. `bits_transfer_jobs.json` — UTF-8, indented JSON report.
2. `bits_transfer_jobs_readable.txt` — human-readable report generated from
   the same normalized data.

JSON includes one blank line between complete job objects. This whitespace
does not affect JSON parsing. The readable report numbers each job, lists
associated files under explicit `File n` headings, places fields on separate
lines, and ends each job with a blank line and separator. File-list errors
remain visible; a failed file query is never silently turned into a confirmed
empty list.

Each observed job appears once. Jobs are not merged by display name, URL, or
owner. Each associated provider file entry is retained in provider order and
has a parent job ID and provider record index. Counts are observed records,
not guaranteed system totals when coverage is partial.

## Reading the JSON fields

### Report fields

| Field | Meaning |
|---|---|
| `artifact_id` | Selected artifact identifier `A84`. |
| `source_mode` | `live local Windows BITS metadata`. No image-file source is used. |
| `host` | Computer name, OS architecture label, Windows caption, version, and build where available. |
| `execution_context` | PowerShell account name and SID, administrator-token result, and PowerShell process architecture. This describes the collector, not the job owner. |
| `enumeration` | Requested scope, actual scope, all-user success, per-attempt status/count/error, and provider method. |
| `collection_start_utc`, `collection_end_utc` | Collector run bounds in UTC. |
| `collection_start_local`, `collection_end_local` | Collector run bounds with local numeric UTC offsets. |
| `local_time_zone` | Windows configured `TimeZoneKeyName`, or runtime fallback when available. |
| `provider` | PowerShell version, BitsTransfer module version/path, Windows build details, BITS service/module states, and `all_users_enumeration_succeeded`. |
| `per_query_timestamps_utc` | Start/end time of the PowerShell provider operation, if it returned them. |
| `status` | `success`, `partial`, or `failed`. |
| `enumeration_complete` | True only when all-user enumeration succeeded. It does not promise every field or historical job was available. |
| `record_details_complete` | False if reported records contain field/file errors or unsupported fields. |
| `field_availability` | Counts of actual provider property statuses across observed records; file properties use `file.` prefixes and provider-specific extras use `provider.`. `derived` normalized values retain the original provider status in `provider_status`. |
| `normalization_warnings` | Actionable issues where a provider value was returned but could not be normalized, an offset was absent, or a provider-specific property was deliberately not equated to a documented BITS field. The raw value remains in the record. |
| `counts.observed_job_records` | Number of normalized job records returned. |
| `counts.observed_file_records` | Number of normalized file records. |
| `counts.records_with_file_list_failure` | Jobs whose file list was not successfully obtained. |
| `jobs` | Array of independent job records; zero entries are meaningful only alongside successful query status. |
| `errors` | Enumeration, per-job, per-file-list, or field errors with scope/job references where available. Provider/HRESULT `error_code` values remain raw; BITS job transfer codes are separately in `jobs[].error.code`. |
| `diagnostics` | Separate PowerShell stderr lines; these are not mixed into provider JSON parsing. |
| `limitations` | Interpretation, scope, historical, privacy, and consistency caveats. |
| `output_paths` | Actual paired output paths, including timestamped names after collisions. |

### Job record fields

| Field | Meaning |
|---|---|
| `job_id` | BITS job GUID/identifier. Do not infer an earlier removed job from its absence. |
| `display_name`, `description` | Provider strings. Treat as untrusted text that can contain sensitive or misleading content. |
| `owner.sid`, `owner.name` | SID only when the provider separately exposes `OwnerSID`; account name normalized from a string `OwnerAccount` or its `Value` member. Original `OwnerAccount` remains unchanged under `provider_fields`. No SID is inferred from a name. Owner account is context, not proof of the human who initiated a job. |
| `owner.sid_status`, `owner.name_status`, `owner.status` | Availability states; owner may be unresolved or SID may be unsupported by this PowerShell object. |
| `job_type.raw`, `job_type.name`, `job_type.status` | Original provider value plus verified Download/Upload/UploadReply interpretation. Unknown numeric/name values remain explicit. |
| `state.raw`, `state.name`, `state.status` | Original state plus interpretation from the documented `BG_JOB_STATE` enumeration. Jobs are not filtered by state. |
| `priority.raw`, `priority.name`, `priority.status` | Original priority plus documented Foreground/High/Normal/Low interpretation where recognized. |
| `progress.files_total`, `progress.files_transferred` | Provider job-level file counts. These are counts, not content verification. |
| `progress.bytes_total`, `progress.bytes_transferred` | Objects containing `raw`, normalized `bytes`, and `status`; units are bytes. `BG_SIZE_UNKNOWN` is represented with `bytes: null` and `status: unknown_total`, never as an enormous file size. |
| `progress.observed_at_utc` | Time the job data was materialized by this query, not a historical transfer timestamp. |
| `times.creation_time` | `raw`, normalized `iso`, `utc`, `local`, and `status`. PowerShell `/Date(milliseconds)/` values are milliseconds from the Unix epoch and are decoded as UTC, then converted to the machine's local zone with its explicit offset. An ISO value without an offset remains unconverted. Provider meaning is BITS job creation. |
| `times.modification_time` | BITS job last-modified/bytes-transferred time. Not a filesystem timestamp. |
| `times.transfer_completion_time` | Time job entered `Transferred` state, not proof the client acknowledged or used the files. The observed PowerShell `DateTime.MinValue` serialization (`/Date(-62135596800000)/`) is reported as `status: not_set`, `completion_status: not_completed`, and null normalized dates, not as a real completion date. |
| `times.meanings` | Text definitions of the three provider time fields. |
| `error.code`, `error.context` | Original provider error code and context where available. |
| `error.description`, `error.context_description` | Provider descriptions; may be absent or localized/provider-specific. |
| `error.count` | BITS-reported transfer error count where exposed; Microsoft notes it may not equal every transient/error-state transition. |
| `configuration.minimum_retry_delay_seconds` | `MinimumRetryDelay` only when this exact provider property is present; documented BITS unit is seconds. Not inferred from similarly named properties. |
| `configuration.no_progress_timeout_seconds` | `NoProgressTimeout` only when this exact provider property is present; documented BITS unit is seconds. Not inferred from `RetryTimeout`. |
| `configuration.retry_interval` | Exact provider `RetryInterval` value, preserved raw without equating it to `MinimumRetryDelay` or inventing unit/meaning. |
| `configuration.proxy_usage` | Raw provider value and documented Preconfig/NoProxy/Override/Autodetect name if recognized. |
| `configuration.proxy_list`, `proxy_bypass_list` | Provider proxy settings. May reveal internal hostnames or addresses; credential-like text is redacted. |
| `configuration.notification_flags` | Original provider notification flags; not executed or rewritten. |
| `configuration.notification_command`, `notification_parameters` | Split from the provider's two-element `NotifyCmdLine` structure (program, parameters), as defined by BITS command-line notification semantics. Raw structure remains in `provider_fields.NotifyCmdLine`. A84 never runs them; recognized key/value secret patterns are redacted. Arbitrary text is not guaranteed secret-free. |
| `configuration.notification_command_status`, `notification_parameters_status` | `available`, `empty`, `unsupported`, `query_failed`, or `normalization_failed` for the corresponding portion of the provider structure. |
| `configuration.upload_reply_file_name`, `upload_reply_url` | Upload-reply metadata when provider exposes it. Non-applicable values are marked in `field_status`. |
| `field_status` | For every selected job property, provider status such as `available`, `unsupported`, `query_failed`, `not_applicable`, or `derived`. `available` with null is exposed as a normalized `empty` value, distinct from an absent/unsupported field. `derived` includes the original `provider_status` and source. |
| `available_provider_property_names` | Actual public property names present on the provider job object. The observed BitsTransfer 2.0.0.0 object included names such as `RetryTimeout`, `TransientErrorCount`, `ErrorCondition`, and `InternalErrorCode`; their presence is not proof they mean the similarly named standardized fields. |
| `provider_specific_properties` | Values of selected non-secret provider properties not mapped to standard BITS fields, kept raw and separate. `InternalErrorCode`, `TransientErrorCount`, `RetryTimeout`, and `RetryInterval` are not substituted for `ErrorCode`, `ErrorCount`, `NoProgressTimeout`, or `MinimumRetryDelay` without verified equivalence. Sensitive/unreviewed properties such as custom headers and certificate material are not added to this list. |
| `provider_specific_property_status` | Provider read state for each preserved provider-specific property. |
| `normalization_warnings[]` | Per-record warning objects. `kind` categorizes the issue, `field` names the affected standard/provider field, `message` gives the next interpretation step, optional `provider_property` names an unverified near-match, and optional `file_index` identifies a file record. At report level, `job_id` identifies the record. |
| `files_status` | Status/error while obtaining the job's associated file list. |
| `files` | Every returned associated file record, not only the first one. |
| `errors` | Job-level enrichment or file-list errors; useful job data is retained when possible. Provider error codes are preserved where returned. Clear provider messages may be categorized as `access_denied`, `job_disappeared`, or `service_unavailable`; otherwise they remain `query_failure`. The original provider error type/message is retained. |
| `observed_at_utc` | Job record observation time; not job creation/modification/completion time. |
| `provider_fields` | Original selected property values before normalized interpretations. Explicit secret-bearing properties are not selected. |

### File record fields

| Field | Meaning |
|---|---|
| `parent_job_id` | Job to which this provider file record belongs. |
| `provider_record_index` | Zero-based position in the returned file list; not a permanent file identifier. |
| `remote_name` | Provider's remote name. It may be a URL or another provider-supported name; A84 does not resolve/contact it. |
| `local_name` | Provider's local destination for downloads or local source for uploads. A84 does not open it. |
| `bytes_total`, `bytes_transferred` | Raw and normalized per-file byte quantities and status. Unknown total is null, not a sentinel-sized file. |
| `is_completed` | Provider completion indicator, if exposed. It does not verify the content exists or was used. |
| `file_ranges` | Provider range metadata if exposed; otherwise marked unsupported. |
| `field_status` | Property availability/query status for each selected file value. Provider `available` but malformed counts produce `normalization_failed` warnings rather than being called unsupported. |
| `provider_fields` | Original selected file property values. |
| `normalization_warnings` | File-specific normalization warning objects; also represented in the parent job and report-level warning lists with the file index. |
| `observed_at_utc` | Query observation time. |
| `errors` | File-specific errors when returned. A failed whole-list query is on the parent job's `errors` and `files_status`. |

### Status and value conventions

- `available`: provider property was read; zero, `false`, an empty string, an
  empty list, or null is preserved as returned.
- `unsupported`: the property is not present on this provider object.
- `query_failed`: the property getter/enrichment raised an error.
- `empty`: the provider property was read successfully but returned null or
  an empty value; this is distinct from `unsupported`. The original status
  remains under `field_status`, while normalized scalar values report
  `empty` instead of implying that the property was unavailable.
- `normalization_failed`: a returned value could not be parsed without loss;
  the original provider value remains available and an actionable warning is
  included in both reports.
- `derived`: a normalized value was separated from another documented
  provider structure. Its raw provider status and source are retained.
- Error records retain provider/HRESULT `error_code` values when exposed.
  A clear provider message may add a category such as `access_denied`,
  `job_disappeared`, or `service_unavailable`; unknown/localized messages
  remain `query_failure` rather than being guessed.
- `not_applicable`: a known field does not apply to this job type.
- `owner_unresolved`: the provider did not yield usable owner context.
- `unknown_value`: numeric or textual enum value is retained but not mapped to
  a documented interpretation.
- `sentinel`: a recognized date sentinel outside the completion-time field;
  no date is invented.
- `not_set`: the observed .NET `DateTime.MinValue` value for completion time;
  no completion date is emitted.
- `normalization_failed`: a returned date/count/structure could not be
  interpreted safely. This is distinct from an unsupported provider property.
- `available_without_offset`: parseable provider timestamp has no timezone
  offset. A84 does not guess local/UTC.
- For PowerShell `/Date(milliseconds)/` timestamps, the integer milliseconds
  are interpreted from the Unix epoch in UTC. Reports include explicit UTC
  and system-local ISO values with offsets; the exact source string remains in
  `raw`.
- For ISO timestamps that lack an offset, only the original parsed ISO value
  is retained; `utc` and `local` remain null and a warning explains why.
- The BITS transfer-completion property is meaningful as the time the job
  entered `Transferred`. The .NET `DateTime.MinValue` serialization observed
  from the PowerShell provider (`/Date(-62135596800000)/`) is treated as
  `not_set`/`not_completed` instead of a fabricated completion timestamp.
  This interpretation is tied to this observed serialization placeholder,
  not a blanket assumption that every early date is unset.
- `unknown_total`: provider's `BG_SIZE_UNKNOWN` sentinel; normalized `bytes`
  is null.
- `null` is never automatically interpreted as zero, empty, false, success,
  or proof that a field did not exist.
- `success` means all-user enumeration succeeded and selected job/file details
  had no reported issues. `partial` includes current-user fallback, field
  gaps, or errors while retaining usable records. `failed` means no successful
  enumeration result was obtained; it is not an empty successful inventory.

## BITS states, types, progress, and interpretation

The `BG_JOB_TYPE` values are Download (remote to local), Upload (local to
remote), and UploadReply (upload plus reply file). Upload job progress applies
to upload files; BITS exposes separate reply progress in its COM API, which
the selected PowerShell wrapper may not expose. That limitation is not filled
with a guessed value.

The documented job states are:

| State | Meaning |
|---|---|
| Queued | Waiting to run; a transferring job may return to Queued after user logoff. |
| Connecting | BITS is attempting a connection. |
| Transferring | BITS reports transfer activity. |
| Suspended | Job is paused/suspended. Kept in inventory. |
| Error | Non-recoverable error state. Kept with available error fields. |
| TransientError | Recoverable error state; retry may be pending. |
| Transferred | Job data transfer completed; the client may still need to acknowledge it. |
| Acknowledged | Client acknowledged completion. A prior job may be removed after this state. |
| Cancelled | Provider reports cancellation; retained if returned. |

Unknown future state values are kept in `state.raw`, with `name: null` and
`status: unknown_value`. Priority and proxy usage follow Microsoft
enumerations; unmapped values are preserved, not guessed.

Job and file byte counts are unsigned byte quantities. BITS defines
`BG_SIZE_UNKNOWN` as the unknown total sentinel. Its unsigned 64-bit integer
is parsed and retained exactly; floating-point byte values are rejected as
lossy. `bytes_transferred` and file counts can change during enumeration;
BITS data is not an atomic cross-job snapshot.

## Sensitive data handling

A84 does not request credentials, proxy passwords, tokens, private keys, or
unrelated file contents. Explicit credential-bearing properties are excluded.
Credential-like `key=value` or `key:value` patterns and URL user/password
segments are redacted in provider text and diagnostics. Redaction is
pattern-based; arbitrary descriptions, URLs, proxy lists, and notification
strings could still contain sensitive data. Protect output files accordingly.
Terminal output includes only status, counts, output paths, and sanitized
error summaries; it does not print job URLs, descriptions, or file paths.

## Illustrative example

The following is synthetic documentation only, not a collected observation.
It illustrates a Download job with two associated files. `raw` values and
status objects are retained alongside normalized units/interpretations.

```json
{
  "artifact_id": "A84",
  "status": "success",
  "enumeration": {
    "requested_scope": "all local users via Get-BitsTransfer -AllUsers",
    "actual_scope": "all_users",
    "all_users_enumeration_succeeded": true
  },
  "jobs": [

    {
      "job_id": "11111111-2222-3333-4444-555555555555",
      "display_name": "Example update",
      "description": "Synthetic example",
      "owner": {
        "sid": null,
        "sid_status": "unsupported",
        "name": "CONTOSO\\example",
        "name_status": "available",
        "status": "available"
      },
      "job_type": {"raw": "Download", "name": "Download", "status": "available"},
      "state": {"raw": "Transferring", "name": "Transferring", "status": "available"},
      "priority": {"raw": "Normal", "name": "Normal", "status": "available"},
      "progress": {
        "files_total": 2,
        "files_transferred": 0,
        "bytes_total": {"raw": 3072, "bytes": 3072, "status": "available"},
        "bytes_transferred": {"raw": 1024, "bytes": 1024, "status": "available"},
        "observed_at_utc": "2026-10-13T18:00:00.0000000+00:00"
      },
      "times": {
        "creation_time": {
          "raw": "2026-10-13T17:00:00+00:00",
          "iso": "2026-10-13T17:00:00+00:00",
          "utc": "2026-10-13T17:00:00Z",
          "status": "available_with_offset"
        },
        "modification_time": {
          "raw": "2026-10-13T17:30:00",
          "iso": "2026-10-13T17:30:00",
          "utc": null,
          "status": "available_without_offset"
        },
        "transfer_completion_time": {
          "raw": null, "iso": null, "utc": null, "status": "unavailable"
        },
        "meanings": {
          "creation_time": "BITS job creation time.",
          "modification_time": "BITS job last modified or bytes-transferred time.",
          "transfer_completion_time": "Time the job entered the Transferred state."
        }
      },
      "error": {
        "code": null,
        "context": null,
        "description": null,
        "context_description": null,
        "count": 0
      },
      "configuration": {
        "minimum_retry_delay_seconds": 600,
        "no_progress_timeout_seconds": 1209600,
        "retry_interval": null,
        "proxy_usage": {"raw": "Preconfig", "name": "Preconfig", "status": "available"},
        "proxy_list": null,
        "proxy_bypass_list": null,
        "notification_flags": 0,
        "notification_command": null,
        "notification_parameters": null,
        "upload_reply_file_name": null,
        "upload_reply_url": null
      },
      "files_status": {"status": "available", "error": null},
      "files": [
        {
          "parent_job_id": "11111111-2222-3333-4444-555555555555",
          "provider_record_index": 0,
          "remote_name": "https://updates.example.invalid/one.bin",
          "local_name": "C:\\Lab\\one.bin",
          "bytes_total": {"raw": 1024, "bytes": 1024, "status": "available"},
          "bytes_transferred": {"raw": 1024, "bytes": 1024, "status": "available"},
          "is_completed": true,
          "file_ranges": null,
          "field_status": {},
          "provider_fields": {},
          "observed_at_utc": "2026-10-13T18:00:00.0000000+00:00",
          "errors": []
        },
        {
          "parent_job_id": "11111111-2222-3333-4444-555555555555",
          "provider_record_index": 1,
          "remote_name": "https://updates.example.invalid/two.bin",
          "local_name": "C:\\Lab\\two.bin",
          "bytes_total": {"raw": 2048, "bytes": 2048, "status": "available"},
          "bytes_transferred": {"raw": 0, "bytes": 0, "status": "available"},
          "is_completed": false,
          "file_ranges": null,
          "field_status": {},
          "provider_fields": {},
          "observed_at_utc": "2026-10-13T18:00:00.0000000+00:00",
          "errors": []
        }
      ],
      "errors": [],
      "observed_at_utc": "2026-10-13T18:00:00.0000000+00:00",
      "provider_fields": {}
    }
  ]
}
```

Equivalent readable presentation (synthetic; illustrative only):

```text
Job record 1
  Job ID: 11111111-2222-3333-4444-555555555555
  Display name: Example update
  Owner: CONTOSO\example (SID unavailable)
  Type: Download
  State: Transferring
  Priority: Normal
  Progress: 1,024 / 3,072 bytes; 0 / 2 files transferred
  Creation time: 2026-10-13T17:00:00Z (BITS job creation time)
  Modification time: 2026-10-13T17:30:00 (no offset supplied; UTC not inferred)
  File 1
    Remote name: https://updates.example.invalid/one.bin
    Local name: C:\Lab\one.bin
    Bytes: 1,024 / 1,024; completion indicator: true
  File 2
    Remote name: https://updates.example.invalid/two.bin
    Local name: C:\Lab\two.bin
    Bytes: 0 / 2,048; completion indicator: false
  ------------------------------------------------------------------------
```

The actual readable file prints the complete normalized field content and
provider fields with additional indentation; it does not omit fields to make
records shorter.

## Coverage table

| Information | Provider/API | Meaning and units | Availability or limitation |
|---|---|---|---|
| OS/version/build | `Win32_OperatingSystem` CIM provider | Local OS identifying strings | Query failure is reported; does not imply BITS is unavailable. |
| Module/version | Windows PowerShell `Get-Module BitsTransfer` | Installed module version and path | Missing module prevents BITS query. |
| BITS service state | `Get-Service BITS` | Current SCM state | A84 does not start it; non-Running state stops enumeration. |
| Requested job list | `Get-BitsTransfer -AllUsers` | Existing jobs exposed across users | Requires admin; access denied triggers labeled current-user fallback. |
| Fallback job list | `Get-BitsTransfer` | Jobs of the collector account only | Never equivalent to all-user coverage; overall status is partial. |
| Identity/description/type/state | `BitsJob` properties; BITS job APIs | IDs, names, owner account, type, state | Selected PowerShell properties only; owner SID may be unsupported. |
| Progress | `BitsJob`/`BG_JOB_PROGRESS` | Files and bytes | Bytes in bytes; unknown total is `BG_SIZE_UNKNOWN`. |
| BITS times | `BitsJob`/`BG_JOB_TIMES` | Created, modified, entered Transferred | Original string retained; no offset guessed; sentinel/invalid values explicit. |
| Error data | `BitsJob`/`IBackgroundCopyJob::GetError`, `GetErrorCount` | Code, context, description and count | Properties can be unsupported or unavailable depending on job/provider version. |
| Retry configuration | `BitsJob` and BITS job methods | Delay/timeout, seconds where documented | Raw provider fields retained; unsupported properties identified. |
| Proxy configuration | `IBackgroundCopyJob::GetProxySettings`/BitsJob fields | Mode, proxy list, bypass list | May reveal internal network information; recognized credentials redacted. |
| Notifications | BitsJob properties | Flags, program, parameters | Never executed; arbitrary text may be sensitive. |
| File list | `BitsJob.FileList`, `IBackgroundCopyFile` equivalents | Remote/local names and progress | Multiple files retained; failed list query reported on job. No remote or local file is opened. |
| Collection timestamps | Local Python clock | Query boundaries and observation times | Separate from BITS job's own times and progress state. |
| Owner name/SID | BitsJob provider fields | Account context associated with job | Not identity of the human operator; no remote/domain lookup is attempted. |
| BITS history | Not queried | Past jobs/removed jobs | Not supported by live `Get-BitsTransfer`; database recovery is outside scope. |

## Validation and manual comparison

Automated tests use synthetic provider payloads and mocked subprocess results.
They do not create or modify BITS jobs. No live job existed for the current
account during implementation, so actual populated file-property parsing
could not be independently compared here. An unelevated all-user query was
observed to fail with `E_ACCESSDENIED`; an unelevated current-user query
succeeded with zero jobs. No elevated/UAC path was exercised.

After running A84, compare its report with a read-only observation made close
in time:

```powershell
Get-BitsTransfer -AllUsers |
    Select-Object JobId, DisplayName, Description, OwnerAccount, TransferType, JobState,
        FilesTotal, FilesTransferred, BytesTotal, BytesTransferred, CreationTime,
        ModificationTime, TransferCompletionTime
```

Inspect file entries for a selected job in PowerShell without opening any
file contents:

```powershell
$job = Get-BitsTransfer -AllUsers | Select-Object -First 1
$job.FileList | ForEach-Object {
    $_ | Select-Object RemoteName, LocalName, BytesTotal, BytesTransferred, IsCompleted
}
```

PowerShell and A84 observations can differ if jobs progress, change, or are
removed between queries. Do not resume, suspend, cancel, complete, or create
jobs to make a fixture. For controlled validation, use existing authorized
jobs and compare their IDs, states, files, and byte counts without contacting
their URLs or accessing file contents.

Common outcomes:

- `module_unavailable`: Windows PowerShell BitsTransfer module is absent.
- `service_not_running`/`service_unavailable`: A84 records state and does not
  start BITS.
- `all_users_enumeration_failed`: inspect UAC/admin state; current-user
  fallback, if successful, is clearly marked partial.
- `provider_timeout`: local provider invocation exceeded the bounded timeout.
- `provider_invalid_json` or `provider_invalid_schema`: provider serialization
  failed validation; output is not represented as an empty inventory.
- File-list errors: the job stays in `jobs`, with the provider error code and
  the observed message/category separately recorded. A failed list is never
  represented as a confirmed empty file list.
- `field_availability`: inspect unsupported/query-failed counts before
  interpreting absent values.
- Existing outputs: a timestamped pair is used unless `--overwrite` was
  explicitly provided.

## Limits and future boundary

Job queries and property reads are not an atomic snapshot. A job can change,
disappear, or advance while collection runs. A disappearing job/property
error is retained with the job record where the provider returned it.
PowerShell property availability depends on Windows and BitsTransfer module
versions. Even successful all-user enumeration cannot prove no jobs or
historical transfers were missed. BITS history/database recovery,
deleted-job reconstruction, event-log acquisition, and file-content
acquisition are separate future capabilities and are not implemented.

## Official Microsoft references

- [Get-BitsTransfer](https://learn.microsoft.com/en-us/powershell/module/bitstransfer/get-bitstransfer)
- [IBackgroundCopyJob interface](https://learn.microsoft.com/en-us/windows/win32/api/bits/nn-bits-ibackgroundcopyjob)
- [IBackgroundCopyFile interface](https://learn.microsoft.com/en-us/windows/win32/api/bits/nn-bits-ibackgroundcopyfile)
- [BG_JOB_TYPE](https://learn.microsoft.com/en-us/windows/win32/api/bits/ne-bits-bg_job_type)
- [BG_JOB_STATE](https://learn.microsoft.com/en-us/windows/win32/api/bits/ne-bits-bg_job_state)
- [BG_JOB_PRIORITY](https://learn.microsoft.com/en-us/windows/win32/api/bits/ne-bits-bg_job_priority)
- [BG_JOB_PROXY_USAGE](https://learn.microsoft.com/en-us/windows/win32/api/bits/ne-bits-bg_job_proxy_usage)
- [BG_JOB_PROGRESS](https://learn.microsoft.com/en-us/windows/win32/api/bits/ns-bits-bg_job_progress)
- [BG_JOB_TIMES](https://learn.microsoft.com/en-us/windows/win32/api/bits/ns-bits-bg_job_times)
- [IBackgroundCopyJob::GetOwner](https://learn.microsoft.com/en-us/windows/win32/api/bits/nf-bits-ibackgroundcopyjob-getowner)
- [IBackgroundCopyJob::GetErrorCount](https://learn.microsoft.com/en-us/windows/win32/api/bits/nf-bits-ibackgroundcopyjob-geterrorcount)
- [IBackgroundCopyJob::GetMinimumRetryDelay](https://learn.microsoft.com/en-us/windows/win32/api/bits/nf-bits-ibackgroundcopyjob-getminimumretrydelay)
- [IBackgroundCopyJob::GetNoProgressTimeout](https://learn.microsoft.com/en-us/windows/win32/api/bits/nf-bits-ibackgroundcopyjob-getnoprogresstimeout)
- [IBackgroundCopyJob::GetTimes](https://learn.microsoft.com/en-us/windows/win32/api/bits/nf-bits-ibackgroundcopyjob-gettimes)
- [IBackgroundCopyJob2::SetNotifyCmdLine](https://learn.microsoft.com/en-us/windows/win32/api/bits1_5/nf-bits1_5-ibackgroundcopyjob2-setnotifycmdline) — documents the Program/Parameters pair represented by the two-element `NotifyCmdLine` property.
- [.NET `DateTime.MinValue`](https://learn.microsoft.com/en-us/dotnet/api/system.datetime.minvalue) — defines the minimum .NET timestamp used by the captured PowerShell serialization sentinel.
- [IBackgroundCopyJob::GetProxySettings](https://learn.microsoft.com/en-us/windows/win32/api/bits/nf-bits-ibackgroundcopyjob-getproxysettings)
