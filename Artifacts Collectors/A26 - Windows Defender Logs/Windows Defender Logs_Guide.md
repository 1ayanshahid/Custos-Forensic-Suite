# A26 — Windows Defender Logs

When run through `launch.bat`, generated output files are prefixed with `<Artifact Name>_`; the standardized hash/timestamp report is `<Artifact Name>_Hash & Timestamp Report.json`. Raw acquired data files retain their source names.


## Run and dependencies

Windows-only; uses Python standard library, `wevtutil`, and XML parsing.
`--output-dir` is the direct destination. Collection requires the Defender
Operational channel to be discoverable and exportable.

## Files and schemas

Fixed outputs are raw `Windows Defender Logs_Files\WindowsDefender_Operational.evtx`,
`Windows Defender Logs_Files\Windows Defender Logs_hash.json`, and derived `Windows Defender Logs.json`; existing names fail with a nonzero
collision rather than overwrite.

`Windows Defender Logs_Files\Windows Defender Logs_hash.json` has `artifact_id`, `artifact_name`, `path`, SHA-256 hex
`sha256`, integer byte `size`, and UTC ISO-8601 `generated`.
`Windows Defender Logs.json` root fields are `artifact_id`, `artifact_name`, `source_type`,
`channel`, UTC ISO-8601 `generated`, `status`, `source`, `acquisition`,
`verification`, `source_evidence`, `parsed_files`, integer `record_count`,
integer `malformed_record_count`, `errors`, `records`.

`source` is `status`, `channel`, `configuration` string on success or
`error` string on failure. `acquisition` has status, UTC ISO-8601 start/end,
`evidence_path`, integer `size`, or `error`, depending on outcome.
`verification` has `status` and either `verification_output` or `error`.
`source_evidence` entries have `source_channel`, `evidence_path`,
SHA-256 hex `sha256`, integer `size`. `parsed_files` entries have `path`,
`status`, integer `record_count`, integer `malformed_count`.

Each event record has `provider`, `provider_guid`, `keywords`, `time_created`,
`channel`, `computer` as strings or null; integer-or-null `event_id`,
`version`, `level`, `task`, `opcode`, `event_record_id`; objects
`execution`, `correlation`, `security`, `event_data`. Present `execution`
contains `process_id` and `thread_id` strings or null; `correlation` copies
the XML attributes `ActivityID` and `RelatedActivityID` when present;
`security` has `user_id`.
`event_data` maps named Data fields to string-or-null values; unnamed
EventData elements are omitted by this parser. EventData values are XML
text, not converted to numeric types. A missing XML node yields null for
scalar fields; absent `execution`, `correlation`, or `security` nodes mean
that corresponding key is omitted. Statuses include `SUCCESS`, `SOURCE_UNAVAILABLE`,
`OUTPUT_COLLISION`, `ACCESS_DENIED`, `ACQUISITION_FAILED`,
`COLLECTED_BUT_NOT_PARSED`, `INVALID_EVTX`.

Validation uses `wevtutil gli` on the acquired EVTX; parsing queries the
acquired copy with `wevtutil qe /f:xml`. The collector does not normalize
event times; `time_created` retains the XML `SystemTime` string (normally
UTC form). SHA-256 covers whole EVTX bytes. Count fields are integers;
errors are strings in an array. JSON is UTF-8; EVTX remains raw.

## Limits

Channel retention, export permissions, event XML variations, and malformed
records affect results. Discovery/acquisition/validation/parse failures may
return before `Windows Defender Logs.json` is written; inspect console status and any EVTX
already acquired. An empty parsed event list is not proof of no Defender
activity outside retained channel records.

## Reading and validating results

### Detailed field reading and validation workflow

Use `Windows Defender Logs.json` to understand parsed Windows Defender Operational events and `Windows Defender Logs_Files\Windows Defender Logs_hash.json` to verify the raw `Windows Defender Logs_Files\WindowsDefender_Operational.evtx`. `source_evidence` identifies the copied EVTX; `parsed_files` gives per-channel parse status/count/error; `record_count` and `malformed_record_count` distinguish valid parsed events from problematic data. Event fields are provider-defined, so keep event ID, record ID, channel, and timestamp attached when interpreting payload data.

Validate raw EVTX hash/size and open it in Event Viewer or a compatible parser. Compare representative event IDs, record IDs, and times with A26's JSON; reconcile parsed and malformed counts. Review channel configuration and access errors before interpreting zero records. The event channel can be disabled or rolled over, and the collector does not recover events no longer retained. An event record is not itself proof of a current Defender state or a full malware analysis.


**Start with:** `Windows Defender Logs.json` and `Windows Defender Logs_Files\Windows Defender Logs_hash.json`. Use the file and field definitions in the output/files section above; distinguish the structured inventory/results from any human-readable report and from raw acquired evidence. Check each documented status, count, source/profile scope, error, and limitation before interpreting records.

**Validate the run:** From the suite root, parse the primary JSON with the shared environment (for example, `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>\Windows Defender Logs.json"`). Compare summary counts with the corresponding records and per-file outcomes, then check saved-output paths, sizes, and SHA-256 values in the hash/timestamp report; do not assume a parsed report or successful JSON parse proves a complete collection.

**Artifact-specific cross-check:** Read `Windows Defender Logs.json` for parsed Windows Defender Operational events and inspect its errors/counts before drawing conclusions. Compare representative records with `Windows Defender Logs_Files\WindowsDefender_Operational.evtx` in Event Viewer, checking provider, channel, event ID, record ID, and timestamp. Use `Windows Defender Logs_Files\Windows Defender Logs_hash.json` to verify the copied EVTX; an empty or unavailable channel is not evidence that Defender never generated events.

Preserve the acquired originals. A zero count, empty array, unavailable source, or prior-run screenshot is not proof that the artifact never existed; interpret it only within the source and scope documented above.



## Output layout
The selected output directory contains exactly two top-level files: the artifact's primary report and `<Artifact Name>_Hash & Timestamp Report.json`. The hash/timestamp report contains saved-file hashes and timestamps only; it never includes a `manifest` section or embeds auxiliary reports. Files acquired from Windows are kept in a dedicated artifact-named `_files` subfolder. Auxiliary acquisition/verification summaries and human-readable status logs are not emitted as separate top-level reports.
