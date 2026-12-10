# A73 - BAM and DAM Registry Activity

Source: <A08 SYSTEM hive>\\ControlSet001\\Services\\bam\\State\\UserSettings\\<SID>

Method: python-registry reads saved hive; FILETIME payload decoded

&#x20;       (8-byte little-endian at offset 0) to ISO UTC.

Privilege: Administrator (for A08 acquisition)

Output: BAM and DAM Registry Activity_Output.json (199 records: 61 exec entries + 138
Hash and timestamp report (launcher): BAM and DAM Registry Activity_Hash & Timestamp Report.json

&#x20;       metadata Version/SequenceNumber)

Prerequisite: This collector runs A08 - Registry Hives quietly first, then
verifies the required saved hive using its manifest, size, SHA-256, registry
signature, and parser readability. It uses A08's configured output folder;
missing or invalid exports stop collection with an error.

Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Best-effort FILETIME decode — BAM payload layout varies by

&#x20;       Windows build (some builds store 4-byte FILETIME low only).

&#x20;       Not every execution is represented. Coverage/retention differs

&#x20;       across builds. Reads from A08 SYSTEM hive copy, no live dependency.

## Understanding and validating A73 results

### Detailed field reading and validation workflow

The output includes decoded execution entries and other metadata records. `variant` distinguishes BAM/DAM data forms; `user_sid` attributes a branch, `value_name` is the registry value, and `is_metadata`/`value_type` explain whether it was treated as execution data. `raw_bytes` preserve the payload context; `supported_execution_time` is populated only when this build's layout can be decoded. `exec_entries` and `count` are separate summaries and should be compared with the relevant subsets of `records`.

Validate the SYSTEM hive/control set against the A08 manifest, then compare selected registry values and their raw bytes with a build-aware registry parser. Reconcile decoded versus unsupported values and check parser errors. Do not assume a missing decoded timestamp means no execution; conversely, do not claim a precise time from an unsupported payload. BAM/DAM is limited retained activity, not a complete process audit.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>BAM and DAM Registry Activity_Output.json"` (replace the placeholder with the actual default or custom output directory).

`BAM and DAM Registry Activity_Output.json` reports parsed BAM/DAM activity from A08 SYSTEM. Read `status`, `source_hive`, `control_set`, `count`, `exec_entries`, and `records`; rows include `variant`, `user_sid`, `value_name`, metadata/type flags, `raw_bytes`, and `supported_execution_time`. Separate decoded execution entries from metadata/unsupported payloads. Null time can mean the build-specific layout was not confidently decoded.

Validate the source hive/control set and compare representative values with the same BAM/DAM branch using a read-only parser; decode raw bytes only with a compatible documented format. Reconcile execution counts and inspect errors. Timestamps are best-effort metadata, not a complete execution log.
