# A29 — Wi-Fi Profiles

When run through `launch.bat`, generated output files are prefixed with `<Artifact Name>_`; the standardized hash/timestamp report is `<Artifact Name>_Hash & Timestamp Report.json`. Raw acquired data files retain their source names.


## Run and dependencies

Windows-only and elevated. Python standard library invokes Windows `netsh`.
`--case-root` is metadata; `--output-dir` is the direct destination.

## Files and schemas

Outputs are direct children: `WiFiProfiles_<run_id>.json` contains the
collected Windows details, and the standardized hash/timestamp report records
saved-output hashes. No separate verification report is generated. Existing
primary output names are collision-checked and never overwritten.

Acquisition JSON fields: `module`, `version`, `artifact`, `run_id`,
UTC ISO-8601 `started_utc`/`completed_utc`, `computer_name`, `collector_user`,
`case_root` strings, boolean `administrator`, `sources` object,
integer `profile_names_parsed`, `limitations` string array. `sources` has
`profile_inventory` and `wireless_interfaces` command records, plus
`profiles` array of `{profile_name, details}` objects.

Each command record has `command` string array, `command_line_mode`,
nullable `raw_command_line`, UTC ISO-8601 `started_utc`/`completed_utc`,
nullable integer `exit_code`, `stdout`, `stderr`, nullable
`stdout_encoding`/`stderr_encoding`, Base64 strings-or-null
`stdout_raw_base64`/`stderr_raw_base64`, `status`, and `errors` string array.
Statuses include `SUCCESS`, `COMMAND_FAILED`, `TIMEOUT`, `EXECUTION_ERROR`.
On timeout/OS error, exit code and/or raw output may be null; empty text or
empty Base64 means no bytes observed, not necessarily no source data.

The SHA-256 report covers saved output files; it is not a hash of the Wi-Fi
registry or individual profiles. Netsh text is decoded using the Windows OEM code page
where possible, with recorded encoding; exact received stdout/stderr bytes
are Base64 encoded. The profile detail command does not request `key=clear`.
Timestamps are UTC ISO-8601; no profile time history is collected.

## Limits

Profile names are parsed from common English `netsh` labels; localized output
may remain available even if no names were parsed. If output contains no
names, status `COLLECTED_BUT_PROFILE_NAMES_UNPARSED` does not distinguish an
empty saved-profile set from an unrecognized localization. Interface output
is acquisition-time state, and a saved profile does not prove connection.

## Reading and validating results

### Detailed field reading and validation workflow

The run log preserves command line, start/end time, exit code, stdout/stderr and encodings; raw base64 fields, if present, retain exact command bytes. The profile inventory is derived output, while `profile_inventory` summarizes the profiles returned by the Windows WLAN API. Keep profiles separate by interface and user context where the schema exposes them. Do not infer a saved password unless the output explicitly contains it; protect any such sensitive data.

Validate JSON syntax and the hash/timestamp report, then compare profile names/interface metadata with a read-only `netsh wlan show profiles` or WLAN API query on the same host/context. Compare close in time because profiles can change. Review command exit code and stderr before interpreting an empty array. A profile record means Windows retained profile metadata, not that the network was connected at the collection time or that a connection succeeded.


**Start with:** `WiFiProfiles_<run_id>.json` and the hash/timestamp report. Check each documented status, count, source/profile scope, error, and limitation before interpreting records.

**Validate the run:** From the suite root, parse the primary JSON with the shared environment (for example, `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>\WiFiProfiles_<run_id>.json"`). Compare summary counts with the corresponding records and per-file outcomes, then check saved-output paths, sizes, and SHA-256 values in the hash/timestamp report; do not assume a parsed report or successful JSON parse proves a complete collection.

**Artifact-specific cross-check:** Review each profile's status and the profile names/source details in `WiFiProfiles_<run_id>.json`; compare representative entries with Windows WLAN profiles for the same host and collection time. Treat unavailable/empty profile lists as limited to the queried API and permissions. Protect outputs because wireless profile metadata can be sensitive; do not publish unredacted identifiers or key material if present.

Preserve the acquired originals. A zero count, empty array, unavailable source, or prior-run screenshot is not proof that the artifact never existed; interpret it only within the source and scope documented above.


## Output layout
The selected output directory contains `WiFiProfiles_<run_id>.json` and
`<Artifact Name>_Hash & Timestamp Report.json`. No separate acquisition-
manifest or verification report is generated.
