# A32 UserAssist

Source: <A08 NTUSER hive>\Software\Microsoft\Windows\
        CurrentVersion\Explorer\UserAssist\{GUID}\Count

Method: RECmd 2026.10.3 + UserActivity.reb batch; ROT13-decoded
        value names + binary payload decoded (run count, last exec).

Prerequisite: A08 NTUSER exports. The collector runs A08 quietly first and uses verified exports for all current profiles.

Privilege: Administrator (for A08 acquisition)

Output: UserAssist_Output.json
Hash and timestamp report (launcher): UserAssist_Hash & Timestamp Report.json


Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: GUID branches have different semantics (session vs app).
        Run counts can have historical quirks. Not every GUI app
        launch is represented. Results combine available verified
        profile hives; JSON records do not include a profile field,
        and the combined RECmd batch CSV does not identify each row's
        source profile.

## Understanding and validating A32 results

### Detailed field reading and validation workflow

Each record identifies a registry `key_path` and `value_name`; `value_data` is the parser's decoded name/payload representation, with optional `value_data2`/`value_data3` fields for additional decoded components. `last_write` belongs to the registry key/value context and is not necessarily a last-execution time. UserAssist names may be ROT13-obfuscated; decode consistently and keep the raw name available for comparison. Different GUID branches can encode different activity types, and some values may be metadata rather than execution entries.

Validate against the A08 NTUSER hives for the current profiles and the `Explorer\UserAssist\{GUID}\Count` keys. Compare representative rows with the combined RECmd batch CSV and a second registry parser, then reconcile `count` with `records`. The CSV and JSON do not preserve per-row profile attribution; use the corresponding registry key/value in each verified A08 hive when checking which profiles contain a row. Inspect A08 per-hive errors and parser return status. The payload layout depends on Windows version; unsupported timestamps or unusual run counts should be reported as uncertain rather than normalized by guesswork. UserAssist is not a complete log of every GUI launch.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>UserAssist_Output.json"` (replace the placeholder with the actual default or custom output directory).

`UserAssist_Output.json` has `status`, `count`, `tool`, `utc`, `records`, and optional `reason`; rows identify `key_path`, `value_name`, decoded `value_data` fields, and `last_write`. ROT13-decoded names identify referenced items; payload fields can represent run-count/time metadata. GUID branches can differ in meaning, and a key last-write time is not necessarily the last execution time.

Validate the A08 NTUSER exports and UserAssist `Count` branches; compare representative records with the combined RECmd batch CSV and the same keys in a read-only registry parser. Reconcile count with records and inspect A08 export errors. Neither the JSON rows nor combined CSV identifies the source profile; verify profile presence by checking the corresponding key/value in each A08 hive. Treat timestamps/counts as registry-derived metadata with build limitations, not a complete application-launch log.
