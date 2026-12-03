# A34 RecentDocs

Source: <A08 NTUSER hive>\Software\Microsoft\Windows\
        CurrentVersion\Explorer\RecentDocs

Method: RECmd 2026.10.3 + UserActivity.reb batch; shell items
        decoded to plain filenames.

Prerequisite: A08 NTUSER exports. The collector runs A08 quietly first and uses verified exports for all current profiles.

Privilege: Administrator (for A08 acquisition)

Output: RecentDocs_Output.json
Hash and timestamp report (launcher): RecentDocs_Hash & Timestamp Report.json


Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Historical list across all extensions. MRU order preserved
        in MRUListEx. Results combine available verified profiles and
        JSON rows do not include a profile field; the combined RECmd
        batch CSV does not identify each row's source profile. Key
        last-write time, not per-entry timestamp.

## Understanding and validating A34 results

### Detailed field reading and validation workflow

`key_path` tells which RecentDocs registry branch produced a row; `value_name` identifies the MRU value, and `value_type`/`value_data` are the parser's type and decoded shell-item/name. `last_write` is key-level context, not a separate timestamp for each document. `deleted` or parser status fields should be read literally: deleted/undecodable entries are not equivalent to current files. `count` describes records returned by this query, not all documents ever opened.

Validate several entries with the combined RECmd batch CSV and corresponding A08 NTUSER hives using a read-only registry viewer. The CSV does not identify each row's source profile; check the matching key/value in each verified hive when determining which profiles contain it. Review A08 per-hive errors and reconcile row count. Compare MRU order only where the registry/parser exposes it; do not infer exact chronology from value names alone. RecentDocs is a retained per-user list that can be cleared or rotated and does not prove the target document still exists or was opened by a specific person.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>RecentDocs_Output.json"` (replace the placeholder with the actual default or custom output directory).

Read `RecentDocs_Output.json` fields `status`, `count`, `tool`, `utc`, and `records`. Records identify RecentDocs values through `key_path`, `value_name`, `value_type`, decoded `value_data`, `last_write`, and possibly a deletion flag. Use the value name/extension group and MRU ordering to understand the entry. Neither the JSON nor combined RECmd batch CSV retains per-row profile attribution.

Validate the A08 user hives and RecentDocs branches, compare representative values with the combined CSV and a read-only registry parser, and reconcile count with records. To check profile presence, look for the matching key/value in each A08 hive. Key last-write time is not a per-document timestamp. Retention varies; presence does not prove the file still exists or who opened it.
