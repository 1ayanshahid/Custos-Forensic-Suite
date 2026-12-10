# A44 — Windows Timeline

When run through `launch.bat`, generated output files are prefixed with `<Artifact Name>_`; the standardized hash/timestamp report is `<Artifact Name>_Hash & Timestamp Report.json`. Raw acquired data files retain their source names.


## Entry point and destination

Run `collector.py --output-dir <empty-or-absent-directory>`. Without it,
`--case-root` is used directly. Acquired database and sidecar files are placed
in `Windows Timeline_Files`, preserving profile-relative paths. The hash and
timestamp report is written at the selected destination. No acquisition
manifest or primary JSON report is generated. Existing non-empty destinations
are rejected.

## Outputs and schema

| File | Format and fields |
|---|---|
| `Windows Timeline_Files\<profile-relative-path>\ActivitiesCache.db` and optional `-wal`/`-shm` sidecars | Byte-for-byte copies of discovered SQLite database/sidecar files; no database parsing. |
| `Windows Timeline_Hash & Timestamp Report.json` | Artifact name, report-generation timestamp, and saved-output paths, sizes, SHA-256 hashes, and verification statuses. It contains no acquisition manifest or per-file timestamp fields. |

The copied databases and sidecars are the collected artifact data. The hash
report describes saved-output integrity; it does not contain source-side
acquisition records.

## Collection and limitations

Searches `--users-root` (default `C:\Users`) for
`AppData\Local\ConnectedDevicesPlatform\<account>\ActivitiesCache.db`, then
copies the database and any present SQLite sidecars. The selected destination
and repeatable `--exclude-path` entries are excluded from discovered
activities when they lie inside the configured users root. Python standard
library only; Windows and administrator rights are required unless the
explicit `--allow-non-admin` option is used.

Live copying is not transactionally consistent. A missing sidecar is reported
as `not_present_at_discovery`, not as proof it never existed. Access, transient
changes, profile configuration and Windows version affect availability. The
database contents are not parsed.

## Reading and validating results

### Detailed field reading and validation workflow

Use the hash/timestamp report to identify and check the saved database and
sidecar files. The databases are raw evidence and may require a compatible
SQLite/ESE-aware tool; the collector does not emit a parsed activity timeline
or a separate acquisition manifest.

Validate each database/sidecar independently using paths, sizes and hashes, then open a working copy with an appropriate read-only parser and inspect schema/table availability. Compare the parser's sample rows with source metadata and note missing sidecars or locked-file limitations. A successful copy does not prove all activities decoded. Timeline data is cached app/user activity and should not be described as a complete record of every user action.


**Start with:** `Windows Timeline_Hash & Timestamp Report.json` and the acquired `ActivitiesCache.db` under `Windows Timeline_Files`. The report covers saved outputs; the database is the raw artifact.

**Validate the run:** Check the hash report's saved-file paths, sizes, and SHA-256 values against the acquired copies. Discovery errors and source paths are shown in the collector's console output; the report does not establish that every source database or sidecar was discoverable.

**Artifact-specific cross-check:** Inspect the acquired database with a compatible SQLite/ESE-aware read-only tool. Timeline records are cached application activity, not a complete account of all user actions.

Preserve the acquired originals. A zero count, empty array, unavailable source, or prior-run screenshot is not proof that the artifact never existed; interpret it only within the source and scope documented above.



## Output layout
The selected output directory contains the `Windows Timeline_Files` evidence folder and `<Artifact Name>_Hash & Timestamp Report.json`. No acquisition-manifest, verification, summary, or primary artifact-results JSON is generated. The report has one report-generation timestamp; acquired files remain in the evidence folder.
