# A13 — Amcache

When run through `launch.bat`, generated output files are prefixed with `<Artifact Name>_`; the standardized hash/timestamp report is `<Artifact Name>_Hash & Timestamp Report.json`. Raw acquired data files retain their source names.


## Run and dependencies

`collector.py` requires elevated Windows, Python standard library, Windows
PowerShell, and WMI/VSS support when `--use-vss` is selected.
`--case-root` is metadata; `--output-dir` is the destination. Without VSS,
the collector attempts direct copy from `%SystemRoot%\AppCompat\Programs`;
`--use-vss` creates and uses a shadow copy.

## Files and schema

`Amcache_Summary.json` and the hash/timestamp report are at the output root.
Acquired hive files are grouped under `Amcache_Files`. Fixed names are
collision-checked and never overwritten. No separate acquisition-manifest
report is generated.

* `Amcache_Files\Amcache.hve`, `Amcache_Files\Amcache.hve.LOG1`, `Amcache_Files\Amcache.hve.LOG2` — source-named,
  byte-for-byte copies when present. Source files are hashed before copy and
  copies hashed afterward.
* `Amcache_Summary.json` — the single primary JSON report, with `Module`,
  `RunId`, `Status`, `AcquiredFileCount`, `FailedOrUnverifiedFileCount`,
  `ErrorCount`, `AcquisitionMode`, `ShadowId`, `AcquiredFilesDirectory`,
  `Files`, and `Errors`. Each `Files` object has `Name`, `SourcePath`,
  integer `SourceLength`, `SourceLastWriteTimeUtc`, `SourceSHA256`,
  `DestinationPath`, integer `DestinationLength`, `DestinationSHA256`,
  boolean `SourceCopyHashMatch`, `Status`, and `Error`. Fields unavailable
  before or after a failed copy are null; `Error` is null unless the copy
  failed or verification did.

PowerShell source statuses are `SUCCESS`, `PARTIAL`, `FAILED`, and
`SOURCE_AVAILABLE_EMPTY`; file statuses include `VERIFIED` and
`VERIFICATION_FAILED`. `FinalStatus` can also be `PARTIAL` or `FAILED`.
The summary reports verified and failed/unverified files. SHA-256 is
hexadecimal over whole source/copy bytes; matching hashes and lengths verify
copy integrity only. All emitted timestamps are ISO-8601 UTC strings with
offset, not local times.

## Limits

Direct copy may fail while Windows holds the hive open. VSS creation can fail;
a successful snapshot is intentionally retained and not deleted. An empty
source result means the source directory was accessible but none of the
three named files were found. Acquisition does not parse Amcache records or
prove execution. No collection-time execution was performed as part of this
guide.

## Reading and validating results

### Detailed field reading and validation workflow

`Amcache_Summary.json` contains the acquisition status and per-file outcomes,
not the hive contents. Review each `Files` entry independently: compare
`SourceLength`/`DestinationLength`, `SourceSHA256`/`DestinationSHA256`,
`SourceCopyHashMatch`, `Status`, and `Error`. `AcquisitionMode` distinguishes
direct copy from VSS, and `ShadowId` identifies a retained snapshot when
VSS was used.

Validate each listed hive/sidecar with recorded hashes, then open a working copy in a registry parser. This verifies readability and copy integrity, not the completeness of Amcache records: this collector does not parse the hive. Reconcile summary counts with the file entries and report missing LOG sidecars as unavailable rather than assuming they were empty.


**Start with:** `Amcache_Summary.json` and `Amcache_Hash & Timestamp Report.json`. Acquired files are under `Amcache_Files`.

**Validate the run:** From the suite root, parse `Amcache_Summary.json` with the shared environment (for example, `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>\Amcache_Summary.json"`). Compare summary counts and file entries with the acquired copies, then verify saved-output paths, sizes, and SHA-256 values in the hash/timestamp report.

**Artifact-specific cross-check:** The `.hve` hive and any `LOG1`/`LOG2` files are byte-preserved evidence, not a parsed application report. Compare each copied file's source/destination size and SHA-256 fields; interpret `Status`, `Files`, and `Errors` as acquisition outcomes. Open acquired hive copies with a compatible Amcache/registry parser for later analysis; do not treat successful copying as proof that every Amcache record was decoded.

Preserve the acquired originals. A zero count, empty array, unavailable source, or prior-run screenshot is not proof that the artifact never existed; interpret it only within the source and scope documented above.



## Output layout
The selected output directory contains exactly two top-level files: the artifact's primary report and `<Artifact Name>_Hash & Timestamp Report.json`. The hash/timestamp report contains saved-file hashes and timestamps only; it never includes a `manifest` section or embeds auxiliary reports. Files acquired from Windows are kept in a dedicated artifact-named `_files` subfolder. Auxiliary acquisition/verification summaries and human-readable status logs are not emitted as separate top-level reports.
