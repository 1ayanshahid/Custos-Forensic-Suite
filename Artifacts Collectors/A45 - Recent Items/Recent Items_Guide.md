[Recent Items_Guide.md](https://github.com/user-attachments/files/36288656/Recent.Items_Guide.md)
# A45 — Recent Items

When run through `launch.bat`, generated output files are prefixed with `<Artifact Name>_`; the standardized hash/timestamp report is `<Artifact Name>_Hash & Timestamp Report.json`. Raw acquired data files retain their source names.


## Entry point and destination

Run `setup_environment.bat` once from the workspace, then run this folder's
`launch.bat`. The launcher requests UAC elevation when needed; canceling
elevation exits without collecting. After setup verification, enter a custom
folder or press Enter to save directly in this artifact folder. Relative paths
are resolved from this artifact folder. Custom folders are used directly; no
`evidence`, `derived`, `output`, or timestamped run container is appended.
The launcher verifies the destination is writable and passes it to the
collector. On completion, a zero exit code is reported as successful; missing
optional parsers or other partial conditions are reported as issues with the
actual nonzero exit code.

The collector can also be run directly as `collector.py --output-dir
<directory>`. Without `--output-dir`, its existing `--case-root` default is
used. The selected directory may contain unrelated project files; the
collector refuses to proceed if A45's own output names already exist.
`Recent Items_Files\Files` contains copied Windows source files, with
profile/category subdirectories preserving source separation. Parser JSON and
console output are embedded in the main results JSON rather than saved under
the evidence subfolder. `--exclude-path` may be
repeated for exact runtime/tool paths. Existing unrelated files are preserved.
When launched through `launch.bat`, a destination containing prior A45 results
is rejected before collection and the launcher asks for another folder or
allows exit; it never replaces those results.

## Outputs and schema

| File/directory | Format and fields |
|---|---|
| `Recent Items_<RunId>.json` | Artifact-results object: `ArtifactName`, `Status`, and `ParserResults`. Parser results include tool status, captured stdout/stderr, and parsed output data. |
| `Recent Items_Files\Files\<profile>\<category>\...` | Acquired `.lnk`, AutomaticDestinations and CustomDestinations files, preserving relative paths. |
| `Recent Items_Hash & Timestamp Report.json` | Standard integrity report for saved output files. |

## Collection and limitations

Current-profile mode uses `CUSTOS_ORIGINAL_PROFILE` first, then `USERPROFILE`.
`--all-profiles` retains the existing eligible-profile scan under
`C:\Users`; it does not guarantee every Windows profile. Only acquired copies
are passed to Eric Zimmerman's LECmd/JLECmd tools (`--tools-root`, default
`C:\Custos\Tools`). LECmd is invoked for Recent shortcut files and JLECmd for
Automatic/Custom Jump Lists, using
`<tool>.exe -d <acquired-directory> --json <temporary-directory> --pretty`;
the JSON results and console output are included in the main artifact-results
file, and temporary parser output is not retained in the evidence subfolder.
The configured default tool root currently contains LECmd 2026.10.4 and
JLECmd 2026.10.6 from Eric Zimmerman's official .NET Framework distributions;
both installed executables have valid Authenticode signatures. The collector
does not install, pin, or verify tool versions. On another system, if either
tool is missing, raw source files are still acquired and hash-checked, the
parser result is recorded as `TOOL_UNAVAILABLE`, and the overall collection
is reported as `PARTIAL` with a nonzero exit code. Python standard library,
Windows and administrator rights are required.

Source acquisition is live, not a filesystem snapshot; source hashes detect
many changes but cannot guarantee consistency. Symlinks are skipped. Parser
output is derived data, parser CLI compatibility depends on installed versions,
and parser failure does not invalidate successfully copied source files.

## Reading and validating results

### Detailed field reading and validation workflow

The artifact-results JSON contains parser results; the acquired Windows
shortcuts and Jump Lists remain in the evidence folder. `Recent`,
`AutomaticDestinations`, and `CustomDestinations` are different input types.
Parser version/CLI compatibility can affect fields and success, so preserve raw
source files alongside the report.

Validate each copied input's hash and status, then reproduce a representative parse from the acquired copy using the documented parser/version and compare output records. Check the inventory's source mapping, parser exit code and errors; a zero parsed count after a parser failure is not an empty artifact. Jump List and Recent Items entries have differing timestamp semantics and can persist after target files disappear. Do not assert exact file-open time without source-specific support.


**Start with:** `Recent Items_<RunId>.json`, `Recent Items_Hash & Timestamp Report.json`, and the acquired files under `Recent Items_Files\Files`.

**Validate the run:** Parse the artifact-results JSON and review each parser's status, exit code, and errors. Use the hash report to check the saved output files; a successful JSON parse does not prove complete collection.

**Artifact-specific cross-check:** Read the report's per-source/parser status and record counts before using Recent Items entries. For acquired shortcut/Jump List files, compare parser results with the specific copied files and verify tool availability/version and errors; a missing parser output is not an empty Recent Items history. Presence of an item is not proof it was opened at a particular time unless the source fields support that conclusion.

Preserve the acquired originals. A zero count, empty array, unavailable source, or prior-run screenshot is not proof that the artifact never existed; interpret it only within the source and scope documented above.



## Output layout
The collector produces two top-level files: the artifact-results JSON and
`<Artifact Name>_Hash & Timestamp Report.json`. Acquired Windows files are kept
in the dedicated `Recent Items_Files\Files` subfolder; acquisition,
verification, and parser reports are not written there.
