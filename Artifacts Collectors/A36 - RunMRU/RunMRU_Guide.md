# A36 RunMRU

Source: HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU

Method: winreg

Privilege: User

Output: RunMRU_Output.json
Hash and timestamp report (launcher): RunMRU_Hash & Timestamp Report.json


Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Current user only. No per-entry timestamps. Max 15-16 commands retained.

## Understanding and validating A36 results

### Detailed field reading and validation workflow

RunMRU entries are keyed by single-character value names and commonly ordered by the `MRUList` registry value. The JSON's `name`, `command`, and `type` represent the value identity and recorded command text; the record order in JSON may not itself be MRU order unless the collector documents that. The report does not include per-entry timestamps. Commands can contain paths/arguments and should be handled as evidence, not executed.

Validate the report by comparing the `RunMRU` values and `MRUList` in the same user's live HKCU registry using read-only `reg query`/Registry Editor or a registry parser. Compare exact command strings and current `count`; do not run the commands to “test” them. Registry history is bounded and may be cleared or edited. It supports that text was retained in the Run dialog history, not that it successfully ran or that the current user authored it.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>RunMRU_Output.json"` (replace the placeholder with the actual default or custom output directory).

`RunMRU_Output.json` is a current-user RunMRU report. Check `status`, `key`, `utc`, `count`, and `records`; each row's `name`, `command`, and `type` describes a saved Run-dialog entry. Preserve command text as recorded: it can be partial, stale, or edited, and its presence does not prove execution. The output supplies no reliable per-entry execution time.

Validate representative entries against `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU` with a read-only registry view and reconcile count/records. Do not type or rerun recovered commands. This is the collector user's bounded/rotating history, not a complete command history.
