[OpenSaveMRU_Guide.md](https://github.com/user-attachments/files/35781419/OpenSaveMRU_Guide.md)
# A35 OpenSaveMRU

Source: <A08 NTUSER hive>\Software\Microsoft\Windows\
        CurrentVersion\Explorer\ComDlg32\{OpenSavePidlMRU,
        LastVisitedPidlMRU, OpenSaveMRU}

Method: RECmd 2026.10.3 + UserActivity.reb batch; PIDL shell items
        decoded.

Prerequisite: A08 NTUSER exports. The collector runs A08 quietly first and uses verified exports for all current profiles.

Privilege: Administrator (for A08 acquisition)

Output: OpenSaveMRU_Output.json
Hash and timestamp report (launcher): OpenSaveMRU_Hash & Timestamp Report.json


Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Results combine available verified profiles and JSON rows do not
        include a profile field; the combined RECmd batch CSV does not
        identify each row's source profile. OpenSavePidlMRU has binary
        PIDL items (paths decoded by
        RECmd where supported). Legacy OpenSaveMRU may be absent on
        modern Windows. No per-entry dialog-open time.

## Understanding and validating A35 results

### Detailed field reading and validation workflow

The three ComDlg32 branches have related but distinct meanings. OpenSavePidlMRU values may encode a PIDL and yield a partial path; LastVisitedPidlMRU associates dialog activity with an application; legacy OpenSaveMRU values may be absent on current Windows. Use `key_path`, `value_name`, `value_type`, and `value_data` together to identify which interpretation applies. `last_write` is not a per-dialog timestamp, and a GUID in decoded PIDL data may identify a shell namespace object rather than a readable filesystem path.

Validate a row against its source key in the A08 NTUSER hives and combined RECmd output. The CSV does not identify each row's source profile; check the matching key/value in each verified hive when determining which profiles contain it. Compare the raw/decoded value in a read-only registry parser and review any parser messages before concluding the path is missing. Reconcile `count` with the returned records and review A08 per-hive errors. This artifact reflects retained Open/Save dialog metadata; it is not a general file-open log and does not prove the file was successfully opened.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>OpenSaveMRU_Output.json"` (replace the placeholder with the actual default or custom output directory).

`OpenSaveMRU_Output.json` reports parsed Open/Save and LastVisited registry data. Review `status`, `count`, and `records`; each row's `key_path`, `value_name`, `value_type`, `value_data`, and `last_write` identify source and decoded item. Distinguish OpenSavePidlMRU PIDLs from LastVisited application names and legacy OpenSaveMRU values; PIDL decoding may be incomplete. Compare with the combined RECmd batch CSV; neither output preserves per-row profile attribution.

Validate the A08 NTUSER exports, inspect matching ComDlg32 keys with a read-only parser, and compare rows/counts. Check each A08 hive for the matching key/value to determine profile presence. A key last-write time is not an individual dialog-open time. Retained shell-dialog history does not prove the target still exists or was opened successfully.
