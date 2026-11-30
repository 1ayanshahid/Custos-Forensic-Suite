[ShellBags_Guide.md](https://github.com/user-attachments/files/35598993/ShellBags_Guide.md)
# A33 ShellBags

Source: A08 UsrClass_<user> and NTUSER_<user> hive exports
        (per-profile Shell\BagMRU registry keys)

Method: Runs A08 quietly first, verifies its user-hive exports, and stages
        them temporarily. SBECmd 2026.10.3 parses them into per-hive CSVs;
        Python wrapper merges into JSON.

Privilege: Administrator (for reg save on locked hives)

Output: ShellBags_Output/*_UsrClass.csv + *_NTUSER.csv + ShellBags_Output.json
Hash and timestamp report (launcher): ShellBags_Hash & Timestamp Report.json

        (input hive files remain in A08's configured output folder)

Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Results combine all successfully verified current-profile hives;
        JSON records identify NTUSER versus UsrClass, not the profile name.
        Use per-hive CSV filenames for profile attribution. Failed A08 exports
        are not parsed; review Registry ShellBags_Output.json for incomplete profiles.
        Key last-write and shell-item times have different meanings;
        none is universally exact folder-open time. Some items use
        unknown TypeIDs (Win11 new types) — SBECmd keeps raw bytes for
        those (documented in !SBECmd_Messages.txt). Reconstructed paths
        may reference deleted/network folders. Not a complete browsing
        history. Tool version pinned in _tools/SBECmd/.

## Understanding and validating A33 results

### Detailed field reading and validation workflow

A record's `bag_path` identifies the MRU key chain; `slot` is a shell-item slot, while `absolute_path` is the parser's reconstructed path when possible. `shell_type` and `value` describe the decoded item/type. Keep registry `last_write` separate from shell-item `first_interacted`/`last_interacted` and file created/modified/accessed values: they may have different sources and meanings. MFT entry/sequence values are filesystem references, not proof the file remains present. The output merges all successful current-profile NTUSER and UsrClass results; `source_hive` distinguishes those hive types, and the per-hive CSV filename identifies the profile.

Validate a sample path by identifying its `source_hive`, locating the matching per-hive SBECmd CSV, and using the CSV filename to identify the profile; inspect the same A08 hive in a compatible parser. Check Registry ShellBags_Output.json for per-hive export failures and unknown SBECmd item-type messages rather than assuming unavailable hives or types were absent. Reconcile summary count with the merged records. ShellBags can support folder-navigation context, but reconstructed paths and timestamps do not prove every file was opened or that the listed path existed at collection time.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>ShellBags_Output.json"` (replace the placeholder with the actual default or custom output directory).

`ShellBags_Output.json` combines parsed ShellBags from verified A08 user hives. Review `status`, `count`, and each record's `bag_path`, `slot`, `absolute_path`, `shell_type`, `value`, `source_hive`, and available interaction/file-time fields. The original hives remain in A08's configured output folder; per-hive SBECmd CSVs are written to A33's selected output folder. Unknown item types may retain only raw parser data.

Validate each row's hive type and profile using the per-hive CSV filename, compare JSON with that CSV, and inspect representative paths in a compatible parser against a working copy of the corresponding A08 hive. Reconcile counts and review A08 per-hive export errors. Key last-write and shell-item times are not interchangeable. A reconstructed folder path is not proof every listed file was opened.
