[RDP Client History_Guide.md](https://github.com/user-attachments/files/35868147/RDP.Client.History_Guide.md)
# A43 RDP Client History

Source: <A08 NTUSER hive>\\Software\\Microsoft\\Terminal Server Client\\

&#x20;       {Default, Servers}

Method: python-registry reads saved hive

Privilege: Administrator (for A08 acquisition)

Output: RDP Client History_Output/RDP Client History_Output.json
Hash and timestamp report (launcher): RDP Client History_Hash & Timestamp Report.json


Prerequisite: This collector runs A08 - Registry Hives quietly first, then
verifies user-hive exports and maps them to current Windows profiles. It asks
you to select the intended profile explicitly; ambiguous or unmapped exports
are rejected instead of guessed.

Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Client-side artifact — shows what this machine connected TO

&#x20;       via RDP, not what connected TO this machine (that's A28

&#x20;       server-side). Username hints are not passwords. Absence is a

&#x20;       valid result if RDP client was never used. No per-entry

&#x20;       timestamp in the registry — key last-write is separate.

## Understanding and validating A43 results

### Detailed field reading and validation workflow

Records in `RDP Client History_Output.json` come from the Terminal Server Client `Default` and `Servers` branches of the selected NTUSER hive. `subkey` distinguishes branch/server entries, `value_name` may identify a saved username, and `value` is the retained text; `sid`, `profile_path`, and hive fields preserve account context. `count` is a record count, not a count of successful RDP sessions. The registry does not give a per-entry connection time.

Validate the explicit A08 user-hive selection and compare representative values with the same registry branch using a read-only hive parser. Inspect `source_hive`, status, and reason; a hive mismatch invalidates attribution. For claims about successful sessions, corroborate separately with server-side event evidence such as A28—do not treat this client artifact as proof of a completed connection. A saved hostname/user hint can be stale or manually entered.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>\RDP Client History_Output.json"` (replace the placeholder with the actual default or custom output directory).

`RDP Client History_Output.json` summarizes Terminal Server Client history from the selected A08 NTUSER hive. Inspect `status`, `source_hive`, `key_path`, `count`, and records' `sid`, profile/hive, `subkey`, `value_name`, `value`, and `value_type`. These may describe saved remote computer names/usernames; they are client-side settings, not server-side logon evidence.

Validate the user-hive selection and compare representative entries with matching registry keys in a read-only parser. Reconcile counts and inspect per-hive status/reason. Retained client settings do not prove a successful connection, its time, or who operated the client.
