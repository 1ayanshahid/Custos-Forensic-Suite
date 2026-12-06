# A55 Autoruns Locations

Source: A08 registry hives (SYSTEM, SOFTWARE, NTUSER) — logical views

Method: python-registry reads saved hive copies

Privilege: Administrator (for A08 acquisition)

Output: Autoruns Locations_Output/Autoruns Locations_Output.json (11 records)
Hash and timestamp report (launcher): Autoruns Locations_Hash & Timestamp Report.json


Prerequisite: This collector runs A08 - Registry Hives quietly first and
verifies its required SYSTEM/SOFTWARE exports. It also asks you to select the
intended user profile explicitly for per-user Autoruns keys.

Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Bounded allow-list of persistence locations, not full

&#x20;       Autoruns-equivalent coverage. Winlogon filtered to Shell,

&#x20;       Userinit, Notify, VmApplet, AppSetup, Taskman, GinaDLL,

&#x20;       AutoAdminLogon only. Services key values not walked (subkeys

&#x20;       are; A56 covers full service config). Startup folder LNKs

&#x20;       covered by A19. No target execution or resolution.

## Understanding and validating A55 results

### Detailed field reading and validation workflow

Each `records` item should be read with its `hive`, `location`, `key_path`, and when relevant SID/profile fields before examining `value_name`, `value_data`, and `value_type`. This distinguishes machine-wide autorun configuration from user-level values. `count` covers only the collector's bounded allow-list; `reason` or hive status can explain why a source was not read. A value can be an indirect command, environment-variable reference, or quoted executable-plus-arguments string.

Validate each record against the same A08 exported hive and exact registry path using a read-only parser. Confirm A08 manifest/hash and SID mapping for user hives, then reconcile the count and check any missing locations. Do not execute recorded commands. A configured Run/Winlogon value is a persistence opportunity, not proof it ran; assess target file existence/signature separately if authorized. The collector does not claim exhaustive coverage of every persistence mechanism.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>\Autoruns Locations_Output.json"` (replace the placeholder with the actual default or custom output directory).

`Autoruns Locations_Output.json` inventories a bounded set of persistence registry locations from A08 SYSTEM, SOFTWARE, and user hives. Read `status`, `count`, and records' `hive`, `location`, `key_path`, SID/profile context, `value_name`, `value_data`, and `value_type`. Distinguish machine-wide Run/Winlogon values from per-user Run entries, and inspect each source hive's status.

Validate each row against the same saved hive and exact path with a read-only parser; confirm A08 acquisition status/hash and reconcile count. Run/Winlogon values are configuration, not proof a process ran; values may be indirect or refer to missing files. This is an allow-list, not a complete persistence audit.
