[Windows Services Configuration_Guide.md](https://github.com/user-attachments/files/36149213/Windows.Services.Configuration_Guide.md)
# A56 Windows Services Configuration

Source: <A08 SYSTEM hive>\\ControlSet00N\\Services

Method: python-registry reads saved hive (no live system access)

Privilege: Administrator (for A08 acquisition)

Output: Windows Services Configuration_Output/Windows Services Configuration_Output.json (820 records)
Hash and timestamp report (launcher): Windows Services Configuration_Hash & Timestamp Report.json


Prerequisite: This collector runs A08 - Registry Hives quietly first, then
verifies the required saved hive using its manifest, size, SHA-256, registry
signature, and parser readability. It uses A08's configured output folder;
missing or invalid exports stop collection with an error.

Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Persistent configuration only — not runtime state (A06).

&#x20;       Includes kernel drivers, not just user-mode services.

&#x20;       Some entries (.NET perf counters) lack ImagePath/Start by design.

&#x20;       Reads from A08 hive copy, so collection is reproducible without

&#x20;       re-touching the live system.

## Understanding and validating A56 results

### Detailed field reading and validation workflow

`service_name` is the registry service key name and is the best key for correlation; `display_name` is a friendly label that may be duplicated. `image_path` describes the configured binary path, `start_type` the configured startup mode, `type` service/driver category, and `object_name` the configured service account. None of these fields is a live running-state result. `source_hive` and `control_set` identify which offline configuration was read; `count` is returned service/driver records.

Validate representative keys under `Control\Services` in the exact A08 SYSTEM hive, including raw values for unusual or expandable image paths. Reconcile count with records and check parser errors. A separate live `Get-Service` comparison can explain differences but is not expected to match an older hive snapshot. Configuration alone does not establish that the service was installed by a particular user, ran, or is malicious.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>\Windows Services Configuration_Output.json"` (replace the placeholder with the actual default or custom output directory).

`Windows Services Configuration_Output.json` inventories service/driver configuration from the saved SYSTEM hive. Review `source_hive`, `control_set`, `status`, `count`, and each record's `service_name`, `image_path`, `start_type`, `type`, `object_name`, and `display_name`. Start/service types describe configuration, not whether a service was running.

Validate the A08 SYSTEM hive/control set, compare representative `Control\\Services` keys with a read-only hive parser, and reconcile count. A separate same-time `Get-Service` comparison checks runtime state, which can differ from the saved configuration. Configuration alone is not evidence of execution or maliciousness.
