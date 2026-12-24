# Custos Forensic Suite GUI

The Custos desktop GUI is a PySide6 application for case management, acquisition planning, sequential collector monitoring, recorded-output browsing, run history, and audit activity. It is an integration layer around the existing collector ecosystem; collector implementations remain outside the GUI's edit scope.

## Table of contents

- [Overview and features](#overview-and-features)
- [Technologies and requirements](#technologies-and-requirements)
- [Modules](#modules)
- [Startup and administrator access](#startup-and-administrator-access)
- [Profiles, review, and acquisition](#profiles-review-and-acquisition)
- [Prerequisite limitations](#prerequisite-limitations)
- [Cases, storage, and output layout](#cases-storage-and-output-layout)
- [Monitoring, statuses, logs, and troubleshooting](#monitoring-statuses-logs-and-troubleshooting)
- [Output browsing](#output-browsing)
- [Themes and settings](#themes-and-settings)
- [Developer guidance and tests](#developer-guidance-and-tests)
- [Historical audit findings](#historical-audit-findings)
- [Known limitations](#known-limitations)
- [Protected baseline](#protected-baseline)

## Overview and features

The GUI loads the artifact inventory from [integrations/registry/artifacts.yaml](./integrations/registry/artifacts.yaml), records case/run metadata in SQLite, builds an acquisition plan, starts supported collector entry points, and displays status and output from the selected case/run.

| Area | Current behavior |
|---|---|
| Cases | Create, select, and inspect cases; explicitly activate a case from its details dialog; preserve recorded paths. |
| Profiles | Quick, Standard, and Custom profile planning; Full is disabled. |
| Catalogue and readiness | Browse artifact descriptions and show readiness or integration blockers. |
| Acquisition | Review a plan, inspect prerequisite requirements, then start that same reviewed plan. |
| Monitor | Run collectors sequentially and show outcomes, blocked selections, diagnostics, and cancellation controls. |
| Outputs and history | Browse run paths recorded in metadata, inspect per-entry errors, preview supported small text files, and view prior runs. |
| Audit and settings | Store audit events, theme, storage parent, and other local preferences; show the prerequisite policy. |
| Dashboard | Show resource/storage metrics and a searchable Custos Use Guide; metrics are not forensic timeline reconstruction. |

The GUI does not certify evidence completeness or collector correctness. A successful process exit or the presence of output files is not, by itself, proof that an acquisition is complete or accurate.

## Technologies and requirements

- Windows 10/11, 64-bit; the supported project environment uses Python 3.12.
- PySide6 and Qt Charts for the desktop UI, widgets, and charts.
- PyYAML for the artifact registry, SQLite for metadata/preferences/audit, and psutil for system monitoring.
- Windows APIs and subprocess handling for administrator detection, the one-time startup handoff, and collector execution.

Pinned GUI dependencies are declared in [requirements.txt](./requirements.txt). The application expects the project `.venv` to have already been prepared. The root launcher checks the interpreter and imports but does not run setup scripts, install packages, or download software.

## Modules

```text
GUI/
├── README.md
├── integrations/registry/artifacts.yaml
├── launcher.py
├── main.py
├── services/
│   ├── acquisition.py
│   ├── case_details.py
│   ├── core.py
│   ├── elevated_collector.py
│   ├── gui_acquisition.py
│   ├── outputs.py
│   ├── prerequisites.py
│   └── readiness.py
├── tests/
│   ├── test_launcher.py
│   ├── test_services.py
│   └── test_ui_smoke.py
└── ui/
    ├── case_details_dialog.py
    ├── components.py
    ├── design_tokens.py
    ├── help_dialogs.py
    ├── icons.py
    ├── main_window.py
    └── prerequisite_dialog.py
```

| Module | Responsibility |
|---|---|
| [launcher.py](./launcher.py) | Enforce single-instance startup, detect administrator access, request one UAC handoff when needed, and forward the original profile context and arguments. |
| [main.py](./main.py) | Enforce elevated GUI startup, construct services, restore preferences, and run the Qt event loop. |
| [services/core.py](./services/core.py) | Artifact/registry models, SQLite database, case and storage operations, preferences, and audit events. |
| [services/acquisition.py](./services/acquisition.py) | Profile selection, plan construction, blocked dependencies, and run/job persistence. |
| [services/prerequisites.py](./services/prerequisites.py) | Resolve registry dependencies, deduplicate shared prerequisites, and produce route/tool blocker details. |
| [services/case_details.py](./services/case_details.py) | Read case, run, job, manifest, and recorded audit metadata without changing evidence. |
| [services/gui_acquisition.py](./services/gui_acquisition.py) | Run layout and output destinations, collector invocation, process results, cancellation, and manifest updates. |
| [services/elevated_collector.py](./services/elevated_collector.py) | Guarded Windows elevation and relay helpers. The supported GUI acquisition path starts elevated, so its collectors inherit the GUI token instead of prompting per job. |
| [services/outputs.py](./services/outputs.py) | Recorded-path output discovery, per-entry availability, safe path resolution, and bounded previews. |
| [services/readiness.py](./services/readiness.py) | Runtime, registry, storage, and blocker checks. |
| [ui/main_window.py](./ui/main_window.py) | Main window, plan review/start workflow, monitoring, browsing, settings, and navigation. |
| [ui/prerequisite_dialog.py](./ui/prerequisite_dialog.py) | Scrollable prerequisite review with a preflight-gated collection action. |
| [ui/case_details_dialog.py](./ui/case_details_dialog.py) | Scrollable case/run details and safe open-folder/copy-path actions. |
| [ui/help_dialogs.py](./ui/help_dialogs.py) | Searchable Use Guide and prerequisite-policy dialogs. |
| [ui/design_tokens.py](./ui/design_tokens.py) | Light, Dark, and Ember Glass palettes (with Graphite preference compatibility). |

## Startup and administrator access

From the repository root, launch the application with:

```bat
launch.bat
```

The root [launch.bat](../launch.bat) resolves the project from its own location, uses `.venv\Scripts\python.exe`, checks the required GUI imports, and invokes `GUI.launcher`.

1. If already elevated, the launcher starts the GUI directly.
2. Otherwise, it requests normal Windows UAC approval once and starts one elevated GUI process. The original launcher exits.
3. If approval is cancelled or the handoff fails, no GUI or collector is started and a clear error is shown.
4. The GUI checks elevation itself and uses an instance lock to prevent duplicate windows. Starting `GUI.main` directly without elevation fails with instructions to use `launch.bat`.

The launcher forwards paths/arguments and the original examiner/source-profile environment. `GUI.main` restores that context so a different administrator account used at UAC does not silently change the case-storage or source-profile target. Collectors run sequentially as children of the elevated GUI with hidden console windows and captured stdout, stderr, exit codes, cancellation, and errors. The supported startup path does not request UAC for each collector and does not bypass collector-side permission checks.

## Profiles, review, and acquisition

The registry defines 50 enabled artifacts. Profile membership and release order are validated by the registry and acquisition services.

| Profile | Selection |
|---|---|
| Quick | A30, A01, A03, A42, A02, A04, A05, A68, A06, A07, A23, A40, in that order. |
| Standard | All 50 registry entries in release order; entries with genuine integration blockers remain unscheduled. |
| Custom | Investigator-selected subset of the Standard inventory. |
| Full | Disabled for this release. |

### Reviewed-plan workflow

The Review Plan dialog shows a formatted summary, selected artifacts, deduplicated prerequisites, prerequisite status and output locations, blocked artifacts, and the reserved run destination. Its read-only content wraps, remains selectable, and scrolls independently of the visible dialog buttons.

**Review Plan → Collect Prerequisite Artifacts → Start Acquisition → Collection Monitor**

- Any required confirmation, including a legacy-storage destination confirmation, is part of the review workflow.
- The prerequisite button is enabled when its jobs pass case, destination, runtime, tool, and elevation checks. Missing exports are expected before collection and do not disable the action. Its confirmation dialog names the prerequisites, dependent artifacts, exact destinations, and source context.
- Collect Prerequisite Artifacts runs only the prerequisite collectors; selected-artifact jobs are added to the run only after Start Acquisition is clicked. Prerequisite collectors run asynchronously through the prepared project interpreter. Exports are validated before dependent artifacts become runnable; failures leave affected selections blocked and retain outputs and diagnostics.
- Accepting Review Plan binds its selection and proposed run destination. Reviewing performs checks only; it does not start collection. The prerequisite step reserves one run directory and writes under `Prerequisite Artifact Result`. Start reuses that run after prerequisites are validated.
- Start is enabled only for the current accepted review. Changing the case, profile, artifact selection, or destination invalidates it and requires another review.
- Immediately before creating a run, the GUI rechecks administrator access, storage/destination availability, readiness, collector entry points, and required confirmations. A failed or materially changed preflight prevents execution and reports an inline reason.
- A valid Start click begins the reviewed plan and opens/updates Collection Monitor without a duplicate informational confirmation. Repeated clicks while a run is active are ignored.
- Cancel current job is enabled only while a collector process is active; Cancel entire run remains available while a run is active.

Collectors are invoked through their Python entry points with the registry-supported arguments or environment output paths; individual artifact batch launchers are not used by the GUI. Collector output schemas and methods are not modified by the GUI.

## Prerequisite routing

Prerequisite requirements come from the artifact registry and are deduplicated per run. A08 registry exports are validated against their manifest, size, hash, signature, parser readability, and source/profile context. A09 event-log exports are checked against their manifest, size, hash, EVTX signature, readability, and source context. The exact validated files and context are passed to dependent collectors and recorded in the run manifest and audit log. An invalid explicit input is an error; it never falls back to cached evidence.

The supported A08 dependents are **A10, A12, A32, A33, A34, A35, A43, A49, A55, A56, and A73**. Their declared per-artifact hive and profile requirements are validated separately. A28 requires only A09 Security and System EVTX exports. A13 (Amcache) has no A08 prerequisite; A12 (Shimcache/AppCompatCache) requires A08 SYSTEM.

The GUI passes run-local output paths to the existing A08/A09 collector entry points, avoiding their interactive manual launcher prompts while leaving standalone launcher behavior intact. Shared prerequisites are collected once per reserved run. No live Windows collection is performed by the source-level integration checks; real collection still requires controlled runtime validation on an elevated supported host.

## Cases, storage, and output layout

The SQLite metadata database is stored at:

```text
%LOCALAPPDATA%\CustosForensicSuite\custos-metadata.sqlite3
```

This location remains tied to the original examiner profile passed through startup, including when UAC uses a different administrator account. On a fresh or migrated setup, the storage parent is seeded to the project root. A saved non-legacy preference or investigator-selected storage parent is retained and can be changed in Settings.

New case folders use this general layout:

```text
<storage parent>\
└── Collected Artifacts\
    └── <case reference> - <examiner> - <local timestamp>\
        ├── case.json
        ├── logs\
        └── acquisitions\
            └── RUN-<run id>\
                ├── <Artifact ID> - <Artifact Name>\
                │   └── <Artifact Name> - <Output Type>.json
                └── run.json
```

New artifact result folders and application-generated JSON reports use the registered artifact name and readable separators. Physical run directories remain `RUN-<run id>`; the GUI presents a stable case/profile/UTC-start reference without replacing the internal run ID. Historical case/run paths, `_Result` folders, and legacy report filenames remain readable in place. The browser reads the database-recorded path and does not reconstruct old locations from a current naming convention. The run manifest records selected/scheduled work and outputs; SQLite records run and per-job status, path, logs, and error text. No historical evidence is moved, renamed, recreated, or deleted to make it appear available.

Dashboard **Open Case** presents the stored case list, then a scrollable details dialog. The dialog separates the examiner entered in case metadata from actors recorded in application audit events and uses “Not recorded” where metadata is absent. **Open Case** activates a case only when its recorded output folder is available; **Open Output Folder**, **Copy Path**, and **Close** do not alter case records.

The Dashboard's **Custos Use Guide** describes implemented workflows. Settings and Help & About open the same prerequisite-policy explanation, so it does not define a separate policy.

## Monitoring, statuses, logs, and troubleshooting

The UI reports the outcomes it records; it does not turn partial, failed, cancelled, skipped, or blocked jobs into success. Common job states include queued, running, succeeded, partial, failed, cancelled, skipped, and preflight-blocked. A run can finish while some jobs are unsuccessful; a 100% progress indicator only means the run lifecycle ended.

- Run/job records and diagnostic text are stored in SQLite tables `runs` and `run_jobs`.
- `run.json` records run metadata and per-job summary information beside the run output.
- `audit_events` records application and investigator actions; it is not forensic event reconstruction.
- The monitor exposes captured output and expandable diagnostics; failures should be interpreted using recorded process exit codes and error details.

Troubleshooting:

| Symptom | Check |
|---|---|
| Missing interpreter or GUI dependency | Confirm the prepared root `.venv` and imports `PySide6`, `PyYAML`, `psutil`, and `PySide6.QtCharts`. No automatic install is attempted. |
| Administrator prompt or direct-start failure | Start from repository `launch.bat`. A UAC cancellation stops startup. |
| Collector preflight failure | Inspect the reviewed plan, registry entry, collector path, and inline error. Do not bypass the collector's own permission checks. |
| Job failure despite output files | Check the recorded status, exit code, stdout/stderr, and error text. File presence alone does not establish success. |
| Missing/inaccessible output | Select the unavailable row for its recorded path and technical details; other entries continue to display. |
| Unsupported preview | Preview supports `.txt`, `.json`, `.log`, and `.csv` only, with reads bounded to 128 KiB. RAM images and other binary files are not loaded. |

### Historical incident evidence

One recorded Quick run contains 12 failed GUI job records, each with code 125 and a log stating that a per-collector UAC request was followed by `Errno 13: Permission denied` reading a temporary relay `stdout.bin`. Its per-artifact result folders contain files, but the GUI did not record the child collectors' exit codes; the files cannot establish whether those collectors completed. A separate recorded Quick run had mixed outcomes, so the relay incident is not evidence that every collector is broken. The supported one-time GUI elevation path avoids per-job UAC for future launches, but the historical child outcomes remain unknown.

The screenshot-reported WinError 3 for a Scheduled Tasks path ending in `MicrosoftEdgeUpdateTaskMachineCore` was not present in the inspected local run/job logs. Its exact original cause is therefore unverified. Current output discovery uses the selected case/run's recorded output path and isolates individual unavailable entries.

## Output browsing

The Collected Artifacts page is explicitly scoped to its selected case and run, independently of the globally active case. Runs are loaded for that selected case and their recorded `output_path` is used. Current `artifacts` subdirectories and historical direct-result layouts are supported.

- A missing, inaccessible, or disappearing entry is marked unavailable with a concise row status; technical details remain available for the selected entry.
- A single enumeration/inspection error does not prevent other files from appearing.
- Open Folder, Preview, Copy Path, and Refresh operate on the selected entry and selected run.
- Preview is limited to regular files with supported text suffixes and bounded reads. `.raw` RAM images and large/unsupported binaries are not previewed.
- The browser does not silently switch cases or infer a new historical path from current folder naming.

## Themes and settings

The GUI provides **Light**, **Dark**, and **Graphite** themes. The selected theme and other local preferences are stored in SQLite and applied in the UI. There is no Follow System mode.

The **Reduce motion** setting suppresses the slow prerequisite-button pulse. Long acquisition details, paths, and errors are selectable and wrapped. The plan details scroll independently from the compact action area, and the containing page remains scrollable on smaller windows.

## Developer guidance and tests

- For widgets, layout, and interaction, edit [ui/main_window.py](./ui/main_window.py); palette tokens are in [ui/design_tokens.py](./ui/design_tokens.py).
- For case, metadata, storage, and audit behavior, inspect [services/core.py](./services/core.py).
- For plan rules and job records, inspect [services/acquisition.py](./services/acquisition.py).
- For dependency analysis and exact blocker details, inspect [services/prerequisites.py](./services/prerequisites.py).
- For case/run metadata snapshots, inspect [services/case_details.py](./services/case_details.py).
- For run paths, collector invocation, cancellation, and outcome summaries, inspect [services/gui_acquisition.py](./services/gui_acquisition.py).
- For recorded-path browsing and bounded previews, inspect [services/outputs.py](./services/outputs.py).
- The registry and supported output contracts are documented in [integrations/registry/artifacts.yaml](./integrations/registry/artifacts.yaml). Keep collector code and per-artifact launchers read-only for GUI integration work.

From the repository root, run the focused GUI suite:

```bat
.venv\Scripts\python.exe -m unittest discover -s GUI\tests -v
```

The suite includes mocked startup/elevation and cancellation, plan and service rules, output discovery and previews, metadata/audit behavior, and offscreen Qt smoke checks. Mocked UAC tests are not real interactive UAC tests. No automated test in this suite proves alternate-administrator behavior or a live forensic acquisition; do not run a full Quick scan or RAM collection as routine validation.

The primary interaction chain is `launch.bat` → `GUI.launcher` → `GUI.main`; within the UI, Review Plan binds the plan/destination, Start creates the run and opens Collection Monitor, and the output page browses a case/run selected independently from the active case. Themes and storage-parent preferences are handled by Settings.

## UI action map

| Page | Main controls | Responsibility |
|---|---|---|
| Dashboard | `btnOpenCase`, `btnCustosUseGuide` | Select a case for details or open the searchable Use Guide. |
| Cases | `tableCases`, `btnCaseOpen`, `btnCaseCreate`, `btnDetailsOpenCase` | Select/manage cases and explicitly activate from case details. |
| Acquisition | `profileCardQuick`, `profileCardStandard`, `profileCardCustom`, `textPlanSummary`, `btnReviewPlan`, `btnCollectPrerequisites`, `btnStartAcquisition` | Select artifacts, inspect the plan/prerequisite blockers, then start only that reviewed plan. |
| Collection Monitor | `tableMonitorQueue`, `btnCancelCurrentJob`, `btnCancelEntireRun`, `textDiagnostics` | Show job/run outcomes and diagnostics; request cancellation. |
| Collected Artifacts | `comboOutputCase`, `comboOutputRun`, `tableOutputs`, `btnOpenOutputFolder`, `btnPreviewOutput`, `btnCopyOutputPath`, `btnRefreshOutputs` | Browse one selected case/run; keep row actions tied to the selected entry. |
| History and Audit | `tableHistory`, `tableAudit` and their filters | Review saved runs and recorded audit activity. |
| Settings | `comboTheme`, `btnChooseStorageParent`, `btnSettingsPrerequisitePolicy` | Apply theme/storage preferences and view the implemented prerequisite policy. |

## Historical audit findings

These are historical notes from the initial GUI/collector audit, not a description of a separate current runtime mode.

The original audit was a read-only inventory and static interface review with baseline capture; it did not run a collector, acquisition, interactive UAC prompt, or evidence collection. Later GUI tests are limited to the mocked/offscreen coverage described above.

| Finding | Historical observation | Current interpretation |
|---|---|---|
| Inventory mismatch | The requested inventory did not match every folder in the repository. | The checked-in registry remains authoritative for the 50 enabled artifacts; excluded folders were not restored. |
| Shared helper unavailable | A requested standalone shared helper was absent. | The GUI does not invent or patch collector-side helpers. |
| A08 prerequisite reuse | The original collector interface did not establish safe A08 reuse. | The GUI now passes validated, run-local A08 exports and source/profile context to supported dependent collectors. Live Windows collection has not been validated. |
| A28 prompt/dependencies | A28's active collector consumes A09 Security/System EVTX files. | The GUI now passes validated, run-local A09 exports; A08 is not an A28 dependency. Live Windows collection has not been validated. |
| Initial GUI environment | PySide6 was absent in the initial environment. | The prepared project environment and launcher import checks are now the supported startup path. |
| Setup policy conflict | The existing setup script did not fit the restricted first-run behavior. | The script is left unchanged; the GUI launcher does not install or download dependencies. |
| Pre-existing collector changes | The initial worktree contained collector edits. | The protected baseline is only a development reference, not Git HEAD or evidence of collector correctness. |

The recorded Quick-run relay incident and the unverified Scheduled Tasks WinError 3 are described under [Historical incident evidence](#historical-incident-evidence), distinct from current startup and browsing behavior.

## Known limitations

- Prerequisite exports are collected into the reserved run's `Prerequisite Artifact Result` folder, validated, and routed to dependent collectors using explicit paths. A failed or invalid prerequisite keeps only its dependents blocked.
- Live Windows collection, UAC behavior, cancellation of an active prerequisite process, and forensic completeness still require controlled runtime validation. Review Plan checks interfaces and destinations; they do not establish that collection will succeed.
- Registry output contracts and some integrations are provisional; the GUI does not validate forensic completeness.
- The GUI does not implement case-level evidence hashing/verification, encryption, chain-of-custody enforcement, formal forensic timelines, or report generation.
- Real UAC approval/cancellation, alternate-administrator launch, and live collector execution require separate manual validation. GUI unit tests use mocks and harmless fixtures only.

## Protected baseline

The development reference is [protected_baseline.sha256](./protected_baseline.sha256). It contains SHA-256 entries for protected collector Python entry points and per-artifact `launch.bat` files. **Every path in the manifest is relative to the repository root**, not to `GUI/` or this README.

The baseline helps reviewers notice source/launcher changes. It is not used by the running GUI, is not automatically checked at startup, and is not an evidence hash, case-integrity check, chain-of-custody record, or guarantee that collectors are correct. Preserve its bytes and report existing mismatches; do not regenerate entries to conceal them.
