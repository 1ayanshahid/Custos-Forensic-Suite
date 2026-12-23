<div align="center">

# 🛡️ CUSTOS FORENSIC SUITE

### Portable Windows Digital Forensics & Incident Response

**Acquire evidence. Organize findings. Support investigations.**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D4?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-In_Development-F59E0B?style=for-the-badge)
![Project](https://img.shields.io/badge/Project-Final_Year_Project-6366F1?style=for-the-badge)

**Artifact Acquisition · Modular Collectors · Evidence Management · Integrity Reports**

[Overview](#custos-overview) •
[Artifacts](#custos-artifact-coverage) •
[Getting Started](#custos-getting-started) •
[Roadmap](#custos-development-roadmap) •
[Team](#custos-authors-and-team)

</div>

---

<a id="custos-overview"></a>

## 📖 Overview

**Custos Forensic Suite** is a Windows-focused digital forensic acquisition project developed as a Final Year Project in **BS Cyber Security at Riphah International University**.

The PySide6 desktop application integrates **50 Windows artifact collectors**. An examiner can create a case, review an acquisition plan, collect prerequisite data, monitor individual jobs, and inspect saved evidence. SQLite stores case and run metadata. Evidence files remain in the selected output location.

The agentless design aims to avoid installing a persistent service on the target system. Individual collectors may still require administrator access, external utilities, or temporary acquisition drivers.

> **Development stage:** Part 1 is implemented. Quick, Standard, and Custom acquisition are available. Collectors generate SHA-256 integrity reports for saved files. Part 2 plans include a Full profile, case-wide integrity verification, encryption, chain-of-custody records, and investigation reports.

## 🎯 Project Objectives

| Objective | Intended Outcome |
|---|---|
| **Modular acquisition** | Independently runnable collectors with clearly defined responsibilities. |
| **Reliable output** | Results validated against their source or a suitable reference tool. |
| **Accessible operation** | Guide the examiner through case selection, plan review, acquisition, and inspection in one desktop interface. |
| **Structured investigations** | Keep each run linked to its case, examiner, output folder, and job records. |
| **Evidence integrity** | Verify saved collector outputs with SHA-256 and extend verification across the case in Part 2. |
| **Protected storage** | Add encrypted evidence packages and controlled exports in Part 2. |
| **Clear reporting** | Document collection outcomes and limitations now, with investigation reports planned for Part 2. |

## 🧩 Project Modules

| Module | Role | Status |
|---|---|---|
| 📂 **Artifact Collectors** | Collect Windows artifacts using system interfaces and specialist tools. | Implemented — 50 collectors |
| ⚙️ **Collection Controller** | Build plans, resolve dependencies, run collectors, and record outcomes. | Implemented |
| 🎛️ **Acquisition Profiles** | Select Quick, Standard, or Custom scope. | Implemented |
| 🖥️ **Desktop Interface** | Review plans, monitor progress, and browse results. | Implemented |
| 🗃️ **Case Management** | Maintain case details, examiner information, and evidence locations. | Implemented |
| 🗄️ **SQLite Database** | Store cases, runs, job records, audit events, and preferences. | Implemented |
| 🔗 **Prerequisite Management** | Collect or reuse validated exports within the same run. | Implemented |
| 🔐 **Integrity Verification** | Hash saved files and record verification results. | Implemented per collector |
| 📋 **Audit Logging** | Record case actions and acquisition events. | Implemented |
| 🔒 **Evidence Protection** | Verify case-wide integrity and encrypt evidence packages. | Planned |
| 📋 **Chain of Custody** | Record evidence handling and transfers. | Planned |
| 📅 **Timeline and Analysis** | Normalize supported records and correlate activity. | Future research |
| 📑 **Reporting and Export** | Generate investigation reports and case exports. | Planned |

<a id="custos-artifact-coverage"></a>

## 📂 Artifact Coverage

The Part 1 catalogue contains **50 collectors**. The IDs follow the [artifact registry](GUI/integrations/registry/artifacts.yaml). A collector may produce several files or record types.

### 🖥️ System Information

| ID | Artifact |
|---|---|
| **A22** | Installed Software |
| **A23** | Drivers |
| **A30** | System Information |

### ⚡ Processes and Memory

| ID | Artifact |
|---|---|
| **A01** | RAM |
| **A02** | Running Processes |

**A02** saves process and thread inventories separately.

### 🪟 Windows Configuration and Logs

| ID | Artifact |
|---|---|
| **A06** | Services |
| **A07** | Scheduled Tasks Enumeration |
| **A08** | Registry Hives |
| **A09** | Windows Event Logs |
| **A20** | Startup Folders |
| **A54** | Scheduled Task XML Files |
| **A55** | Autoruns Locations |
| **A56** | Windows Services Configuration |
| **A87** | Audit and Event-Log Configuration |

**A07** enumerates scheduled tasks. **A54** collects native task definition files. **A09** exports six configured channels: System, Application, Security, and the operational logs for PowerShell, TerminalServices-RemoteConnectionManager, and TerminalServices-LocalSessionManager.

### 👤 Accounts and User Activity

| ID | Artifact |
|---|---|
| **A15** | Jump Lists |
| **A19** | LNK Files |
| **A27** | PowerShell History |
| **A28** | RDP History from Events and Server Context |
| **A32** | UserAssist |
| **A33** | ShellBags |
| **A34** | RecentDocs |
| **A35** | OpenSaveMRU |
| **A36** | RunMRU |
| **A39** | User Profile Information |
| **A40** | Local Users |
| **A41** | Local Groups |
| **A42** | Logon Sessions |
| **A43** | RDP Client History |
| **A73** | BAM and DAM Registry Activity |

**A28** filters saved Security and Terminal Services events from A09 for server-side RDP activity. **A43** covers RDP client history. **A35** reads OpenSavePidlMRU and OpenSaveMRU values.

### 🌐 Browser Artifacts

| ID | Artifact |
|---|---|
| **A14** | Browser Artifacts |

**A14** collects supported Chromium and Firefox profile databases and cache files. Its structured results include browsing history, downloads, cookie metadata, and login metadata where available.

### 🌍 Network Artifacts

| ID | Artifact |
|---|---|
| **A03** | Network Connections |
| **A04** | DNS Cache |
| **A05** | ARP Cache |
| **A21** | Firewall Logs |
| **A29** | WiFi Profiles |
| **A51** | Network Shares |
| **A52** | Hosts File |
| **A68** | Network Adapters |
| **A84** | BITS Transfer Jobs |
| **A86** | Firewall Rules and Profiles |

**A21** separates traffic records from loss notices and malformed rows. **A84** skips job enumeration when the BITS service is stopped.

### 📁 File System and Execution History

| ID | Artifact |
|---|---|
| **A11** | Prefetch Files |
| **A12** | Shimcache and AppCompatCache |
| **A13** | Amcache |
| **A18** | Recycle Bin |

**A12** uses the SYSTEM registry hive exported by A08.

### 🔌 Devices and Storage

| ID | Artifact |
|---|---|
| **A10** | USB History |
| **A25** | BitLocker |
| **A49** | USB Mounted Volumes |
| **A50** | MountedDevices |

### 🛡️ Security Artifacts

| ID | Artifact |
|---|---|
| **A26** | Windows Defender Logs |
| **A93** | Microsoft Defender Metadata |

**A26** covers Defender operational events. **A93** collects local Defender status, settings, detections, and related metadata.

## 🚀 Acquisition Profiles

| Profile | Code | Intended Use | Collection Scope |
|---|---|---|---|
| ⚡ **Quick** | `QCK` | Initial triage | 12 selected artifacts |
| 🔍 **Standard** | `STD` | Broad acquisition | All 50 configured artifacts |
| ⚙️ **Custom** | `CUS` | Focused investigation | Examiner-selected artifacts and any required prerequisites |
| 🧪 **Full** | Planned | Extended acquisition | Approximately 90 artifacts in total, including the current 50 |

The controller determines execution order. The plan identifies required exports before collection. Multiple jobs can share a validated export from the same run.

## 🖥️ Desktop Application

| Area | Features |
|---|---|
| **Dashboard** | Active case, recent cases, acquisition outcomes, and resource charts. |
| **Cases** | Create, open, edit, inspect, close, and reopen cases. |
| **Readiness Check** | Review environment checks and limitations before collection. |
| **Acquisition** | Select a profile, filter artifacts, review the plan, and prepare prerequisites. |
| **Collection Monitor** | Track progress, elapsed time, outcomes, and diagnostics. Cancel an artifact or the run. |
| **Collected Artifacts** | Browse recorded files, preview supported formats, open folders, and copy paths. |
| **Artifact Catalogue** | Review collector details and prerequisites. |
| **Acquisition History** | Review previous runs and their outcomes. |
| **Audit Logs** | Search recorded case and acquisition events. |
| **Settings** | Configure appearance and collection preferences. |
| **Help and About** | View workflow guidance and application information. |

Available themes include **Light**, **Dark**, and **Ember Glass**.

## 🔐 Evidence Integrity and Protection

| Capability | Implementation |
|---|---|
| **Evidence Hashing** | Collectors calculate SHA-256 hashes of saved outputs. |
| **Integrity Verification** | Two independent reads must produce matching hashes with stable file metadata for a verified result. |
| **Audit Logging** | Custos records application actions and acquisition outcomes in SQLite. |
| **Case-wide Verification** | Planned for Part 2. |
| **Evidence Encryption** | AES-256-GCM authenticated encryption is planned for Part 2. |
| **Key Management** | Key handling and recovery procedures are planned alongside encryption. |
| **Chain of Custody** | Formal evidence handling and transfer records are planned for Part 2. |

A verified result applies to the saved file. It does not establish acquisition-time integrity, source equivalence, or complete collection. Audit logs alone do not establish a chain of custody.

## 🔄 Collection Workflow

```mermaid
flowchart TD
    A[Launch Custos and approve elevation] --> B[Run Readiness Check]
    B --> C[Create or open a case]
    C --> D[Select Quick, Standard or Custom]
    D --> E[Review artifacts and destination]
    E --> F{Prerequisites required?}
    F -->|Yes| G[Review prerequisite policy]
    G --> H[Collect or reuse and validate exports]
    H --> I{Required inputs ready?}
    I -->|No| J[Review blocked jobs and diagnostics]
    J --> E
    I -->|Yes| K[Start acquisition]
    F -->|No| K
    K --> L[Monitor jobs and diagnostics]
    L --> M[Inspect saved files and integrity reports]
    M --> N[Review acquisition history and audit logs]
```

The monitor can reach **100%** even when some jobs return partial results. Review the individual job outcomes before drawing conclusions.

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| **Python 3.12 x64** | Collector implementation, processing, and application integration. |
| **PySide6** | Desktop interface and dialogs. |
| **PyYAML** | Read the artifact registry and profile configuration. |
| **SQLite / sqlite3** | Store local application metadata. |
| **psutil** | Process enumeration and system monitoring. |
| **Windows APIs and PowerShell** | Query supported system sources. |
| **Windows Batch and Python subprocess** | Start the application and launch collectors. |
| **WinPmem** | Acquire physical memory. |
| **Windows Event Log utilities** | Export configured channels with `wevtutil`. |
| **Artifact Parsers** | Interpret supported binary and structured formats. |
| **SHA-256** | Hash and verify saved collector outputs. |
| **JSON and CSV** | Store structured results and collector-specific exports. |
| **HTML, PDF, and JSON investigation reports** | Planned case-level reporting. |
| **Cryptography Libraries** | Planned authenticated encryption and protected exports. |

## 📁 Repository Structure

The main application and collector directories are shown below. Collector folders are abbreviated.

```text
Custos Forensic Suite/
├── Artifacts Collectors/
│   ├── A01 - RAM/
│   ├── A02 - Running Processes/
│   ├── A03 - Network Connections/
│   ├── A04 - DNS Cache/
│   ├── A05 - ARP Cache/
│   └── ... remaining collectors
├── GUI/
│   ├── integrations/
│   │   └── registry/
│   │       └── artifacts.yaml
│   ├── services/
│   ├── ui/
│   ├── resources/
│   ├── reports/
│   ├── tests/
│   ├── launcher.py
│   ├── main.py
│   ├── requirements.txt
│   └── README.md
├── docs/
├── setup_environment.bat
├── requirements-dev-lock.txt
├── launch.bat
└── README.md
```

Individual collector folders contain the implementation, supporting files, and any applicable standalone launcher or guide. Check tool availability and redistribution terms before deployment.

## ⚙️ Requirements

| Requirement | Details |
|---|---|
| **Operating System** | Windows 10 or 11, 64-bit. Individual sources and tools may have additional requirements. |
| **Python** | Python 3.12 x64 with the project virtual environment prepared. |
| **Dependencies** | PySide6, PyYAML, psutil, and the libraries and tools required by the selected collectors. |
| **Database** | SQLite through Python’s sqlite3 module. |
| **Privileges** | The desktop launcher requests administrator approval at startup when needed. |
| **Storage** | A writable destination with enough free space for the selected outputs. |

<a id="custos-getting-started"></a>

## 🚀 Getting Started

### 1. Set Up the Environment

Open Command Prompt in the project root and run:

```bat
setup_environment.bat
```

Follow the setup instructions and check that the tools required by your selected collectors are available.

### 2. Launch Custos

Run the launcher in the project root:

```bat
launch.bat
```

Approve the Windows administrator request if prompted.

### 3. Prepare the Acquisition

1. Run **Readiness Check** and review the findings.
2. Create a case and choose its evidence destination, or open an existing case.
3. Open **Acquisition** and select **Quick**, **Standard**, or **Custom**.
4. For Custom, select the artifacts you need.

### 4. Review and Start the Acquisition

1. Click **Review plan** and confirm the selected artifacts and output location.
2. If all inputs are ready, click **Start Acquisition**.
3. If prerequisites are required, select **Check Prerequisite Policy** and review the required exports.
4. Start prerequisite collection. For a Standard run, select **Start Standard Acquisition** when the exports are ready.
5. Track progress and review diagnostics in **Collection Monitor**.

### 5. Review the Output

Open **Collected Artifacts**, select the case and run, and expand an artifact to inspect its saved files. Use **Acquisition History** to review the overall outcome and **Audit Logs** to trace recorded actions.

### Running Individual Collectors

For standalone operation, open the relevant folder under `Artifacts Collectors` and read its guide. Run the collector’s own `launch.bat` where provided. Follow the collector-specific prompts for the output destination and any required inputs. Standalone defaults may differ from the desktop workflow.

## 📑 Output and Reporting

### Collector Results

Custos groups desktop acquisition outputs by case, run, and artifact. A collector may produce raw files, structured inventories, summaries, CSV exports, and an integrity report. The exact files depend on the source and collection outcome.

The following example shows selected folders and files from a Standard acquisition:

```text
Collected Artifacts/
└── Case Reference - Examiner Name - Date & Time/
    ├── case.json
    ├── logs/
    └── acquisitions/
        └── Case Reference - Profile Code - Date - Time/
            ├── Prerequisite Artifact Result/
            │   ├── A08 - Registry Hives/
            │   └── A09 - Windows Event Logs/
            ├── A01 - RAM/
            ├── A02 - Running Processes/
            │   ├── Running Processes - Inventory.json
            │   └── Running Processes - Integrity Report.json
            ├── A03 - Network Connections/
            ├── A08 - Registry Hives/
            ├── A09 - Windows Event Logs/
            ├── ... remaining artifacts
            └── run.json
```

The prerequisite folder appears when required. A08 and A09 can also appear in the main artifact list for the same run. These entries do not increase the Standard profile beyond 50 artifacts.

### Run References

Readable run references follow `<Case Reference>-<Profile Code>-<YYYYMMDD>-<HHMMSS>`.

- **Quick:** `52990-QCK-20261222-205603`
- **Standard:** `52990-STD-20261222-213449`

Custos keeps internal case and run UUIDs separate from readable references. The same case can contain multiple runs with distinct identifiers.

### Integrity Reports

The collector-level report follows `<Artifact Name> - Integrity Report.json`. Review its file entries, SHA-256 values, verification status, timestamps, and any reported errors. A successful file verification can coexist with a partial collection outcome.

Collection records should identify:

- Artifact and source.
- Collection date, time, and time-zone context.
- Collection method.
- Destination and generated files.
- Success, failure, or partial completion.
- Unavailable information and known limitations.

### Planned Reports

| Report | Contents |
|---|---|
| **Executive Report** | Investigation scope, supported findings, and significant limitations. |
| **Technical Report** | Collection details, methods, evidence references, and relevant records. |
| **Artifact Report** | Artifact-specific results and field explanations. |
| **Timeline Report** | Supported events arranged chronologically with source references. |
| **Integrity Report** | Collector-level JSON reports are implemented; integrated case-level integrity reports are planned. |
| **Case Export** | Selected reports, structured records, and associated evidence references. |

Planned investigation report formats include **HTML**, **PDF**, and **JSON**. Individual collectors already produce JSON and, where applicable, CSV outputs.

## 🗄️ Database Management

Custos stores application metadata in the original examiner’s local application data directory:

```text
%LOCALAPPDATA%\CustosForensicSuite\custos-metadata.sqlite3
```

| Table | Purpose |
|---|---|
| `cases` | Case references, examiner details, status, and storage paths. |
| `runs` | Acquisition profiles, run identifiers, timing, and outcomes. |
| `run_jobs` | Individual artifact jobs, states, and diagnostics. |
| `audit_events` | Timestamped application and acquisition events. |
| `preferences` | Saved application settings. |

RAM images, exported registry hives, event logs, and other evidence files remain in the selected evidence destination.

## ✅ Validation and Quality

Collector validation should cover:

- Comparison with appropriate Windows sources or trusted reference tools.
- Review of field meanings, timestamps, and record counts where applicable.
- Handling of missing sources, denied access, and empty results.
- Clear reporting of errors and partial collection.
- Documentation of the tested Windows environment.
- Confirmation that output can be interpreted using the collector's `<Artifact Name>_Guide.md`.

Implementation and validation status must be documented per collector. Successful execution alone does not prove complete acquisition.

<a id="custos-development-roadmap"></a>

## 🗺️ Development Roadmap

### Part 1 — Implemented

- [x] Integrate 50 artifact collectors into the PySide6 desktop application.
- [x] Support Quick, Standard, and Custom acquisition.
- [x] Manage cases and store application metadata in SQLite.
- [x] Review plans, resolve prerequisites, and monitor collector jobs.
- [x] Generate collector-level SHA-256 integrity reports.
- [x] Browse evidence, review acquisition history, and inspect audit logs.
- [x] Provide Light, Dark, and Ember Glass themes.

### Part 2 — Planned

- [ ] Expand the catalogue to approximately 90 artifacts in total and introduce Full acquisition.
- [ ] Add case-wide integrity verification and evidence hashing reports.
- [ ] Implement AES-256-GCM encryption and protected exports.
- [ ] Record formal chain-of-custody events.
- [ ] Generate PDF, HTML, and JSON investigation reports.
- [ ] Evaluate portable deployment using a USB drive or external SSD.
- [ ] Extend integration testing and validate deployment across Windows systems.

## 🔮 Long-Term Research and Possible Enhancements

These are possible research directions rather than committed deliverables:

- Offline evidence collection and analysis.
- Extended memory analysis.
- Rule-based detection and IOC matching.
- Evidence-linked AI summaries.
- Cross-artifact timeline correlation.
- Plugin-based collector expansion.
- Controlled concurrency for suitable collection tasks.
- Remote acquisition research.
- Linux and macOS support.
- Threat-intelligence and SIEM integration.

<a id="custos-authors-and-team"></a>

## 👨‍💻 Authors and Team

| Team Member | Project Role |
|---|---|
| **Ayan Shahid** | Project lead, artifact collector development, desktop GUI development, integration, and testing. |
| **Muhammad Tayyab Ayub** | Artifact collector development, desktop GUI design, development, and testing. |
| **Muhammad Faizan Ali** | Artifact collector development, documentation, test case preparation, and acquisition retesting. |

The team shares responsibility for research, implementation, documentation, validation, and integration according to the approved work allocation.

**Supervisor:** Ms. Afia Ishaq (Lecturer)  
**Academic Program:** Bachelor of Science in Cyber Security  
**Institution:** Riphah International University

## ⚠️ Usage

Use Custos only on systems and evidence you are authorized to examine.

Live acquisition can change system state. Collection methods, errors, and limitations should be documented as part of the investigation.
