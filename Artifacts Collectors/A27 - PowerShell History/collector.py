import os
import argparse
import json
import hashlib
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET


# ============================================================
# Custos Forensic Suite
# A27 - PowerShell History
# Prototype Collector
# ============================================================

OUTPUT_ROOT = Path(__file__).resolve().parent
EVIDENCE_ROOT = OUTPUT_ROOT
DERIVED_ROOT = OUTPUT_ROOT

ORIGINAL_PROFILE = os.environ.get("CUSTOS_ORIGINAL_PROFILE")
if ORIGINAL_PROFILE:
    HISTORY_SOURCE = (
        Path(ORIGINAL_PROFILE).expanduser()
        / "AppData"
        / "Roaming"
        / "Microsoft"
        / "Windows"
        / "PowerShell"
        / "PSReadLine"
        / "ConsoleHost_history.txt"
    )
else:
    HISTORY_SOURCE = (
        Path(os.environ.get("APPDATA", ""))
        / "Microsoft"
        / "Windows"
        / "PowerShell"
        / "PSReadLine"
        / "ConsoleHost_history.txt"
    )

# Native Windows Event Log channels relevant to A27.
EVENT_LOGS = [
    {
        "id": "A27-WindowsPowerShell",
        "channel": "Windows PowerShell",
        "filename": "Windows_PowerShell.evtx",
    },
    {
        "id": "A27-PowerShellOperational",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "filename": "Microsoft-Windows-PowerShell_Operational.evtx",
    },
    {
        "id": "A27-PowerShellAdmin",
        "channel": "Microsoft-Windows-PowerShell/Admin",
        "filename": "Microsoft-Windows-PowerShell_Admin.evtx",
    },
    {
        "id": "A27-DSCFileDownloadManager",
        "channel": (
            "Microsoft-Windows-PowerShell-"
            "DesiredStateConfiguration-FileDownloadManager/Operational"
        ),
        "filename": (
            "Microsoft-Windows-PowerShell-"
            "DesiredStateConfiguration-FileDownloadManager_Operational.evtx"
        ),
    },
]


# ------------------------------------------------------------
# Utility functions
# ------------------------------------------------------------

def _canonical_integrity_report(report):
    # Isolated embedded implementation: collector globals cannot shadow its imports.
    _inline_namespace = {}
    exec('"""Canonical post-save integrity reports; never evidence of acquisition-time hashing."""\nimport hashlib\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\n\ndef _now():\n    return datetime.now(timezone.utc).isoformat()\n\n\ndef _metadata(info):\n    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino)\n\n\ndef _read_hash(path):\n    digest = hashlib.sha256()\n    with path.open(\'rb\') as stream:\n        for chunk in iter(lambda: stream.read(1024 * 1024), b\'\'):\n            digest.update(chunk)\n    return digest.hexdigest()\n\n\ndef canonical_report(source):\n    root = Path(source[\'output_directory\']).resolve()\n    outputs = []\n    for original in source.get(\'outputs\', []):\n        entry = dict.fromkeys((\'path\', \'size_bytes\', \'sha256\', \'verification_sha256\',\n                              \'verification_status\', \'error\'))\n        entry[\'path\'] = original[\'path\']\n        entry[\'verification_status\'] = \'failed\'\n        try:\n            path = (root / original[\'path\']).resolve()\n            path.relative_to(root)\n            before = path.stat()\n            metadata = _metadata(before)\n            entry[\'size_bytes\'] = before.st_size\n            entry[\'sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during first read\')\n            entry[\'verification_sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during independent verification read\')\n            if entry[\'sha256\'] != entry[\'verification_sha256\']:\n                raise RuntimeError(\'Saved-file SHA-256 mismatch between independent reads\')\n            entry[\'verification_status\'] = \'verified\'\n        except (OSError, ValueError, RuntimeError) as exc:\n            entry[\'error\'] = str(exc)\n        outputs.append(entry)\n    failed = any(item[\'verification_status\'] == \'failed\' for item in outputs)\n    return {\n        \'schema_version\': 1,\n        \'artifact_name\': source.get(\'artifact_name\') or root.name.removesuffix(\'_Output\'),\n        \'collector\': source.get(\'collector\', \'collector.py\'),\n        \'hash_algorithm\': \'SHA-256\',\n        \'verification_status\': \'failed\' if failed else \'verified\' if outputs else \'not_run\',\n        \'verification_method\': \'Two independent reads of saved output files; SHA-256 comparison and size, mtime, ctime, device and file identity stability checks. Not acquisition-time hashing.\',\n        \'collection_status\': \'partial\' if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_status\'),\n        \'collection_exit_code\': 1 if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_exit_code\'),\n        \'output_directory\': str(root),\n        \'outputs\': sorted(outputs, key=lambda item: item[\'path\'].casefold()),        \'error\': source.get(\'error\'),\n        \'errors\': source.get(\'errors\', []),\n        \'generated_at_utc\': _now(),\n    }\n', _inline_namespace)
    report.setdefault('artifact_name', _inline_namespace['Path'](__file__).resolve().parent.name.split(' - ', 1)[1])
    canonical = _inline_namespace['canonical_report'](report)
    return canonical


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def run_command(args):
    """
    Execute a Windows command and return:
        return_code, stdout, stderr
    """
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )
        return result.returncode, result.stdout, result.stderr

    except FileNotFoundError as exc:
        return -1, "", str(exc)

    except Exception as exc:
        return -1, "", str(exc)


def sha256_file(path, chunk_size=1024 * 1024):
    h = hashlib.sha256()

    with _report_open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)

            if not chunk:
                break

            h.update(chunk)

    return h.hexdigest()


def file_metadata(path):
    stat = _report_stat(path)

    return {
        "path": str(path),
        "size": stat.st_size,
        "modified": datetime.fromtimestamp(
            stat.st_mtime, timezone.utc
        ).isoformat(),
    }


def ensure_directories():
    EVIDENCE_ROOT.mkdir(parents=True, exist_ok=True)
    DERIVED_ROOT.mkdir(parents=True, exist_ok=True)


# ------------------------------------------------------------
# PSReadLine history
# ------------------------------------------------------------

def acquire_psreadline_history():
    result = {
        "artifact": "PSReadLine History",
        "source_path": str(HISTORY_SOURCE),
        "status": None,
        "evidence_path": None,
        "size": None,
        "sha256": None,
        "entry_count": None,
        "errors": [],
    }

    if not HISTORY_SOURCE.exists():
        result["status"] = "SOURCE_UNAVAILABLE"
        return result

    if not HISTORY_SOURCE.is_file():
        result["status"] = "SOURCE_UNAVAILABLE"
        result["errors"].append("History source exists but is not a regular file.")
        return result

    evidence_path = EVIDENCE_ROOT / "ConsoleHost_history.txt"

    try:
        # Byte-for-byte copy.
        if evidence_path.exists():
            raise FileExistsError(
                f"Output collision; existing file was not overwritten: {evidence_path}"
            )
        with HISTORY_SOURCE.open("rb") as source_stream, evidence_path.open("xb") as target_stream:
            shutil.copyfileobj(source_stream, target_stream)
        shutil.copystat(HISTORY_SOURCE, evidence_path)

        result["status"] = "COLLECTED"
        result["evidence_path"] = str(evidence_path)
        result["size"] = evidence_path.stat().st_size
        result["sha256"] = sha256_file(evidence_path)

    except PermissionError as exc:
        result["status"] = "ACCESS_DENIED"
        result["errors"].append(str(exc))
        return result

    except Exception as exc:
        result["status"] = "ACQUISITION_FAILED"
        result["errors"].append(str(exc))
        return result

    # Parse ONLY the acquired copy.
    try:
        with evidence_path.open("r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()

        entries = []

        for line_number, line in enumerate(lines, start=1):
            command = line.rstrip("\r\n")

            if command.strip():
                entries.append(
                    {
                        "line_number": line_number,
                        "command": command,
                    }
                )

        result["entry_count"] = len(entries)
        result["parsed_entries"] = entries
        result["status"] = "SUCCESS"

    except Exception as exc:
        result["status"] = "COLLECTED_BUT_NOT_PARSED"
        result["errors"].append(str(exc))

    return result


# ------------------------------------------------------------
# Windows Event Log discovery
# ------------------------------------------------------------

def discover_event_log(channel):
    code, stdout, stderr = run_command(
        ["wevtutil", "gl", channel]
    )

    if code != 0:
        return {
            "status": "SOURCE_UNAVAILABLE",
            "channel": channel,
            "configuration": None,
            "error": stderr.strip() or stdout.strip(),
        }

    return {
        "status": "AVAILABLE",
        "channel": channel,
        "configuration": stdout.strip(),
        "error": None,
    }


# ------------------------------------------------------------
# EVTX acquisition
# ------------------------------------------------------------

def acquire_evtx(log_definition):
    channel = log_definition["channel"]
    filename = log_definition["filename"]

    result = {
        "artifact": log_definition["id"],
        "channel": channel,
        "status": None,
        "source": None,
        "acquisition": {},
        "verification": {},
        "sha256": None,
        "record_count": None,
        "parsed_record_count": None,
        "malformed_count": 0,
        "events": [],
        "errors": [],
    }

    # First discover the channel.
    discovery = discover_event_log(channel)
    result["source"] = discovery

    if discovery["status"] != "AVAILABLE":
        result["status"] = "SOURCE_UNAVAILABLE"
        if discovery.get("error"):
            result["errors"].append(discovery["error"])
        return result

    evidence_path = EVIDENCE_ROOT / filename

    acquisition_start = utc_now()

    code, stdout, stderr = run_command(
        [
            "wevtutil",
            "epl",
            channel,
            str(evidence_path),
            "/ow:false",
        ]
    )

    acquisition_end = utc_now()

    result["acquisition"] = {
        "status": "COLLECTED" if code == 0 else "FAILED",
        "acquisition_start": acquisition_start,
        "acquisition_end": acquisition_end,
        "evidence_path": str(evidence_path),
        "stdout": stdout.strip(),
        "stderr": stderr.strip(),
    }

    if code != 0:
        if "Access is denied" in stderr:
            result["status"] = "ACCESS_DENIED"
        else:
            result["status"] = "ACQUISITION_FAILED"

        result["errors"].append(
            stderr.strip() or "wevtutil epl failed."
        )

        return result

    if not evidence_path.exists():
        result["status"] = "ACQUISITION_FAILED"
        result["errors"].append(
            "wevtutil reported success but evidence file was not created."
        )
        return result

    # Hash the preserved evidence.
    result["sha256"] = sha256_file(evidence_path)

    result["acquisition"]["size"] = _report_stat(evidence_path).st_size

    # --------------------------------------------------------
    # Validate EVTX using native Windows tooling.
    # --------------------------------------------------------

    code, stdout, stderr = run_command(
        [
            "wevtutil",
            "gli",
            str(evidence_path),
            "/lf:true",
        ]
    )

    if code != 0:
        result["verification"] = {
            "status": "INVALID_EVTX",
            "output": stdout.strip(),
            "error": stderr.strip(),
        }

        result["status"] = "INVALID_EVTX"
        result["errors"].append(
            stderr.strip() or "wevtutil gli failed."
        )
        return result

    verification_output = stdout.strip()

    result["verification"] = {
        "status": "VALID",
        "output": verification_output,
    }

    # Extract native EVTX record count.
    for line in verification_output.splitlines():
        if line.lower().startswith("numberoflogrecords:"):
            try:
                result["record_count"] = int(
                    line.split(":", 1)[1].strip()
                )
            except ValueError:
                pass

    # --------------------------------------------------------
    # Parse preserved EVTX.
    # --------------------------------------------------------

    code, stdout, stderr = run_command(
        [
            "wevtutil",
            "qe",
            str(evidence_path),
            "/lf:true",
            "/f:xml",
        ]
    )

    if code != 0:
        result["status"] = "COLLECTED_BUT_NOT_PARSED"
        result["errors"].append(
            stderr.strip() or "wevtutil qe failed."
        )
        return result

    xml_text = stdout

    events = []
    malformed_count = 0

    # wevtutil normally returns multiple Event XML elements.
    # Wrap them temporarily so ElementTree can parse the stream.
    try:
        wrapped = "<Events>" + xml_text + "</Events>"
        root = ET.fromstring(wrapped)

    except ET.ParseError:
        # Fallback: try individual <Event> blocks.
        events_xml = []
        remaining = xml_text

        while "<Event" in remaining:
            start = remaining.find("<Event")
            end = remaining.find("</Event>", start)

            if end == -1:
                break

            end += len("</Event>")
            events_xml.append(remaining[start:end])
            remaining = remaining[end:]

        for event_xml in events_xml:
            try:
                event_root = ET.fromstring(event_xml)
                parsed = parse_event(event_root)

                if parsed:
                    events.append(parsed)

            except Exception:
                malformed_count += 1

        root = None

    if root is not None:
        for event_root in root.findall("Event"):
            try:
                parsed = parse_event(event_root)

                if parsed:
                    events.append(parsed)

            except Exception:
                malformed_count += 1

    result["events"] = events
    result["parsed_record_count"] = len(events)
    result["malformed_count"] = malformed_count

    if malformed_count > 0:
        result["status"] = "COLLECTED_BUT_NOT_PARSED"

    else:
        result["status"] = "SUCCESS"

    return result


# ------------------------------------------------------------
# EVTX XML parser
# ------------------------------------------------------------

def parse_event(event):
    system = event.find("System")

    if system is None:
        return None

    def text_at(path):
        node = system.find(path)

        if node is None:
            return None

        return node.text

    provider = system.find("Provider")

    event_id = text_at("EventID")

    try:
        event_id = int(event_id)
    except (TypeError, ValueError):
        pass

    record_id = text_at("EventRecordID")

    try:
        record_id = int(record_id)
    except (TypeError, ValueError):
        pass

    execution = system.find("Execution")
    correlation = system.find("Correlation")
    security = system.find("Security")

    parsed = {
        "provider": (
            provider.get("Name")
            if provider is not None
            else None
        ),
        "provider_guid": (
            provider.get("Guid")
            if provider is not None
            else None
        ),
        "event_id": event_id,
        "version": text_at("Version"),
        "level": text_at("Level"),
        "task": text_at("Task"),
        "opcode": text_at("Opcode"),
        "keywords": text_at("Keywords"),
        "time_created": (
            system.find("TimeCreated").get("SystemTime")
            if system.find("TimeCreated") is not None
            else None
        ),
        "event_record_id": record_id,
        "channel": text_at("Channel"),
        "computer": text_at("Computer"),
        "execution": {},
        "correlation": {},
        "security": {},
        "event_data": {},
    }

    if execution is not None:
        parsed["execution"] = {
            "process_id": execution.get("ProcessID"),
            "thread_id": execution.get("ThreadID"),
        }

    if correlation is not None:
        parsed["correlation"] = {
            "activity_id": correlation.get("ActivityID"),
            "related_activity_id": correlation.get(
                "RelatedActivityID"
            ),
        }

    if security is not None:
        parsed["security"] = {
            "user_id": security.get("UserID")
        }

    event_data = event.find("EventData")

    if event_data is not None:
        for data in event_data.findall("Data"):
            name = data.get("Name")

            if name:
                parsed["event_data"][name] = data.text

            else:
                # Preserve unnamed EventData rather than losing it.
                parsed["event_data"].setdefault(
                    "_unnamed",
                    []
                ).append(data.text)

    return parsed


# ------------------------------------------------------------
# Main collector
# ------------------------------------------------------------

def main():
    global EVIDENCE_ROOT, DERIVED_ROOT
    parser = argparse.ArgumentParser(
        description="Custos A27 PowerShell History collector"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "PowerShell History_Output",
        help="Destination directory for all collected and generated files.",
    )
    args = parser.parse_args()
    output_root = args.output_dir.expanduser().resolve()
    EVIDENCE_ROOT = output_root / "PowerShell History_Files"
    DERIVED_ROOT = output_root
    expected_outputs = [
        EVIDENCE_ROOT / "ConsoleHost_history.txt",
        DERIVED_ROOT / "PowerShell History.json",
        *(EVIDENCE_ROOT / item["filename"] for item in EVENT_LOGS),
    ]
    collisions = [path for path in expected_outputs if path.exists()]
    if collisions:
        print(
            "[FATAL] Output collision; no files were overwritten: "
            + ", ".join(str(path) for path in collisions)
        )
        raise SystemExit(2)
    ensure_directories()

    generated = utc_now()

    report = {
        "artifact_id": "A27",
        "artifact_name": "PowerShell History",
        "source_type": [
            "PSReadLine history",
            "Windows Event Log / EVTX",
        ],
        "generated": generated,
        "status": "COLLECTING",
        "collection_scope": {
            "psreadline_history": str(HISTORY_SOURCE),
            "event_logs": [
                item["channel"]
                for item in EVENT_LOGS
            ],
        },
        "sources": [],
        "summary": {},
        "errors": [],
    }

    # --------------------------------------------------------
    # 1. PSReadLine
    # --------------------------------------------------------

    history_result = acquire_psreadline_history()

    report["sources"].append(history_result)

    # --------------------------------------------------------
    # 2. Event Logs
    # --------------------------------------------------------

    for log_definition in EVENT_LOGS:

        # Discover first.
        discovery = discover_event_log(
            log_definition["channel"]
        )

        # If discovery fails, do not attempt acquisition.
        if discovery["status"] != "AVAILABLE":
            result = {
                "artifact": log_definition["id"],
                "channel": log_definition["channel"],
                "status": "SOURCE_UNAVAILABLE",
                "source": discovery,
                "acquisition": {
                    "status": "NOT_ATTEMPTED"
                },
                "verification": {},
                "sha256": None,
                "record_count": None,
                "parsed_record_count": 0,
                "malformed_count": 0,
                "events": [],
                "errors": [
                    discovery.get("error")
                ] if discovery.get("error") else [],
            }

            report["sources"].append(result)
            continue

        result = acquire_evtx(log_definition)

        report["sources"].append(result)

    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

    history = next(
        (
            item for item in report["sources"]
            if item.get("artifact") == "PSReadLine History"
        ),
        None
    )

    evtx_sources = [
        item for item in report["sources"]
        if item.get("artifact", "").startswith("A27-")
    ]

    report["summary"] = {
        "history_available": (
            history is not None
            and history.get("status") in
            ["SUCCESS", "COLLECTED", "COLLECTED_BUT_NOT_PARSED"]
        ),
        "history_entry_count": (
            history.get("entry_count")
            if history
            else None
        ),
        "event_log_count": len(evtx_sources),
        "event_logs_collected": sum(
            1 for item in evtx_sources
            if item.get("status") == "SUCCESS"
        ),
        "event_logs_with_zero_records": sum(
            1 for item in evtx_sources
            if item.get("record_count") == 0
        ),
        "total_evtx_records_declared": sum(
            item.get("record_count") or 0
            for item in evtx_sources
        ),
        "total_evtx_records_parsed": sum(
            item.get("parsed_record_count") or 0
            for item in evtx_sources
        ),
        "total_malformed_records": sum(
            item.get("malformed_count") or 0
            for item in evtx_sources
        ),
    }

    # --------------------------------------------------------
    # Overall status
    # --------------------------------------------------------

    successful_sources = [
        item for item in report["sources"]
        if item.get("status") == "SUCCESS"
    ]

    if successful_sources:
        report["status"] = "SUCCESS"
    elif report["sources"]:
        report["status"] = "SOURCE_UNAVAILABLE"
    else:
        report["status"] = "FAILED"

    # --------------------------------------------------------
    # Write derived JSON.
    # --------------------------------------------------------

    output_path = DERIVED_ROOT / "PowerShell History.json"

    with _report_open(output_path, "x", encoding="utf-8") as f:
        json.dump(
            report,
            f,
            indent=2,
            ensure_ascii=False
        )

    print(json.dumps(report, indent=2, ensure_ascii=False))
    print()
    print(f"Derived report: {output_path}")




# Legacy reporting streams stay in memory; acquired evidence still uses native IO.
_REPORT_MEMORY = {}

def _report_key(path):
    from pathlib import Path
    from fnmatch import fnmatchcase
    path = Path(path)
    if path.name.endswith('.tmp'):
        path = path.with_name(path.name[:-4])
    if any(part.casefold() in {'acquiredfiles', 'acquired', 'files', 'evidencefiles'} for part in path.parts[:-1]):
        return None
    return path if any(fnmatchcase(path.name.casefold(), pattern) for pattern in _REPORT_PATTERNS) else None

def _report_open(path, mode='r', *args, **kwargs):
    from pathlib import Path
    import io
    key = _report_key(path)
    if key is None:
        return Path(path).open(mode, *args, **kwargs)
    encoding = kwargs.get('encoding') or 'utf-8'
    binary = 'b' in mode
    if not any(flag in mode for flag in 'wax'):
        if key not in _REPORT_MEMORY:
            return Path(path).open(mode, *args, **kwargs)
        raw = _REPORT_MEMORY[key]
        return io.BytesIO(raw) if binary else io.StringIO(raw.decode(encoding))
    class ReportStream(io.BytesIO if binary else io.StringIO):
        _in_memory_report = True
        def close(self):
            if not self.closed:
                value = self.getvalue()
                _REPORT_MEMORY[key] = value if binary else value.encode(encoding)
            super().close()
    return ReportStream()

def _report_write_text(path, text, *args, **kwargs):
    with _report_open(path, 'w', *args, **kwargs) as stream:
        return stream.write(text)

def _report_replace(source, destination):
    import os
    if _report_key(destination) is None:
        return os.replace(source, destination)

def _report_stat(path):
    from pathlib import Path
    from types import SimpleNamespace
    key = _report_key(path)
    if key in _REPORT_MEMORY:
        return SimpleNamespace(st_size=len(_REPORT_MEMORY[key]), st_mtime=0, st_ctime=0, st_mtime_ns=0, st_ctime_ns=0)
    return Path(path).stat()

_REPORT_PATTERNS = ()

def _run_with_integrity_manifest(main):
    import builtins
    import datetime as _integrity_datetime
    import hashlib as _integrity_hashlib
    import json as _integrity_json
    import os as _integrity_os
    import secrets as _integrity_secrets
    import sys as _integrity_sys
    from pathlib import Path as _IntegrityPath

    arguments = _integrity_sys.argv[1:]
    if any(argument in {"-h", "--help"} for argument in arguments):
        return main()

    launcher_output_response = None
    launcher_output_directory = None
    collector_directory = _IntegrityPath(_integrity_sys.argv[0]).resolve().parent
    artifact_id = collector_directory.name.split(" ", 1)[0]
    artifact_display_name = collector_directory.name.split(" - ", 1)[1]
    default_output_directory = collector_directory / f"{artifact_display_name}_Output"
    has_output = any(
        argument.partition("=")[0] in {
            "-o", "--out", "--output", "--output-dir", "--output-directory"
        }
        for argument in arguments
    )
    if not has_output:
        output_option = "--output-dir"
        if output_option is None:
            raise RuntimeError(f"No launcher output option is configured for {artifact_id}.")
        selected_folder = ""
        if _integrity_os.environ.get("CUSTOS_LAUNCHER_OUTPUT_PROMPT") == "1":
            selected_folder = input(
                f"Enter a custom output folder, or press Enter for the default [{default_output_directory}]: "
            ).strip().strip("\"'")
        output_directory = _IntegrityPath(
            _integrity_os.path.expandvars(
                _integrity_os.path.expanduser(selected_folder)
            )
        ) if selected_folder else default_output_directory
        output_directory = output_directory.resolve()
        output_directory.mkdir(parents=True, exist_ok=True)
        launcher_output_directory = output_directory
        arguments.extend((output_option, str(output_directory)))
        _integrity_sys.argv[:] = [_integrity_sys.argv[0], *arguments]

    def utc_now():
        return _integrity_datetime.datetime.now(
            _integrity_datetime.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")

    def snapshot(directory):
        if not directory.is_dir():
            return {}
        result = {}
        skipped = {".git", ".venv", "venv", "__pycache__", "output & validation"}
        def raise_walk_error(error):
            raise error
        for current, folders, filenames in _integrity_os.walk(
            directory, onerror=raise_walk_error
        ):
            folders[:] = [name for name in folders if name.casefold() not in skipped]
            for filename in filenames:
                path = _IntegrityPath(current) / filename
                if path.is_symlink():
                    continue
                info = path.stat()
                result[path] = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        return result

    collector_directory = _IntegrityPath(_integrity_sys.argv[0]).resolve().parent
    output_options = {
        "-o": False, "--out": False, "--output": False,
        "--output-dir": True, "--output-directory": True,
        "--destination": True, "--dest": True,
    }
    selected = None
    for index, argument in enumerate(arguments):
        option, separator, value = argument.partition("=")
        if option in output_options:
            if separator:
                selected = (value, output_options[option])
            elif index + 1 < len(arguments) and not arguments[index + 1].startswith("-"):
                selected = (arguments[index + 1], output_options[option])
    if selected is None:
        configured = next((
            value for name, value in _integrity_os.environ.items()
            if name.startswith("CUSTOS_") and "OUTPUT" in name and value.strip()
        ), None)
        if configured:
            selected = (configured, False)
    if selected is None or not selected[0].strip():
        output_root = default_output_directory
    else:
        value, is_directory = selected
        output_root = _IntegrityPath(
            _integrity_os.path.expandvars(
                _integrity_os.path.expanduser(value.strip().strip("\"'"))
            )
        )
        if not output_root.is_absolute():
            output_root = _IntegrityPath.cwd() / output_root
        if not is_directory and output_root.suffix and not output_root.is_dir():
            output_root = output_root.parent
        output_root = output_root.resolve()

    if launcher_output_directory is not None:
        output_root = launcher_output_directory

    manifest_path = output_root / f"{artifact_display_name}_Hash & Timestamp Report.json"
    if manifest_path.exists():
        raise FileExistsError(f"Existing report preserved; choose a fresh output directory: {manifest_path}")
    before = snapshot(output_root)
    _REPORT_MEMORY.clear()
    started_at = utc_now()
    original_input = builtins.input

    def tracked_input(prompt=""):
        nonlocal output_root, before, launcher_output_response
        is_output_prompt = any(
            word in prompt.casefold() for word in ("output", "destination", "save")
        )
        if is_output_prompt and launcher_output_response is not None:
            response = launcher_output_response
            launcher_output_response = None
        elif is_output_prompt and not _integrity_sys.stdin.isatty():
            response = str(default_output_directory)
        else:
            response = original_input(prompt)
            if is_output_prompt and not response.strip():
                response = str(default_output_directory)
        if is_output_prompt:
            value = response.strip().strip("\"'")
            if value:
                output_root = _IntegrityPath(
                    _integrity_os.path.expandvars(
                        _integrity_os.path.expanduser(value)
                    )
                )
                if not output_root.is_absolute():
                    output_root = _IntegrityPath.cwd() / output_root
                output_root = output_root.resolve()
                before = snapshot(output_root)
        return response

    result = 0
    failure = None
    builtins.input = tracked_input
    try:
        result = main()
        if result is None:
            result = 0
    except BaseException as error:
        failure = error
        result = error.code if isinstance(error, SystemExit) and isinstance(error.code, int) else 1
    finally:
        builtins.input = original_input

    ended_at = utc_now()
    artifact_id = collector_directory.name.split(" ", 1)[0]
    artifact_display_name = collector_directory.name.split(" - ", 1)[1]
    run_timestamp = _integrity_datetime.datetime.now(
        _integrity_datetime.timezone.utc
    ).strftime("%Y%m%dT%H%M%S.%fZ")
    manifest_path = output_root / f"{artifact_display_name}_Hash & Timestamp Report.json"
    consolidated_reports = {}
    report_paths = set()
    for path, raw in _REPORT_MEMORY.items():
        try:
            relative = path.resolve().relative_to(output_root)
        except ValueError:
            relative = _IntegrityPath(path.name)
        try:
            content = _integrity_json.loads(raw.decode("utf-8-sig")) if path.suffix.lower() == ".json" else raw.decode("utf-8-sig")
            content_encoding = "json" if path.suffix.lower() == ".json" else "utf-8"
        except (ValueError, UnicodeError):
            content = __import__("base64").b64encode(raw).decode("ascii")
            content_encoding = "base64"
        consolidated_reports[str(relative)] = {
            "original_path": str(relative), "sha256": _integrity_hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw), "content": content, "content_encoding": content_encoding,
        }
    outputs = []
    verification_errors = 0
    for path, metadata in snapshot(output_root).items():
        if path == manifest_path or path in report_paths or before.get(path) == metadata:
            continue
        try:
            info = path.stat()
            current = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            if current != metadata:
                raise RuntimeError(f"Output changed before SHA-256 calculation: {path}")
            digest = _integrity_hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            info = path.stat()
            if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != current:
                raise RuntimeError(f"Output changed during SHA-256 calculation: {path}")
        except (OSError, RuntimeError) as error:
            verification_errors += 1
            print(f"SHA-256 verification failed for {path}: {error}", file=_integrity_sys.stderr)
            outputs.append({
                "path": path.relative_to(output_root).as_posix(),
                "size_bytes": metadata[0],
                "sha256": None,
                "verification_status": "failed",
                "error": str(error),
            })
            continue
        outputs.append({
            "path": path.relative_to(output_root).as_posix(),
            "size_bytes": metadata[0],
            "sha256": digest.hexdigest(),
            "last_modified_utc": _integrity_datetime.datetime.fromtimestamp(info.st_mtime, _integrity_datetime.timezone.utc).isoformat(),
            "hash_timestamp_utc": utc_now(),
            "verification_status": "verified",
        })
    outputs.sort(key=lambda item: item["path"].casefold())
    verification_status = "failed" if verification_errors else "verified" if outputs else "not_run"
    if verification_errors and result == 0:
        result = 1
    report = {
        "artifact_id": artifact_id,
        "collector": _IntegrityPath(_integrity_sys.argv[0]).name,
        "hash_algorithm": "SHA-256",
        "verification_status": verification_status,
        "verification_method": "File size, modification time, and creation time remained unchanged during SHA-256 calculation.",
        "collection_started_at_utc": started_at,
        "collection_ended_at_utc": ended_at,
        "collection_status": "partial" if result == 1 else "completed" if result == 0 else "failed",
        "collection_exit_code": result,
        "output_directory": str(output_root),
        "outputs": outputs,
        "consolidated_reports": consolidated_reports,
    }
    if failure is not None and not isinstance(failure, SystemExit):
        report["error"] = {"type": type(failure).__name__, "message": str(failure)}

    if not output_root.is_dir() and result != 0:
        output_root = default_output_directory
        output_root.mkdir(parents=True, exist_ok=True)
        manifest_path = output_root / manifest_path.name
        report["output_directory"] = str(output_root)
        report["outputs"] = []
    else:
        output_root.mkdir(parents=True, exist_ok=True)
    temporary_path = manifest_path.with_name(
        f".{manifest_path.name}.{_integrity_secrets.token_hex(4)}.tmp"
    )
    report = _canonical_integrity_report(report)
    result = report["collection_exit_code"]
    try:
        with temporary_path.open("x", encoding="utf-8", newline="\n") as stream:
            _integrity_json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            _integrity_os.fsync(stream.fileno())
        _integrity_os.replace(temporary_path, manifest_path)
    finally:
        temporary_path.unlink(missing_ok=True)
    if failure is not None:
        raise failure.with_traceback(failure.__traceback__)
    return result


if __name__ == "__main__":
    raise SystemExit(_run_with_integrity_manifest(main))