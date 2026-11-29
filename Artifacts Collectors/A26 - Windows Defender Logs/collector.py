from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET


# ============================================================
# A26 - Windows Defender Logs
# Native acquisition using Windows wevtutil
# ============================================================

ARTIFACT_ID = "A26"
ARTIFACT_NAME = "Windows Defender Logs"

CHANNEL = "Microsoft-Windows-Windows Defender/Operational"

OUTPUT_DIR = Path(__file__).resolve().parent
EVIDENCE_DIR = OUTPUT_DIR
DERIVED_DIR = OUTPUT_DIR

EVIDENCE_FILE = EVIDENCE_DIR / "WindowsDefender_Operational.evtx"
DERIVED_FILE = DERIVED_DIR / "Windows Defender Logs.json"


# ============================================================
# Utility functions
# ============================================================

def _canonical_integrity_report(report):
    # Isolated embedded implementation: collector globals cannot shadow its imports.
    _inline_namespace = {}
    exec('"""Canonical post-save integrity reports; never evidence of acquisition-time hashing."""\nimport hashlib\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\n\ndef _now():\n    return datetime.now(timezone.utc).isoformat()\n\n\ndef _metadata(info):\n    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino)\n\n\ndef _read_hash(path):\n    digest = hashlib.sha256()\n    with path.open(\'rb\') as stream:\n        for chunk in iter(lambda: stream.read(1024 * 1024), b\'\'):\n            digest.update(chunk)\n    return digest.hexdigest()\n\n\ndef canonical_report(source):\n    root = Path(source[\'output_directory\']).resolve()\n    outputs = []\n    for original in source.get(\'outputs\', []):\n        entry = dict.fromkeys((\'path\', \'size_bytes\', \'sha256\', \'verification_sha256\',\n                              \'verification_status\', \'error\'))\n        entry[\'path\'] = original[\'path\']\n        entry[\'verification_status\'] = \'failed\'\n        try:\n            path = (root / original[\'path\']).resolve()\n            path.relative_to(root)\n            before = path.stat()\n            metadata = _metadata(before)\n            entry[\'size_bytes\'] = before.st_size\n            entry[\'sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during first read\')\n            entry[\'verification_sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during independent verification read\')\n            if entry[\'sha256\'] != entry[\'verification_sha256\']:\n                raise RuntimeError(\'Saved-file SHA-256 mismatch between independent reads\')\n            entry[\'verification_status\'] = \'verified\'\n        except (OSError, ValueError, RuntimeError) as exc:\n            entry[\'error\'] = str(exc)\n        outputs.append(entry)\n    failed = any(item[\'verification_status\'] == \'failed\' for item in outputs)\n    return {\n        \'schema_version\': 1,\n        \'artifact_name\': source.get(\'artifact_name\') or root.name.removesuffix(\'_Output\'),\n        \'collector\': source.get(\'collector\', \'collector.py\'),\n        \'hash_algorithm\': \'SHA-256\',\n        \'verification_status\': \'failed\' if failed else \'verified\' if outputs else \'not_run\',\n        \'verification_method\': \'Two independent reads of saved output files; SHA-256 comparison and size, mtime, ctime, device and file identity stability checks. Not acquisition-time hashing.\',\n        \'collection_status\': \'partial\' if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_status\'),\n        \'collection_exit_code\': 1 if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_exit_code\'),\n        \'output_directory\': str(root),\n        \'outputs\': sorted(outputs, key=lambda item: item[\'path\'].casefold()),        \'error\': source.get(\'error\'),\n        \'errors\': source.get(\'errors\', []),\n        \'generated_at_utc\': _now(),\n    }\n', _inline_namespace)
    report.setdefault('artifact_name', _inline_namespace['Path'](__file__).resolve().parent.name.split(' - ', 1)[1])
    canonical = _inline_namespace['canonical_report'](report)
    return canonical


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()

    with _report_open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)

    return h.hexdigest()


def run_command(command: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
    )


# ============================================================
# Discover Defender Event Log
# ============================================================

def discover_channel() -> dict:
    result = run_command([
        "wevtutil",
        "gl",
        CHANNEL,
    ])

    if result.returncode != 0:
        return {
            "status": "SOURCE_UNAVAILABLE",
            "channel": CHANNEL,
            "error": result.stderr.strip() or result.stdout.strip(),
        }

    return {
        "status": "AVAILABLE",
        "channel": CHANNEL,
        "configuration": result.stdout.strip(),
    }


# ============================================================
# Acquire original EVTX
# ============================================================

def acquire_evtx() -> dict:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    if EVIDENCE_FILE.exists():
        return {
            "status": "OUTPUT_COLLISION",
            "error": f"Output already exists; it was not overwritten: {EVIDENCE_FILE}",
        }

    acquisition_start = utc_now()

    result = run_command([
        "wevtutil",
        "epl",
        CHANNEL,
        str(EVIDENCE_FILE),
        "/ow:false",
    ])

    acquisition_end = utc_now()

    if result.returncode != 0:
        error_text = result.stderr.strip() or result.stdout.strip()

        if "Access is denied" in error_text:
            status = "ACCESS_DENIED"
        else:
            status = "ACQUISITION_FAILED"

        return {
            "status": status,
            "acquisition_start": acquisition_start,
            "acquisition_end": acquisition_end,
            "error": error_text,
        }

    if not EVIDENCE_FILE.exists():
        return {
            "status": "ACQUISITION_FAILED",
            "acquisition_start": acquisition_start,
            "acquisition_end": acquisition_end,
            "error": "wevtutil reported success but the EVTX file was not created.",
        }

    size = _report_stat(EVIDENCE_FILE).st_size

    if size == 0:
        return {
            "status": "ACQUISITION_FAILED",
            "acquisition_start": acquisition_start,
            "acquisition_end": acquisition_end,
            "error": "Acquired EVTX file is empty.",
        }

    return {
        "status": "COLLECTED",
        "acquisition_start": acquisition_start,
        "acquisition_end": acquisition_end,
        "evidence_path": str(EVIDENCE_FILE),
        "size": size,
    }


# ============================================================
# Verify EVTX
# ============================================================

def verify_evtx() -> dict:
    result = run_command([
        "wevtutil",
        "gli",
        str(EVIDENCE_FILE),
        "/lf:true",
    ])

    if result.returncode != 0:
        return {
            "status": "INVALID_EVTX",
            "error": result.stderr.strip() or result.stdout.strip(),
        }

    return {
        "status": "VALID",
        "verification_output": result.stdout.strip(),
    }


# ============================================================
# Parse preserved EVTX
# ============================================================

def parse_evtx() -> tuple[list[dict], list[str]]:
    """
    Parse the PRESERVED EVTX using wevtutil XML output.

    The original EVTX file is never modified.
    """

    result = run_command([
        "wevtutil",
        "qe",
        str(EVIDENCE_FILE),
        "/lf:true",
        "/f:xml",
    ])

    if result.returncode != 0:
        error = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(error)

    xml_text = result.stdout.strip()

    if not xml_text:
        return [], []

    # wevtutil returns multiple <Event> documents rather than
    # one XML root. Wrap them in a temporary root for parsing.
    wrapped = (
        "<Events>"
        + xml_text.replace(
            "<Event ",
            "<Event ",
        )
        + "</Events>"
    )

    # The output contains namespace-qualified Event elements.
    # XML fragments are separated by </Event>.
    wrapped = (
        "<Events>"
        + xml_text.replace("</Event>", "</Event>")
        + "</Events>"
    )

    root = ET.fromstring(wrapped)

    ns = {
        "e": "http://schemas.microsoft.com/win/2004/08/events/event"
    }

    records: list[dict] = []
    errors: list[str] = []

    for event in root.findall("e:Event", ns):
        try:
            system = event.find("e:System", ns)

            if system is None:
                errors.append("Event missing System element.")
                continue

            provider = system.find("e:Provider", ns)
            event_id = system.find("e:EventID", ns)
            version = system.find("e:Version", ns)
            level = system.find("e:Level", ns)
            task = system.find("e:Task", ns)
            opcode = system.find("e:Opcode", ns)
            keywords = system.find("e:Keywords", ns)
            time_created = system.find("e:TimeCreated", ns)
            record_id = system.find("e:EventRecordID", ns)
            correlation = system.find("e:Correlation", ns)
            execution = system.find("e:Execution", ns)
            channel = system.find("e:Channel", ns)
            computer = system.find("e:Computer", ns)
            security = system.find("e:Security", ns)

            record = {
                "provider": (
                    provider.attrib.get("Name")
                    if provider is not None
                    else None
                ),
                "provider_guid": (
                    provider.attrib.get("Guid")
                    if provider is not None
                    else None
                ),
                "event_id": (
                    int(event_id.text)
                    if event_id is not None and event_id.text
                    else None
                ),
                "version": (
                    int(version.text)
                    if version is not None and version.text
                    else None
                ),
                "level": (
                    int(level.text)
                    if level is not None and level.text
                    else None
                ),
                "task": (
                    int(task.text)
                    if task is not None and task.text
                    else None
                ),
                "opcode": (
                    int(opcode.text)
                    if opcode is not None and opcode.text
                    else None
                ),
                "keywords": (
                    keywords.text
                    if keywords is not None
                    else None
                ),
                "time_created": (
                    time_created.attrib.get("SystemTime")
                    if time_created is not None
                    else None
                ),
                "event_record_id": (
                    int(record_id.text)
                    if record_id is not None and record_id.text
                    else None
                ),
                "channel": (
                    channel.text
                    if channel is not None
                    else None
                ),
                "computer": (
                    computer.text
                    if computer is not None
                    else None
                ),
            }

            if execution is not None:
                record["execution"] = {
                    "process_id": execution.attrib.get("ProcessID"),
                    "thread_id": execution.attrib.get("ThreadID"),
                }

            if correlation is not None:
                record["correlation"] = dict(correlation.attrib)

            if security is not None:
                record["security"] = {
                    "user_id": security.attrib.get("UserID")
                }

            # ------------------------------------------------
            # EventData
            # ------------------------------------------------

            event_data = event.find("e:EventData", ns)

            data = {}

            if event_data is not None:
                for item in event_data.findall("e:Data", ns):
                    name = item.attrib.get("Name")

                    if name:
                        data[name] = item.text

            record["event_data"] = data

            records.append(record)

        except Exception as exc:
            errors.append(str(exc))

    return records, errors


# ============================================================
# Main collector
# ============================================================

def collect_a26(output_dir: Path) -> dict:
    global EVIDENCE_DIR, DERIVED_DIR, EVIDENCE_FILE, DERIVED_FILE
    files_dir = output_dir / "Windows Defender Logs_Files"
    EVIDENCE_DIR = files_dir
    DERIVED_DIR = output_dir
    EVIDENCE_FILE = EVIDENCE_DIR / "WindowsDefender_Operational.evtx"
    DERIVED_FILE = DERIVED_DIR / "Windows Defender Logs.json"
    files_dir.mkdir(parents=True, exist_ok=True)
    collisions = [path for path in (EVIDENCE_FILE, DERIVED_FILE) if path.exists()]
    if collisions:
        raise FileExistsError(
            "Output collision; no files were overwritten: "
            + ", ".join(str(path) for path in collisions)
        )

    generated = utc_now()

    result = {
        "artifact_id": ARTIFACT_ID,
        "artifact_name": ARTIFACT_NAME,
        "source_type": "Windows Event Log / EVTX",
        "channel": CHANNEL,
        "generated": generated,
        "status": None,
        "source": {},
        "acquisition": {},
        "verification": {},
        "source_evidence": [],
        "parsed_files": [],
        "record_count": 0,
        "malformed_record_count": 0,
        "errors": [],
        "records": [],
    }

    # --------------------------------------------------------
    # 1. Discover
    # --------------------------------------------------------

    discovery = discover_channel()

    result["source"] = discovery

    if discovery["status"] != "AVAILABLE":
        result["status"] = "SOURCE_UNAVAILABLE"
        result["errors"].append(
            discovery.get("error", "Defender event channel unavailable.")
        )

        return result

    # --------------------------------------------------------
    # 2. Acquire
    # --------------------------------------------------------

    acquisition = acquire_evtx()

    result["acquisition"] = acquisition

    if acquisition["status"] != "COLLECTED":
        result["status"] = acquisition["status"]
        result["errors"].append(
            acquisition.get("error", "Acquisition failed.")
        )

        return result

    # --------------------------------------------------------
    # 3. Hash preserved evidence
    # --------------------------------------------------------

    evidence_hash = sha256_file(EVIDENCE_FILE)

    result["source_evidence"].append({
        "source_channel": CHANNEL,
        "evidence_path": str(EVIDENCE_FILE),
        "sha256": evidence_hash,
        "size": _report_stat(EVIDENCE_FILE).st_size,
    })

    # --------------------------------------------------------
    # 4. Verify EVTX
    # --------------------------------------------------------

    verification = verify_evtx()

    result["verification"] = verification

    if verification["status"] != "VALID":
        result["status"] = "COLLECTED_BUT_NOT_PARSED"
        result["errors"].append(
            verification.get("error", "EVTX verification failed.")
        )

        return result

    # --------------------------------------------------------
    # 5. Parse preserved EVTX
    # --------------------------------------------------------

    try:
        records, parse_errors = parse_evtx()

    except Exception as exc:
        result["status"] = "COLLECTED_BUT_NOT_PARSED"
        result["errors"].append(str(exc))

        return result

    result["records"] = records
    result["record_count"] = len(records)
    result["malformed_record_count"] = len(parse_errors)
    result["errors"].extend(parse_errors)

    # --------------------------------------------------------
    # 6. Parsed-file metadata
    # --------------------------------------------------------

    result["parsed_files"].append({
        "path": str(EVIDENCE_FILE),
        "status": "PARSED",
        "record_count": len(records),
        "malformed_count": len(parse_errors),
    })

    # --------------------------------------------------------
    # 7. Final status
    # --------------------------------------------------------

    if parse_errors:
        result["status"] = "COLLECTED_BUT_NOT_PARSED"
    else:
        result["status"] = "SUCCESS"

    # --------------------------------------------------------
    # 8. Write derived JSON
    # --------------------------------------------------------

    DERIVED_DIR.mkdir(parents=True, exist_ok=True)

    with _report_open(DERIVED_FILE, "x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")

    return result


# ============================================================
# Entry point
# ============================================================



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



def main():
    parser = argparse.ArgumentParser(description="Custos A26 Windows Defender Logs collector")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "Windows Defender Logs_Output",
        help="Destination directory for all collected and generated files.",
    )
    args = parser.parse_args()
    output_dir = args.output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        result = collect_a26(output_dir)
    except FileExistsError as exc:
        print(f"[FATAL] {exc}")
        raise SystemExit(2)
    if result.get("acquisition", {}).get("status") == "OUTPUT_COLLISION":
        print(f"[FATAL] {result['acquisition'].get('error')}")
        raise SystemExit(2)

    print("=" * 70)
    print("Custos Forensic Suite - A26 Windows Defender Logs")
    print("=" * 70)

    print(f"Status       : {result['status']}")
    print(f"Channel      : {CHANNEL}")

    if result["source_evidence"]:
        evidence = result["source_evidence"][0]

        print(f"Evidence     : {evidence['evidence_path']}")
        print(f"Size         : {evidence['size']} bytes")
        print(f"SHA-256      : {evidence['sha256']}")

    print(f"Records      : {result['record_count']}")
    print(f"Malformed    : {result['malformed_record_count']}")

    if result["errors"]:
        print("\nErrors:")
        for error in result["errors"]:
            print(f"  - {error}")

    print("\nDerived:")
    print(DERIVED_FILE)

    return 0

if __name__ == "__main__":
    raise SystemExit(_run_with_integrity_manifest(main))
