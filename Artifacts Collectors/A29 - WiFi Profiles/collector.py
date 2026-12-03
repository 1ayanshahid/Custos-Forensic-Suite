
"""
Custos Forensic Suite
Artifact: A29 - Wi-Fi Profiles
Version: 1.0.0
Platform: Windows 10/11 x64
Python: 3.10+

Collects:
- Saved Wi-Fi profile inventory
- Non-secret details for profiles that can be identified
- Current wireless interface status
- Raw command output, timestamps, exit codes, and errors
- SHA-256 verification of saved evidence

Security:
- Does not use "key=clear"
- Does not intentionally collect Wi-Fi passwords
- Does not modify profiles or wireless settings

Default case root:
    C:\\Custos\\Case001
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import uuid

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MODULE = "A29_WiFi_Profiles"
VERSION = "1.1.0"
DEFAULT_CASE_ROOT = Path(r"C:\Custos\Case001")
COMMAND_TIMEOUT_SECONDS = 30


def _canonical_integrity_report(report):
    # Isolated embedded implementation: collector globals cannot shadow its imports.
    _inline_namespace = {}
    exec('"""Canonical post-save integrity reports; never evidence of acquisition-time hashing."""\nimport hashlib\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\n\ndef _now():\n    return datetime.now(timezone.utc).isoformat()\n\n\ndef _metadata(info):\n    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino)\n\n\ndef _read_hash(path):\n    digest = hashlib.sha256()\n    with path.open(\'rb\') as stream:\n        for chunk in iter(lambda: stream.read(1024 * 1024), b\'\'):\n            digest.update(chunk)\n    return digest.hexdigest()\n\n\ndef canonical_report(source):\n    root = Path(source[\'output_directory\']).resolve()\n    outputs = []\n    for original in source.get(\'outputs\', []):\n        entry = dict.fromkeys((\'path\', \'size_bytes\', \'sha256\', \'verification_sha256\',\n                              \'verification_status\', \'error\'))\n        entry[\'path\'] = original[\'path\']\n        entry[\'verification_status\'] = \'failed\'\n        try:\n            path = (root / original[\'path\']).resolve()\n            path.relative_to(root)\n            before = path.stat()\n            metadata = _metadata(before)\n            entry[\'size_bytes\'] = before.st_size\n            entry[\'sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during first read\')\n            entry[\'verification_sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during independent verification read\')\n            if entry[\'sha256\'] != entry[\'verification_sha256\']:\n                raise RuntimeError(\'Saved-file SHA-256 mismatch between independent reads\')\n            entry[\'verification_status\'] = \'verified\'\n        except (OSError, ValueError, RuntimeError) as exc:\n            entry[\'error\'] = str(exc)\n        outputs.append(entry)\n    failed = any(item[\'verification_status\'] == \'failed\' for item in outputs)\n    return {\n        \'schema_version\': 1,\n        \'artifact_name\': source.get(\'artifact_name\') or root.name.removesuffix(\'_Output\'),\n        \'collector\': source.get(\'collector\', \'collector.py\'),\n        \'hash_algorithm\': \'SHA-256\',\n        \'verification_status\': \'failed\' if failed else \'verified\' if outputs else \'not_run\',\n        \'verification_method\': \'Two independent reads of saved output files; SHA-256 comparison and size, mtime, ctime, device and file identity stability checks. Not acquisition-time hashing.\',\n        \'collection_status\': \'partial\' if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_status\'),\n        \'collection_exit_code\': 1 if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_exit_code\'),\n        \'output_directory\': str(root),\n        \'outputs\': sorted(outputs, key=lambda item: item[\'path\'].casefold()),        \'error\': source.get(\'error\'),\n        \'errors\': source.get(\'errors\', []),\n        \'generated_at_utc\': _now(),\n    }\n', _inline_namespace)
    report.setdefault('artifact_name', _inline_namespace['Path'](__file__).resolve().parent.name.split(' - ', 1)[1])
    canonical = _inline_namespace['canonical_report'](report)
    return canonical


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_admin() -> bool:
    try:
        return os.name == "nt" and bool(
            ctypes.windll.shell32.IsUserAnAdmin()
        )
    except Exception:
        return False


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with _report_open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")

    with _report_open(temporary, "x", encoding="utf-8", newline="\n") as handle:
        json.dump(
            data,
            handle,
            indent=2,
            ensure_ascii=False,
            default=str,
        )
        handle.write("\n")
        handle.flush()
        None if getattr(handle, "_in_memory_report", False) else os.fsync(handle.fileno())

    _report_replace(temporary, path)


def find_netsh() -> str | None:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidate = system_root / "System32" / "netsh.exe"

    if candidate.is_file():
        return str(candidate)

    return shutil.which("netsh")


def _decode_netsh_output(data: bytes) -> tuple[str, str]:
    """Decode netsh console output using the Windows OEM code page first."""
    if not data:
        return "", "empty"

    encodings: list[str] = []
    if os.name == "nt":
        try:
            oem_code_page = int(ctypes.windll.kernel32.GetOEMCP())
            encodings.append(f"cp{oem_code_page}")
        except Exception:
            pass
        try:
            ansi_code_page = int(ctypes.windll.kernel32.GetACP())
            encodings.append(f"cp{ansi_code_page}")
        except Exception:
            pass

    encodings.extend(["utf-8-sig", "cp437", "cp850", "cp1252"])
    tried: set[str] = set()
    for encoding in encodings:
        if encoding in tried:
            continue
        tried.add(encoding)
        try:
            return data.decode(encoding, errors="strict"), encoding
        except (UnicodeDecodeError, LookupError):
            continue

    # Preserve a readable fallback; exact original bytes are separately stored.
    return data.decode("utf-8", errors="replace"), "utf-8-replace-fallback"


_NETSH_ERROR_PATTERNS = [
    r"there is no such wireless interface on the system",
    r"one or more parameters for the command are not correct or missing",
    r"profile .* does not exist",
    r"profile .* is not found on the system",
    r"the following command was not found",
    r"the syntax supplied for this command is not valid",
]


def run_netsh(
    netsh_path: str,
    arguments: list[str],
    *,
    raw_command_line: str | None = None,
) -> dict[str, Any]:
    record = {
        "command": [netsh_path, *arguments],
        "command_line_mode": "raw_windows_command_line" if raw_command_line else "argument_list",
        "raw_command_line": raw_command_line,
        "started_utc": utc_now(),
        "completed_utc": None,
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "stdout_encoding": None,
        "stderr_encoding": None,
        "stdout_raw_base64": None,
        "stderr_raw_base64": None,
        "status": "ERROR",
        "errors": [],
    }

    try:
        # For the profile-detail command, a raw command line preserves netsh's
        # documented name="profile name" syntax without passing escaped quotes
        # through Python's Windows argv quoting layer. shell=False is retained.
        command: str | list[str] = raw_command_line or [netsh_path, *arguments]
        completed = subprocess.run(
            command,
            capture_output=True,
            text=False,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        stdout_bytes = completed.stdout or b""
        stderr_bytes = completed.stderr or b""
        stdout_text, stdout_encoding = _decode_netsh_output(stdout_bytes)
        stderr_text, stderr_encoding = _decode_netsh_output(stderr_bytes)

        record["completed_utc"] = utc_now()
        record["exit_code"] = completed.returncode
        record["stdout"] = stdout_text
        record["stderr"] = stderr_text
        record["stdout_encoding"] = stdout_encoding
        record["stderr_encoding"] = stderr_encoding
        record["stdout_raw_base64"] = base64.b64encode(stdout_bytes).decode("ascii")
        record["stderr_raw_base64"] = base64.b64encode(stderr_bytes).decode("ascii")

        combined_output = f"{stdout_text}\n{stderr_text}"
        detected_errors = [
            pattern for pattern in _NETSH_ERROR_PATTERNS
            if re.search(pattern, combined_output, flags=re.IGNORECASE)
        ]

        location_permission_required = (
            arguments[:3] == ["wlan", "show", "interfaces"]
            and re.search(
                r"need location permission to access wlan information",
                combined_output,
                flags=re.IGNORECASE,
            )
        )

        if location_permission_required:
            record["status"] = "LOCATION_PERMISSION_REQUIRED"
            record["errors"].append(
                "Windows reported that location permission is required "
                "to access WLAN interface information."
            )
        elif completed.returncode != 0:
            record["status"] = "COMMAND_FAILED"
            record["errors"].append(
                f"netsh exited with code {completed.returncode}"
            )
        elif detected_errors:
            record["status"] = "COMMAND_FAILED"
            record["errors"].append(
                "netsh output contains a recognized error message: "
                + "; ".join(detected_errors)
            )
        else:
            record["status"] = "SUCCESS"

        if stderr_text.strip():
            record["errors"].append(stderr_text.strip())

    except subprocess.TimeoutExpired as exc:
        record["completed_utc"] = utc_now()
        record["status"] = "TIMEOUT"
        record["errors"].append(
            f"Command exceeded {COMMAND_TIMEOUT_SECONDS} seconds."
        )
        stdout_bytes = exc.stdout if isinstance(exc.stdout, bytes) else b""
        stderr_bytes = exc.stderr if isinstance(exc.stderr, bytes) else b""
        record["stdout_raw_base64"] = base64.b64encode(stdout_bytes).decode("ascii")
        record["stderr_raw_base64"] = base64.b64encode(stderr_bytes).decode("ascii")
        record["stdout"], record["stdout_encoding"] = _decode_netsh_output(stdout_bytes)
        record["stderr"], record["stderr_encoding"] = _decode_netsh_output(stderr_bytes)

    except OSError as exc:
        record["completed_utc"] = utc_now()
        record["status"] = "EXECUTION_ERROR"
        record["errors"].append(f"{type(exc).__name__}: {exc}")

    return record


def extract_profile_names(output: str) -> list[str]:
    """
    Best-effort parser for common English netsh output.

    Raw output remains available even when the Windows display language
    differs and this parser cannot recognize profile labels.
    """
    names = []

    for line in output.splitlines():
        match = re.match(
            r"^\s*(?:All User Profile|Current User Profile)\s*:\s*(.*?)\s*$",
            line,
            flags=re.IGNORECASE,
        )

        if match:
            name = match.group(1).strip()
            if name:
                names.append(name)

    # Preserve first-seen order while removing duplicates.
    return list(dict.fromkeys(names))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Custos A29 Wi-Fi Profiles Collector"
    )
    parser.add_argument(
        "--case-root",
        type=Path,
        default=DEFAULT_CASE_ROOT,
        help=r"Case root (default: C:\Custos\Case001)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "WiFi Profiles_Output",
        help="Destination directory for all collected and generated files.",
    )
    args = parser.parse_args()

    if os.name != "nt":
        print("[ERROR] This module supports Windows only.")
        return 2

    if not is_admin():
        print("[ERROR] Administrator privileges are required.")
        print("[INFO] No collection was started.")
        print("[INFO] Run the Python module in an elevated session.")
        return 2

    case_root = args.case_root.resolve()
    output_dir = args.output_dir.expanduser().resolve()

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        evidence_dir = output_dir
        derived_dir = output_dir
    except OSError as exc:
        print(f"[FATAL] Cannot create case output directories: {exc}")
        return 2

    netsh_path = find_netsh()
    if not netsh_path:
        print("[FATAL] Windows netsh.exe could not be found.")
        return 2

    run_id = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "_" + uuid.uuid4().hex[:8]
    )
    planned_outputs = [
        output_dir / f"WiFiProfiles_{run_id}.json",
    ]
    collisions = [path for path in planned_outputs if path.exists()]
    if collisions:
        print(
            "[FATAL] Output collision; no files were overwritten: "
            + ", ".join(str(path) for path in collisions)
        )
        return 2

    print(f"[INFO] Module: {MODULE} v{VERSION}")
    print(f"[INFO] Run ID: {run_id}")
    print(f"[INFO] Case root: {case_root}")

    started = utc_now()

    print("[INFO] Enumerating saved Wi-Fi profiles...")
    inventory = run_netsh(
        netsh_path,
        ["wlan", "show", "profiles"],
    )

    print("[INFO] Collecting wireless interface status...")
    interfaces = run_netsh(
        netsh_path,
        ["wlan", "show", "interfaces"],
    )

    profile_names = (
        extract_profile_names(inventory["stdout"])
        if inventory["status"] == "SUCCESS"
        else []
    )

    profiles = []

    for index, name in enumerate(profile_names, start=1):
        print(f"[INFO] Inspecting profile {index}/{len(profile_names)}")

        # Do not use "key=clear". The command requests profile settings
        # without explicitly requesting plaintext wireless credentials.
        # Use netsh's normal command-line spelling for names containing spaces.
        # shell=False means shell metacharacters are not interpreted by cmd.exe.
        detail_command_line = f'"{netsh_path}" wlan show profile name="{name}"'
        detail = run_netsh(
            netsh_path,
            ["wlan", "show", "profile", f'name="{name}"'],
            raw_command_line=detail_command_line,
        )

        profiles.append({
            "profile_name": name,
            "details": detail,
        })

    profiles_collected = sum(
        1 for item in profiles if item["details"]["status"] == "SUCCESS"
    )
    if inventory["status"] != "SUCCESS":
        profile_collection_status = "SOURCE_UNAVAILABLE"
    elif not profile_names:
        profile_collection_status = "COLLECTED_BUT_PROFILE_NAMES_UNPARSED"
    elif profiles_collected != len(profile_names):
        profile_collection_status = "PARTIAL"
    else:
        profile_collection_status = "SUCCESS"

    if inventory["status"] != "SUCCESS":
        overall_status = "SOURCE_UNAVAILABLE"
    elif (
        profile_collection_status == "COLLECTED_BUT_PROFILE_NAMES_UNPARSED"
        and interfaces["status"] == "SUCCESS"
    ):
        overall_status = "COLLECTED_BUT_PROFILE_NAMES_UNPARSED"
    elif (
        profile_collection_status != "SUCCESS"
        or interfaces["status"] != "SUCCESS"
    ):
        overall_status = "PARTIAL"
    else:
        overall_status = "SUCCESS"

    acquisition = {
        "module": MODULE,
        "version": VERSION,
        "artifact": "A29 - Wi-Fi Profiles",
        "run_id": run_id,
        "started_utc": started,
        "completed_utc": utc_now(),
        "computer_name": os.environ.get("COMPUTERNAME"),
        "collector_user": os.environ.get("USERNAME"),
        "case_root": str(case_root),
        "administrator": True,
        "sources": {
            "profile_inventory": inventory,
            "wireless_interfaces": interfaces,
            "profiles": profiles,
        },
        "profile_names_parsed": len(profile_names),
        "profile_collection": {
            "status": profile_collection_status,
            "profiles_discovered": len(profile_names),
            "profiles_collected": profiles_collected,
        },
        "live_interface_query_status": interfaces["status"],
        "status": overall_status,
        "limitations": [
            "Profile-name extraction currently recognizes common English "
            "netsh labels. On localized Windows installations, raw command "
            "output may be available even if no names are parsed.",
            "Command output bytes are preserved as Base64 and decoded using "
            "the Windows OEM code page where available. If netsh itself emits "
            "question marks for unsupported profile-name characters, those "
            "original characters cannot be reconstructed from that output.",
            "Recognized English netsh error messages are checked in addition "
            "to the process exit code; localized error messages may not match "
            "these patterns.",
            "A saved profile does not prove that the computer connected "
            "to that network at a particular time.",
            "Current interface output represents acquisition-time state.",
            "A location-permission classification is based on the explicit "
            "netsh message; the underlying reason for permission unavailability "
            "is not determined by this collector.",
            "No plaintext wireless key is requested or intentionally "
            "collected by this module.",
            "The acquisition is a live collection, not an atomic snapshot.",
        ],
    }

    evidence_path = (
        evidence_dir / f"WiFiProfiles_{run_id}.json"
    )

    try:
        write_json(evidence_path, acquisition)
    except OSError as exc:
        print(f"[FATAL] Could not save evidence: {exc}")
        return 1

    print()
    print(f"[RESULT] Status: {overall_status}")
    print(f"[RESULT] Profile names parsed: {len(profile_names)}")
    print(f"[RESULT] Saved profiles collected: {profiles_collected}")
    print(f"[RESULT] Live interface query: {interfaces['status']}")
    print(f"[RESULT] Evidence: {evidence_path}")

    return 0 if overall_status == "SUCCESS" else 1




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
    try:
        sys.exit(_run_with_integrity_manifest(main))
    except KeyboardInterrupt:
        print("\n[ERROR] Collection interrupted.")
        sys.exit(130)
    except Exception as exc:
        print(f"[FATAL] {type(exc).__name__}: {exc}")
        sys.exit(1)
