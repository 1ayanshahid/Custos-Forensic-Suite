
"""
Custos Forensic Suite
Artifact: A39 - User Profile Information
Version: 1.0.0
Platform: Windows 10/11 x64
Python: 3.10+

Collection:
- Local Windows account inventory through PowerShell/CIM
- User ProfileList registry metadata
- Profile directory existence and basic filesystem metadata
- Current collector execution context

Outputs are written directly to --output-dir (or --case-root when omitted).

Read-only collector. Does not change accounts or registry settings.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import uuid
import winreg

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MODULE = "A39_User_Profile_Information"
VERSION = "1.0.0"

DEFAULT_CASE_ROOT = Path(r"C:\Custos\Case001")

PROFILE_LIST_KEY = (
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
)

POWERSHELL_TIMEOUT_SECONDS = 90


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
    digest = hashlib.sha256()

    with _report_open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def is_admin() -> bool:
    try:
        return os.name == "nt" and bool(
            ctypes.windll.shell32.IsUserAnAdmin()
        )
    except Exception:
        return False


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")

    with _report_open(temporary, "w", encoding="utf-8", newline="\n") as handle:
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


def powershell_executable() -> str:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))

    candidates = [
        system_root / "System32" / "WindowsPowerShell" /
        "v1.0" / "powershell.exe",
        system_root / "SysWOW64" / "WindowsPowerShell" /
        "v1.0" / "powershell.exe",
    ]

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    return "powershell.exe"


def collect_local_accounts() -> dict[str, Any]:
    result = {
        "source": "Win32_UserAccount CIM",
        "status": "ERROR",
        "accounts": [],
        "errors": [],
        "command_exit_code": None,
    }

    # Explicitly select useful account properties. Password-related
    # properties and credential material are not collected.
    script = r"""
$ErrorActionPreference = 'Stop'
try {
    $items = @(
        Get-CimInstance -ClassName Win32_UserAccount |
        Select-Object Name, Domain, SID, LocalAccount, Disabled,
                      Lockout, PasswordRequired, PasswordExpires,
                      SIDType, Status
    )
    ConvertTo-Json -InputObject $items -Depth 4 -Compress
    exit 0
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
"""

    try:
        completed = subprocess.run(
            [
                powershell_executable(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy", "RemoteSigned",
                "-Command", script,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=POWERSHELL_TIMEOUT_SECONDS,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        result["command_exit_code"] = completed.returncode

        if completed.stderr.strip():
            result["errors"].append(
                completed.stderr.strip()
            )

        if completed.returncode != 0:
            result["status"] = "COLLECTION_ERROR"
            return result

        output = completed.stdout.strip()

        if not output:
            result["status"] = "COLLECTED_EMPTY"
            return result

        parsed = json.loads(output)

        # PowerShell can serialize a one-element array as one JSON object
        # depending on how the output is produced. Normalize both cases.
        if isinstance(parsed, dict):
            parsed = [parsed]
        elif not isinstance(parsed, list):
            raise ValueError("Unexpected PowerShell JSON result.")

        result["accounts"] = parsed
        result["status"] = (
            "SUCCESS" if parsed else "COLLECTED_EMPTY"
        )

    except subprocess.TimeoutExpired:
        result["status"] = "TIMEOUT"
        result["errors"].append(
            f"PowerShell query exceeded "
            f"{POWERSHELL_TIMEOUT_SECONDS} seconds."
        )

    except (OSError, json.JSONDecodeError, ValueError) as exc:
        result["status"] = "COLLECTION_ERROR"
        result["errors"].append(
            f"{type(exc).__name__}: {exc}"
        )

    return result


def read_profile_list() -> dict[str, Any]:
    result = {
        "source": "HKLM ProfileList registry",
        "registry_path": (
            r"HKEY_LOCAL_MACHINE\\" + PROFILE_LIST_KEY
        ),
        "status": "SUCCESS",
        "profiles": [],
        "errors": [],
    }

    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            PROFILE_LIST_KEY,
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as root:
            index = 0

            while True:
                try:
                    sid = winreg.EnumKey(root, index)
                except OSError as exc:
                    if getattr(exc, "winerror", None) == 259:
                        break
                    raise

                index += 1
                profile = {
                    "sid": sid,
                    "profile_image_path": None,
                    "registry_values": {},
                    "status": "SUCCESS",
                    "errors": [],
                }

                try:
                    with winreg.OpenKey(
                        root,
                        sid,
                        0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                    ) as subkey:
                        value_index = 0

                        while True:
                            try:
                                name, value, value_type = (
                                    winreg.EnumValue(
                                        subkey, value_index
                                    )
                                )
                            except OSError as exc:
                                if getattr(exc, "winerror", None) == 259:
                                    break
                                raise

                            value_index += 1

                            if isinstance(value, bytes):
                                safe_value: Any = {
                                    "encoding": "hex",
                                    "value": value.hex(),
                                }
                            elif isinstance(value, (str, int, float, bool)) \
                                    or value is None:
                                safe_value = value
                            elif isinstance(value, list):
                                safe_value = value
                            else:
                                safe_value = str(value)

                            profile["registry_values"][name] = {
                                "value": safe_value,
                                "registry_type_id": value_type,
                            }

                            if name.casefold() == "profileimagepath":
                                profile["profile_image_path"] = value

                except OSError as exc:
                    profile["status"] = "PARTIAL"
                    profile["errors"].append(str(exc))

                result["profiles"].append(profile)

        if not result["profiles"]:
            result["status"] = "COLLECTED_EMPTY"

    except PermissionError as exc:
        result["status"] = "ACCESS_DENIED"
        result["errors"].append(str(exc))

    except FileNotFoundError as exc:
        result["status"] = "SOURCE_UNAVAILABLE"
        result["errors"].append(str(exc))

    except OSError as exc:
        result["status"] = "COLLECTION_ERROR"
        result["errors"].append(str(exc))

    return result


def inspect_profile_directories(
    profiles: list[dict[str, Any]]
) -> dict[str, Any]:
    result = {
        "source": "Profile directory filesystem metadata",
        "status": "SUCCESS",
        "directories": [],
        "errors": [],
    }

    seen = set()

    for profile in profiles:
        raw_path = profile.get("profile_image_path")

        if not raw_path or not isinstance(raw_path, str):
            continue

        # Expand environment references for path inspection only.
        # Preserve the original registry value separately.
        expanded_path = os.path.expandvars(raw_path)
        normalized = os.path.normcase(os.path.abspath(expanded_path))

        if normalized in seen:
            continue
        seen.add(normalized)

        item = {
            "sid": profile["sid"],
            "registry_path_value": raw_path,
            "expanded_path": expanded_path,
            "exists": False,
            "is_directory": False,
            "metadata": None,
            "status": "SUCCESS",
            "errors": [],
        }

        try:
            directory = Path(expanded_path)
            item["exists"] = directory.exists()
            item["is_directory"] = directory.is_dir()

            if item["exists"] and item["is_directory"]:
                stat = _report_stat(directory)
                item["metadata"] = {
                    "created_time_ns": stat.st_ctime_ns,
                    "modified_time_ns": stat.st_mtime_ns,
                    "accessed_time_ns": stat.st_atime_ns,
                }
            elif not item["exists"]:
                item["status"] = "DIRECTORY_MISSING"

        except PermissionError as exc:
            item["status"] = "ACCESS_DENIED"
            item["errors"].append(str(exc))

        except OSError as exc:
            item["status"] = "INSPECTION_ERROR"
            item["errors"].append(str(exc))

        result["directories"].append(item)

    if any(
        item["status"] in {"ACCESS_DENIED", "INSPECTION_ERROR"}
        for item in result["directories"]
    ):
        result["status"] = "PARTIAL"
    elif not result["directories"]:
        result["status"] = "COLLECTED_EMPTY"

    return result


def output_directory_is_available(
    path: Path,
    reserved_names: tuple[str, ...],
) -> bool:
    if not path.exists():
        return True
    if not path.is_dir():
        print(f"[ERROR] Output path is not a directory: {path}", file=sys.stderr)
        return False
    try:
        collisions = [
            item
            for pattern in reserved_names
            for item in path.glob(pattern)
            if item.exists() or item.is_symlink()
        ]
        if collisions:
            print(
                "[ERROR] Existing A39 outputs would be overwritten; choose "
                "another destination: "
                + ", ".join(str(item) for item in collisions),
                file=sys.stderr,
            )
            return False
    except OSError as exc:
        print(f"[ERROR] Cannot inspect output directory {path}: {exc}", file=sys.stderr)
        return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Custos A39 User Profile Information Collector"
    )
    parser.add_argument(
        "--case-root",
        type=Path,
        default=DEFAULT_CASE_ROOT,
        help=r"Case directory (default: C:\Custos\Case001)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Destination directory for all generated files (default: --case-root).",
    )
    args = parser.parse_args()

    if os.name != "nt":
        print("[ERROR] This module only supports Windows.")
        return 2

    if not is_admin():
        print("[ERROR] Administrator privileges are required.")
        print("[INFO] No collection was started.")
        print("[INFO] Run this Python module in an elevated session.")
        return 2

    case_root = args.case_root.resolve()

    if args.output_dir is None and not case_root.exists():
        print(f"[ERROR] Case directory does not exist: {case_root}")
        print("[INFO] Create the case directory before collecting.")
        return 2

    if args.output_dir is None and not case_root.is_dir():
        print(f"[ERROR] Case root is not a directory: {case_root}")
        return 2

    output_dir = (
        args.output_dir.expanduser().resolve()
        if args.output_dir is not None
        else case_root
    )
    run_id = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "_" + uuid.uuid4().hex[:8]
    )
    if not output_directory_is_available(
        output_dir,
        (
            f"UserProfileInformation_{run_id}.json",
            f"UserProfileInformation_{run_id}.json.tmp",
        ),
    ):
        return 2
    output_dir.mkdir(parents=True, exist_ok=True)
    evidence_dir = output_dir
    derived_dir = output_dir

    print(f"[INFO] Module: {MODULE} v{VERSION}")
    print(f"[INFO] Run ID: {run_id}")
    print(f"[INFO] Case root: {case_root}")
    print("[INFO] Collecting local account inventory...")

    started = utc_now()
    accounts = collect_local_accounts()

    print("[INFO] Reading ProfileList registry...")
    profile_list = read_profile_list()

    print("[INFO] Inspecting profile directory metadata...")
    directories = inspect_profile_directories(
        profile_list["profiles"]
    )

    acquisition = {
        "module": MODULE,
        "version": VERSION,
        "artifact": "A39 - User Profile Information",
        "run_id": run_id,
        "started_utc": started,
        "completed_utc": utc_now(),
        "case_root": str(case_root),
        "administrator": True,
        "computer_name": os.environ.get("COMPUTERNAME"),
        "collector_user": os.environ.get("USERNAME"),
        "collector_user_profile": (
            os.environ.get("CUSTOS_ORIGINAL_PROFILE")
            or os.environ.get("USERPROFILE")
        ),
        "sources": {
            "local_accounts": accounts,
            "profile_list_registry": profile_list,
            "profile_directories": directories,
        },
        "limitations": [
            "Account inventory reflects the state observed during this run.",
            "ProfileList registry entries and local account records are "
            "different sources and may not map one-to-one.",
            "Profile directory timestamps are filesystem metadata and "
            "may be affected by Windows behavior or access.",
            "This collector does not acquire user documents or browser data.",
            "The collection is live and is not an atomic system snapshot.",
        ],
    }

    evidence_path = (
        evidence_dir / f"UserProfileInformation_{run_id}.json"
    )

    # Preserve the complete collected record as primary evidence.
    write_json(evidence_path, acquisition)

    source_statuses = {
        "local_accounts": accounts["status"],
        "profile_list_registry": profile_list["status"],
        "profile_directories": directories["status"],
    }

    if any(
        status not in {"SUCCESS", "COLLECTED_EMPTY"}
        for status in source_statuses.values()
    ):
        overall_status = "PARTIAL"
    else:
        overall_status = "SUCCESS"

    print()
    print(f"[RESULT] Status: {overall_status}")
    print(f"[RESULT] Local account records: {len(accounts['accounts'])}")
    print(f"[RESULT] Profile registry entries: {len(profile_list['profiles'])}")
    print(f"[RESULT] Profile directories inspected: "
          f"{len(directories['directories'])}")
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
