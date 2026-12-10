#!/usr/bin/env python3
"""
Custos Forensic Suite - A44 Windows Timeline Collector
Version: 1.0.0

Acquires Windows Timeline ActivitiesCache.db files and SQLite sidecars from
Windows user profiles. Does not parse database contents or modify source files.

All generated files are written under --output-dir. If omitted, --case-root
is used directly as the destination.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import hashlib
import json
import os
import shutil
import sys
import traceback
import uuid
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
DEFAULT_CASE_ROOT = Path(r"C:\Custos\Case001")
TARGET_DB_NAME = "ActivitiesCache.db"
SIDECAR_SUFFIXES = ("-wal", "-shm")


def _canonical_integrity_report(report):
    # Isolated embedded implementation: collector globals cannot shadow its imports.
    _inline_namespace = {}
    exec('"""Canonical post-save integrity reports; never evidence of acquisition-time hashing."""\nimport hashlib\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\n\ndef _now():\n    return datetime.now(timezone.utc).isoformat()\n\n\ndef _metadata(info):\n    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino)\n\n\ndef _read_hash(path):\n    digest = hashlib.sha256()\n    with path.open(\'rb\') as stream:\n        for chunk in iter(lambda: stream.read(1024 * 1024), b\'\'):\n            digest.update(chunk)\n    return digest.hexdigest()\n\n\ndef canonical_report(source):\n    root = Path(source[\'output_directory\']).resolve()\n    outputs = []\n    for original in source.get(\'outputs\', []):\n        entry = dict.fromkeys((\'path\', \'size_bytes\', \'sha256\', \'verification_sha256\',\n                              \'verification_status\', \'error\'))\n        entry[\'path\'] = original[\'path\']\n        entry[\'verification_status\'] = \'failed\'\n        try:\n            path = (root / original[\'path\']).resolve()\n            path.relative_to(root)\n            before = path.stat()\n            metadata = _metadata(before)\n            entry[\'size_bytes\'] = before.st_size\n            entry[\'sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during first read\')\n            entry[\'verification_sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during independent verification read\')\n            if entry[\'sha256\'] != entry[\'verification_sha256\']:\n                raise RuntimeError(\'Saved-file SHA-256 mismatch between independent reads\')\n            entry[\'verification_status\'] = \'verified\'\n        except (OSError, ValueError, RuntimeError) as exc:\n            entry[\'error\'] = str(exc)\n        outputs.append(entry)\n    failed = any(item[\'verification_status\'] == \'failed\' for item in outputs)\n    return {\n        \'schema_version\': 1,\n        \'artifact_name\': source.get(\'artifact_name\') or root.name.removesuffix(\'_Output\'),\n        \'collector\': source.get(\'collector\', \'collector.py\'),\n        \'hash_algorithm\': \'SHA-256\',\n        \'verification_status\': \'failed\' if failed else \'verified\' if outputs else \'not_run\',\n        \'verification_method\': \'Two independent reads of saved output files; SHA-256 comparison and size, mtime, ctime, device and file identity stability checks. Not acquisition-time hashing.\',\n        \'collection_status\': \'partial\' if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_status\'),\n        \'collection_exit_code\': 1 if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_exit_code\'),\n        \'output_directory\': str(root),\n        \'outputs\': sorted(outputs, key=lambda item: item[\'path\'].casefold()),        \'error\': source.get(\'error\'),\n        \'errors\': source.get(\'errors\', []),\n        \'generated_at_utc\': _now(),\n    }\n', _inline_namespace)
    report.setdefault('artifact_name', _inline_namespace['Path'](__file__).resolve().parent.name.split(' - ', 1)[1])
    canonical = _inline_namespace['canonical_report'](report)
    return canonical


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with _report_open(path, "rb") as handle:
        while True:
            block = handle.read(chunk_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def safe_stat(path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        st = _report_stat(path)
        info = {
            "size_bytes": st.st_size,
            "mtime_utc": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(timespec="seconds"),
            "ctime_utc": dt.datetime.fromtimestamp(st.st_ctime, dt.timezone.utc).isoformat(timespec="seconds"),
            "atime_utc": dt.datetime.fromtimestamp(st.st_atime, dt.timezone.utc).isoformat(timespec="seconds"),
        }
    except Exception as exc:
        info["stat_error"] = f"{type(exc).__name__}: {exc}"
    return info


def write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    with _report_open(temp, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    _report_replace(temp, path)


def output_directory_is_available(
    path: Path,
    reserved_names: tuple[str, ...],
) -> bool:
    if not path.exists():
        return True
    if not path.is_dir():
        print(f"ERROR: Output path is not a directory: {path}", file=sys.stderr)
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
                "ERROR: Existing A44 outputs would be overwritten; choose "
                "another destination: "
                + ", ".join(str(item) for item in collisions),
                file=sys.stderr,
            )
            return False
    except OSError as exc:
        print(f"ERROR: Cannot inspect output directory {path}: {exc}", file=sys.stderr)
        return False
    return True


def path_is_within(path: Path, parent: Path) -> bool:
    try:
        path_text = os.path.normcase(os.path.abspath(str(path)))
        parent_text = os.path.normcase(os.path.abspath(str(parent)))
        return os.path.commonpath([path_text, parent_text]) == parent_text
    except (ValueError, OSError):
        return False


def find_timeline_databases(
    users_root: Path,
    errors: list[dict[str, str]],
    exclude_paths: list[Path],
) -> list[Path]:
    found: list[Path] = []
    if not users_root.exists():
        errors.append({"stage": "discovery", "path": str(users_root), "error": "Users root does not exist"})
        return found

    try:
        profiles = list(users_root.iterdir())
    except Exception as exc:
        errors.append({"stage": "discovery", "path": str(users_root), "error": f"{type(exc).__name__}: {exc}"})
        return found

    for profile in profiles:
        if not profile.is_dir():
            continue
        cdp_root = profile / "AppData" / "Local" / "ConnectedDevicesPlatform"
        try:
            if not cdp_root.is_dir():
                continue
            for account_dir in cdp_root.iterdir():
                if not account_dir.is_dir():
                    continue
                candidate = account_dir / TARGET_DB_NAME
                try:
                    if (
                        candidate.is_file()
                        and not any(
                            path_is_within(candidate, excluded)
                            for excluded in exclude_paths
                        )
                    ):
                        found.append(candidate)
                except Exception as exc:
                    errors.append({"stage": "discovery", "path": str(candidate), "error": f"{type(exc).__name__}: {exc}"})
        except Exception as exc:
            errors.append({"stage": "discovery", "path": str(cdp_root), "error": f"{type(exc).__name__}: {exc}"})

    # Deduplicate while retaining order.
    unique: list[Path] = []
    seen: set[str] = set()
    for path in found:
        key = os.path.normcase(os.path.abspath(str(path)))
        if key not in seen:
            unique.append(path)
            seen.add(key)
    return unique


def copy_one(source: Path, destination: Path) -> dict[str, Any]:
    record: dict[str, Any] = {
        "source_path": str(source),
        "destination_path": str(destination),
        "acquisition_status": "pending",
        "source_metadata_before": safe_stat(source),
        "source_sha256_before": None,
        "destination_sha256": None,
        "source_sha256_after": None,
        "hash_match_before_copy": None,
        "source_changed_during_acquisition": None,
        "errors": [],
    }

    try:
        record["source_sha256_before"] = sha256_file(source)
    except Exception as exc:
        record["errors"].append({"stage": "source_hash_before", "error": f"{type(exc).__name__}: {exc}"})

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        # Copy bytes only; do not preserve timestamps/attributes onto evidence copy.
        with source.open("rb") as src, destination.open("xb") as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
        record["destination_sha256"] = sha256_file(destination)
        record["source_metadata_after"] = safe_stat(source)

        try:
            record["source_sha256_after"] = sha256_file(source)
        except Exception as exc:
            record["errors"].append({"stage": "source_hash_after", "error": f"{type(exc).__name__}: {exc}"})

        before = record["source_sha256_before"]
        copied = record["destination_sha256"]
        after = record["source_sha256_after"]
        if before is not None and copied is not None:
            record["hash_match_before_copy"] = (before == copied)
        if before is not None and after is not None:
            record["source_changed_during_acquisition"] = (before != after)

        if record["hash_match_before_copy"] is True and record["source_changed_during_acquisition"] is False:
            record["acquisition_status"] = "acquired_hash_verified_source_stable_during_hash_checks"
        elif record["hash_match_before_copy"] is True:
            record["acquisition_status"] = "acquired_hash_matched_pre_copy_source_but_stability_unconfirmed"
        else:
            record["acquisition_status"] = "acquired_but_hash_verification_incomplete_or_mismatched"

    except FileExistsError:
        record["acquisition_status"] = "destination_already_exists"
        record["errors"].append({"stage": "copy", "error": "Destination already exists; refusing to overwrite"})
    except Exception as exc:
        record["acquisition_status"] = "failed"
        record["errors"].append({"stage": "copy", "error": f"{type(exc).__name__}: {exc}"})
        record["traceback"] = traceback.format_exc()

    return record


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Acquire Windows Timeline ActivitiesCache.db files and SQLite sidecars."
    )
    parser.add_argument("--case-root", default=str(DEFAULT_CASE_ROOT),
                        help=r"Case root directory (default: C:\Custos\Case001)")
    parser.add_argument("--users-root", default=r"C:\Users",
                        help=r"Windows profiles root to search (default: C:\Users)")
    parser.add_argument("--output-dir", default=None,
                        help="Destination directory for all generated files (default: --case-root).")
    parser.add_argument("--exclude-path", action="append", default=[],
                        help="Exact generated runtime or tool path to exclude from discovery; repeatable.")
    parser.add_argument("--allow-non-admin", action="store_true",
                        help="Allow execution without elevation (not recommended for live acquisition).")
    args = parser.parse_args()

    if os.name != "nt":
        print("ERROR: A44.py must run on Windows.", file=sys.stderr)
        return 2
    if not is_admin() and not args.allow_non_admin:
        print("ERROR: Administrator privileges are required. Re-run from an elevated terminal.", file=sys.stderr)
        return 3

    run_id = dt.datetime.now().strftime("%Y%m%dT%H%M%S") + "_" + uuid.uuid4().hex[:8]
    case_root = Path(args.case_root).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve() if args.output_dir else (
        case_root
    )
    if not output_directory_is_available(
        output_dir,
        (
            "Windows Timeline_Files",
        ),
    ):
        return 2
    acquired_root = output_dir / "Windows Timeline_Files"
    acquired_root.mkdir(parents=True, exist_ok=True)

    errors: list[dict[str, str]] = []
    exclusions = [
        path
        for path in [
            output_dir,
            *(Path(item).expanduser().resolve() for item in args.exclude_path),
        ]
        if path_is_within(path, Path(args.users_root).expanduser().resolve())
    ]
    databases = find_timeline_databases(
        Path(args.users_root),
        errors,
        exclusions,
    )
    files: list[dict[str, Any]] = []

    for db in databases:
        # Preserve profile/account folder structure relative to the configured users root.
        try:
            rel = db.relative_to(Path(args.users_root))
        except Exception:
            rel = Path(db.name)
        destination_db = acquired_root / rel
        candidates = [db] + [Path(str(db) + suffix) for suffix in SIDECAR_SUFFIXES]

        for source in candidates:
            is_db = source == db
            if not is_db and not source.exists():
                # Record absence for sidecars; they may not exist when the database is closed.
                files.append({
                    "source_path": str(source),
                    "destination_path": str(acquired_root / rel.parent / source.name),
                    "file_role": "sqlite_sidecar",
                    "acquisition_status": "not_present_at_discovery",
                    "source_metadata_before": None,
                    "source_sha256_before": None,
                    "destination_sha256": None,
                    "source_sha256_after": None,
                    "hash_match_before_copy": None,
                    "source_changed_during_acquisition": None,
                    "errors": [],
                })
                continue

            dest = destination_db if is_db else destination_db.parent / source.name
            item = copy_one(source, dest)
            item["file_role"] = "database" if is_db else "sqlite_sidecar"
            item["profile_relative_path"] = str(rel.parent)
            files.append(item)

    print(f"A44 acquisition complete. Run ID: {run_id}")
    print(f"Databases discovered: {len(databases)}")
    print("Review the hash and timestamp report for acquired files.")
    return 0 if all(
        item.get("acquisition_status", "").startswith(("acquired_hash_verified", "acquired_hash_matched"))
        or item.get("acquisition_status") == "not_present_at_discovery"
        for item in files
    ) and not errors else 1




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
