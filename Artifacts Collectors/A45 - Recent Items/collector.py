
#!/usr/bin/env python3
"""
Custos Forensic Suite - A45 Recent Items
Version: 1.0.0

Collects:
  * Current user's Recent Items (.lnk)
  * AutomaticDestinations Jump Lists
  * CustomDestinations Jump Lists
  * Optionally, the same locations for profiles under C:\\Users

Design:
  * Read-only source access
  * Preserve acquired files separately from derived output
  * SHA-256 source-before, acquired-file, and source-after checks
  * Run LECmd/JLECmd only against acquired copies
  * Preserve parser stdout/stderr and hash parser output
  * Explicit status reporting for errors and incomplete acquisition

Run through launch.bat for the shared elevated launcher. Unrelated existing
destination files are preserved; A45 output-name collisions are rejected.
Per-profile/category and parser-output folders are retained, without a
timestamped run directory.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MODULE = "Recent Items"
VERSION = "1.0.0"

DEFAULT_CASE_ROOT = Path(r"C:\Custos\Case001")
DEFAULT_TOOLS_ROOT = Path(r"C:\Custos\Tools")

RECENT_REL = Path(
    "AppData/Roaming/Microsoft/Windows/Recent"
)
AUTO_REL = RECENT_REL / "AutomaticDestinations"
CUSTOM_REL = RECENT_REL / "CustomDestinations"

PROFILE_CATEGORIES = {
    "Recent": RECENT_REL,
    "AutomaticDestinations": AUTO_REL,
    "CustomDestinations": CUSTOM_REL,
}

PARSER_TIMEOUT_SECONDS = 900
CHUNK_SIZE = 1024 * 1024


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

def _canonical_integrity_report(report):
    # Isolated embedded implementation: collector globals cannot shadow its imports.
    _inline_namespace = {}
    exec('"""Canonical post-save integrity reports; never evidence of acquisition-time hashing."""\nimport hashlib\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\n\ndef _now():\n    return datetime.now(timezone.utc).isoformat()\n\n\ndef _metadata(info):\n    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino)\n\n\ndef _read_hash(path):\n    digest = hashlib.sha256()\n    with path.open(\'rb\') as stream:\n        for chunk in iter(lambda: stream.read(1024 * 1024), b\'\'):\n            digest.update(chunk)\n    return digest.hexdigest()\n\n\ndef canonical_report(source):\n    root = Path(source[\'output_directory\']).resolve()\n    outputs = []\n    for original in source.get(\'outputs\', []):\n        entry = dict.fromkeys((\'path\', \'size_bytes\', \'sha256\', \'verification_sha256\',\n                              \'verification_status\', \'error\'))\n        entry[\'path\'] = original[\'path\']\n        entry[\'verification_status\'] = \'failed\'\n        try:\n            path = (root / original[\'path\']).resolve()\n            path.relative_to(root)\n            before = path.stat()\n            metadata = _metadata(before)\n            entry[\'size_bytes\'] = before.st_size\n            entry[\'sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during first read\')\n            entry[\'verification_sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during independent verification read\')\n            if entry[\'sha256\'] != entry[\'verification_sha256\']:\n                raise RuntimeError(\'Saved-file SHA-256 mismatch between independent reads\')\n            entry[\'verification_status\'] = \'verified\'\n        except (OSError, ValueError, RuntimeError) as exc:\n            entry[\'error\'] = str(exc)\n        outputs.append(entry)\n    failed = any(item[\'verification_status\'] == \'failed\' for item in outputs)\n    return {\n        \'schema_version\': 1,\n        \'artifact_name\': source.get(\'artifact_name\') or root.name.removesuffix(\'_Output\'),\n        \'collector\': source.get(\'collector\', \'collector.py\'),\n        \'hash_algorithm\': \'SHA-256\',\n        \'verification_status\': \'failed\' if failed else \'verified\' if outputs else \'not_run\',\n        \'verification_method\': \'Two independent reads of saved output files; SHA-256 comparison and size, mtime, ctime, device and file identity stability checks. Not acquisition-time hashing.\',\n        \'collection_status\': \'partial\' if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_status\'),\n        \'collection_exit_code\': 1 if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_exit_code\'),\n        \'output_directory\': str(root),\n        \'outputs\': sorted(outputs, key=lambda item: item[\'path\'].casefold()),        \'error\': source.get(\'error\'),\n        \'errors\': source.get(\'errors\', []),\n        \'generated_at_utc\': _now(),\n    }\n', _inline_namespace)
    report.setdefault('artifact_name', _inline_namespace['Path'](__file__).resolve().parent.name.split(' - ', 1)[1])
    canonical = _inline_namespace['canonical_report'](report)
    return canonical


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_id() -> str:
    return datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S.%fZ"
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with _report_open(path, "rb") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)

    return digest.hexdigest()


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")

    with _report_open(temporary, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(
            data,
            stream,
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        )
        stream.write("\n")
        stream.flush()
        None if getattr(stream, "_in_memory_report", False) else os.fsync(stream.fileno())

    _report_replace(temporary, path)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    with _report_open(path, "w", encoding="utf-8", errors="replace", newline="\n") as stream:
        stream.write(text)
        stream.flush()
        None if getattr(stream, "_in_memory_report", False) else os.fsync(stream.fileno())


def safe_name(value: str) -> str:
    cleaned = "".join(
        char if char.isalnum() or char in "-_." else "_"
        for char in value
    )
    return cleaned.strip("._") or "unknown"


def is_admin() -> bool:
    if os.name != "nt":
        return False

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError, RuntimeError):
        return False


def discover_profiles(all_profiles: bool) -> list[dict[str, str]]:
    """
    Return profile labels and profile directories.

    Default: current user only.
    Optional: directories directly under C:\\Users.

    This does not claim to discover every Windows profile, service
    account, redirected profile, or profile stored elsewhere.
    """
    found: list[dict[str, str]] = []

    if not all_profiles:
        profile = (
            os.environ.get("CUSTOS_ORIGINAL_PROFILE")
            or os.environ.get("USERPROFILE")
        )

        if not profile:
            raise RuntimeError("USERPROFILE is not defined.")

        found.append({
            "label": "CurrentUser",
            "path": str(Path(profile)),
        })
        return found

    users_root = Path(
        os.environ.get("SystemDrive", "C:") + r"\Users"
    )

    if not users_root.is_dir():
        raise RuntimeError(
            f"Profile root does not exist: {users_root}"
        )

    for entry in sorted(users_root.iterdir()):
        if entry.is_symlink() or not entry.is_dir():
            continue

        # Avoid treating shared/default system profiles as ordinary
        # user profiles. This is a collection policy, not proof that
        # these profiles contain no relevant evidence.
        if entry.name.lower() in {
            "all users",
            "default",
            "default user",
            "public",
        }:
            continue

        found.append({
            "label": entry.name,
            "path": str(entry),
        })

    return found


# ---------------------------------------------------------------------
# Source discovery and acquisition
# ---------------------------------------------------------------------

def build_sources(
    all_profiles: bool,
    include_empty_profiles: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:

    profiles = discover_profiles(all_profiles)
    sources: list[dict[str, Any]] = []
    discovery_errors: list[dict[str, Any]] = []

    seen: set[str] = set()

    for profile in profiles:
        profile_path = Path(profile["path"])
        profile_label = profile["label"]

        for category, relative in PROFILE_CATEGORIES.items():
            source_root = profile_path / relative

            try:
                exists = source_root.is_dir()
            except OSError as exc:
                discovery_errors.append({
                    "Profile": profile_label,
                    "Category": category,
                    "SourcePath": str(source_root),
                    "Error": str(exc),
                })
                continue

            if not exists and not include_empty_profiles:
                # Missing category directories are recorded in the
                # summary, but not treated as an enumeration failure.
                sources.append({
                    "Profile": profile_label,
                    "Category": category,
                    "SourcePath": str(source_root),
                    "Exists": False,
                })
                continue

            identity = os.path.normcase(str(source_root))

            if identity in seen:
                continue

            seen.add(identity)

            sources.append({
                "Profile": profile_label,
                "Category": category,
                "SourcePath": str(source_root),
                "Exists": exists,
            })

    return sources, discovery_errors


def walk_source_files(
    root: Path,
    errors: list[dict[str, Any]],
    exclude_paths: list[Path],
) -> list[Path]:
    """
    Enumerate regular files without following directory symlinks.

    Access and traversal failures are logged instead of silently
    being treated as an empty directory.
    """
    files: list[Path] = []

    def on_walk_error(exc: OSError) -> None:
        errors.append({
            "Type": "SOURCE_ENUMERATION_ERROR",
            "Path": getattr(exc, "filename", None) or str(root),
            "Error": str(exc),
        })

    for directory, dirnames, filenames in os.walk(
        root,
        topdown=True,
        onerror=on_walk_error,
        followlinks=False,
    ):
        current = Path(directory)

        kept_dirs = []
        for name in dirnames:
            child = current / name
            try:
                if child.is_symlink():
                    errors.append({
                        "Type": "SYMLINK_SKIPPED",
                        "Path": str(child),
                    })
                elif any(is_within(child, excluded) for excluded in exclude_paths):
                    continue
                else:
                    kept_dirs.append(name)
            except OSError as exc:
                errors.append({
                    "Type": "DIRECTORY_CHECK_ERROR",
                    "Path": str(child),
                    "Error": str(exc),
                })

        dirnames[:] = kept_dirs

        for name in filenames:
            child = current / name

            try:
                if any(is_within(child, excluded) for excluded in exclude_paths):
                    continue
                if child.is_symlink() or not child.is_file():
                    continue
                files.append(child)
            except OSError as exc:
                errors.append({
                    "Type": "FILE_CHECK_ERROR",
                    "Path": str(child),
                    "Error": str(exc),
                })

    return sorted(files, key=lambda item: str(item).casefold())


def acquire_one_file(
    source: Path,
    source_root: Path,
    destination_root: Path,
) -> dict[str, Any]:
    """
    Copy a source file and verify its bytes.

    A source hash before and after copying helps detect changes during
    acquisition. It cannot guarantee a stable snapshot of a live file.
    """
    record: dict[str, Any] = {
        "SourcePath": str(source),
        "SourceRoot": str(source_root),
        "Status": "ERROR",
        "SourceSHA256Before": None,
        "SourceSHA256After": None,
        "AcquiredSHA256": None,
        "HashVerification": "NOT_RUN",
        "Error": None,
    }

    try:
        before_stat = source.stat()
        before_hash = sha256_file(source)

        relative = source.relative_to(source_root)
        destination = destination_root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)

        # Exclusive create prevents silent overwrite.
        with source.open("rb") as src, destination.open("xb") as dst:
            shutil.copyfileobj(src, dst, length=CHUNK_SIZE)
            dst.flush()
            None if getattr(dst, "_in_memory_report", False) else os.fsync(dst.fileno())

        shutil.copystat(source, destination, follow_symlinks=False)

        acquired_hash = sha256_file(destination)
        after_hash = sha256_file(source)
        after_stat = source.stat()

        same_bytes = (
            before_hash == acquired_hash == after_hash
        )

        same_metadata = (
            before_stat.st_size == after_stat.st_size
            and before_stat.st_mtime_ns == after_stat.st_mtime_ns
        )

        record.update({
            "AcquiredPath": str(destination),
            "RelativePath": str(relative),
            "SourceSizeBefore": before_stat.st_size,
            "AcquiredSize": destination.stat().st_size,
            "SourceSizeAfter": after_stat.st_size,
            "SourceMtimeNsBefore": before_stat.st_mtime_ns,
            "SourceMtimeNsAfter": after_stat.st_mtime_ns,
            "SourceSHA256Before": before_hash,
            "AcquiredSHA256": acquired_hash,
            "SourceSHA256After": after_hash,
            "HashVerification": "PASS" if same_bytes else "FAIL",
            "SourceStableDuringCopy": bool(
                same_bytes and same_metadata
            ),
            "Status": (
                "SUCCESS"
                if same_bytes and same_metadata
                else "SOURCE_CHANGED_OR_VERIFICATION_FAILED"
            ),
        })

    except Exception as exc:
        record["Error"] = str(exc)
        record["Status"] = (
            "ACCESS_DENIED"
            if isinstance(exc, PermissionError)
            else "ACQUISITION_ERROR"
        )

    return record


# ---------------------------------------------------------------------
# Parser execution
# ---------------------------------------------------------------------

def hash_output_tree(root: Path) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []

    if not root.exists():
        return output

    for path in sorted(root.rglob("*")):
        try:
            if path.is_symlink() or not path.is_file():
                continue

            output.append({
                "Path": str(path),
                "Size": _report_stat(path).st_size,
                "SHA256": sha256_file(path),
            })
        except Exception as exc:
            output.append({
                "Path": str(path),
                "Status": "HASH_ERROR",
                "Error": str(exc),
            })

    return output


def run_parser(
    tool_path: Path,
    acquired_directory: Path,
    timeout_seconds: int,
) -> dict[str, Any]:
    """
    Run an Eric Zimmerman parser against acquired copies only.

    Expected command-line pattern:
        Tool.exe -d INPUT --json OUTPUT --pretty
    """
    result: dict[str, Any] = {
        "Tool": str(tool_path),
        "InputDirectory": str(acquired_directory),
        "Status": "NOT_RUN",
        "ExitCode": None,
        "StartedUtc": utc_now(),
        "Stdout": "",
        "Stderr": "",
        "OutputFiles": [],
        "Error": None,
    }

    if not tool_path.is_file():
        result["Status"] = "TOOL_UNAVAILABLE"
        result["Error"] = f"Parser executable not found: {tool_path}"
        return result

    if not acquired_directory.is_dir():
        result["Status"] = "NO_ACQUIRED_INPUT"
        return result

    has_input = any(
        item.is_file() and not item.is_symlink()
        for item in acquired_directory.rglob("*")
    )

    if not has_input:
        result["Status"] = "NO_ACQUIRED_INPUT"
        return result

    with tempfile.TemporaryDirectory(prefix="A45_RecentItems_") as temporary:
        output_directory = Path(temporary)
        command = [
            str(tool_path),
            "-d",
            str(acquired_directory),
            "--json",
            str(output_directory),
            "--pretty",
        ]

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                check=False,
                shell=False,
                creationflags=getattr(
                    subprocess, "CREATE_NO_WINDOW", 0
                ),
            )
            result.update({
                "ExitCode": completed.returncode,
                "Stdout": completed.stdout or "",
                "Stderr": completed.stderr or "",
                "Status": (
                    "SUCCESS"
                    if completed.returncode == 0
                    else "PARSER_FAILED"
                ),
            })

        except subprocess.TimeoutExpired as exc:
            result["Status"] = "PARSER_TIMEOUT"
            result["Error"] = str(exc)
            result["Stdout"] = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else exc.stdout or ""
            )
            result["Stderr"] = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else exc.stderr or ""
            )

        except Exception as exc:
            result["Status"] = "PARSER_ERROR"
            result["Error"] = f"{type(exc).__name__}: {exc}"

        result["FinishedUtc"] = utc_now()
        result["OutputFiles"] = []
        for path in sorted(output_directory.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            try:
                text = path.read_text(encoding="utf-8-sig", errors="replace")
                try:
                    content = json.loads(text)
                except json.JSONDecodeError:
                    content = text
                result["OutputFiles"].append({
                    "FileName": path.relative_to(output_directory).as_posix(),
                    "Content": content,
                })
            except OSError as exc:
                result["OutputFiles"].append({
                    "FileName": path.relative_to(output_directory).as_posix(),
                    "Error": f"{type(exc).__name__}: {exc}",
                })

    return result


# ---------------------------------------------------------------------
# Main collection
# ---------------------------------------------------------------------

def collect(args: argparse.Namespace) -> int:
    started = utc_now()
    current_run_id = run_id()

    case_root = Path(args.case_root).resolve()
    output_root = (
        Path(args.output_dir).expanduser().resolve()
        if args.output_dir
        else case_root
    )
    evidence_root = output_root
    derived_root = output_root

    if not output_directory_is_available(output_root):
        return 2

    files_root = derived_root / "Recent Items_Files"
    evidence_run = files_root / "Files"

    evidence_run.mkdir(parents=True, exist_ok=False)
    derived_root.mkdir(parents=True, exist_ok=True)

    tool_root = Path(args.tools_root)

    lecmd = tool_root / "LECmd" / "LECmd.exe"
    jlecmd = tool_root / "JLECmd" / "JLECmd.exe"

    sources, discovery_errors = build_sources(
        all_profiles=args.all_profiles,
        include_empty_profiles=args.include_empty_profiles,
    )

    source_results: list[dict[str, Any]] = []
    acquisition_records: list[dict[str, Any]] = []
    acquisition_errors: list[dict[str, Any]] = []
    parser_results: list[dict[str, Any]] = []

    files_seen = 0
    files_acquired = 0
    files_missing_roots = 0

    for source_index, source_info in enumerate(sources, start=1):
        source_root = Path(source_info["SourcePath"])
        profile = source_info["Profile"]
        category = source_info["Category"]

        source_record = {
            **source_info,
            "Status": "NOT_PROCESSED",
            "FilesFound": 0,
            "FilesAcquired": 0,
            "EnumerationErrors": [],
        }

        if not source_info["Exists"]:
            source_record["Status"] = "SOURCE_UNAVAILABLE"
            files_missing_roots += 1
            source_results.append(source_record)
            continue

        enumeration_errors: list[dict[str, Any]] = []
        exclusions = [
            path
            for path in [
                output_root,
                *(
                    Path(item).expanduser().resolve()
                    for item in (args.exclude_path or [])
                ),
            ]
            if is_within(path, source_root)
        ]
        files = walk_source_files(
            source_root,
            enumeration_errors,
            exclusions,
        )

        source_record["FilesFound"] = len(files)
        source_record["EnumerationErrors"] = enumeration_errors

        if enumeration_errors:
            acquisition_errors.extend(enumeration_errors)

        profile_dir = safe_name(profile)
        category_dir = safe_name(category)

        acquired_root = (
            evidence_run / profile_dir / category_dir
        )
        acquired_root.mkdir(parents=True, exist_ok=True)

        acquired_count = 0

        for source_file in files:
            files_seen += 1

            record = acquire_one_file(
                source_file,
                source_root,
                acquired_root,
            )

            record.update({
                "Profile": profile,
                "Category": category,
            })

            acquisition_records.append(record)

            if record["Status"] == "SUCCESS":
                files_acquired += 1
                acquired_count += 1
            else:
                acquisition_errors.append({
                    "Type": record["Status"],
                    "SourcePath": str(source_file),
                    "Error": record.get("Error"),
                    "HashVerification": record.get(
                        "HashVerification"
                    ),
                })

        source_record["FilesAcquired"] = acquired_count

        if enumeration_errors or acquired_count != len(files):
            source_record["Status"] = "PARTIAL"
        elif not files:
            source_record["Status"] = "SOURCE_AVAILABLE_EMPTY"
        else:
            source_record["Status"] = "SUCCESS"

        source_results.append(source_record)

        # Parser inputs are acquired copies only.
        # LECmd handles shortcut files in Recent.
        # JLECmd handles Automatic/Custom Jump Lists.
        if category == "Recent":
            tool = lecmd
        else:
            tool = jlecmd

        parser_result = run_parser(
            tool_path=tool,
            acquired_directory=acquired_root,
            timeout_seconds=args.timeout,
        )

        parser_result.update({
            "Profile": profile,
            "Category": category,
        })

        parser_results.append(parser_result)

    # Re-verify acquired evidence after parsing has completed.
    verification_results: list[dict[str, Any]] = []

    for record in acquisition_records:
        acquired_path = record.get("AcquiredPath")
        expected_hash = record.get("AcquiredSHA256")

        if not acquired_path or not expected_hash:
            verification_results.append({
                "SourcePath": record.get("SourcePath"),
                "Status": "NOT_VERIFIABLE",
            })
            continue

        path = Path(acquired_path)

        try:
            actual_hash = sha256_file(path)
            verification_results.append({
                "SourcePath": record.get("SourcePath"),
                "AcquiredPath": str(path),
                "ExpectedSHA256": expected_hash,
                "ActualSHA256": actual_hash,
                "Status": (
                    "PASS" if actual_hash == expected_hash else "FAIL"
                ),
            })
        except Exception as exc:
            verification_results.append({
                "SourcePath": record.get("SourcePath"),
                "AcquiredPath": str(path),
                "Status": "ERROR",
                "Error": str(exc),
            })

    verification_bad = any(
        item["Status"] != "PASS"
        for item in verification_results
    )

    enumeration_partial = bool(discovery_errors) or any(
        item.get("EnumerationErrors")
        or item.get("Status") in ("PARTIAL", "SOURCE_UNAVAILABLE")
        for item in source_results
    )

    parser_problems = any(
        item.get("Status") not in (
            "SUCCESS",
            "NO_ACQUIRED_INPUT",
        )
        for item in parser_results
    )

    if verification_bad:
        overall_status = "VERIFICATION_FAILED"
    elif acquisition_errors or enumeration_partial or parser_problems:
        overall_status = "PARTIAL"
    elif files_acquired:
        overall_status = "SUCCESS"
    elif sources and not files_seen:
        if all(
            item.get("Status") == "SOURCE_UNAVAILABLE"
            for item in source_results
        ):
            overall_status = "SOURCE_UNAVAILABLE"
        else:
            overall_status = "SOURCE_AVAILABLE_EMPTY"
    else:
        overall_status = "SOURCE_AVAILABLE_EMPTY"

    finished = utc_now()

    summary = {
        "ProfilesRequested": len({
            item["Profile"] for item in sources
        }),
        "SourceRootsExamined": len(source_results),
        "SourceRootsUnavailable": files_missing_roots,
        "FilesSeen": files_seen,
        "FilesAcquiredAndVerifiedInitially": files_acquired,
        "AcquisitionErrors": len(acquisition_errors),
        "DiscoveryErrors": len(discovery_errors),
        "ParserRuns": len(parser_results),
        "ParserFailures": sum(
            item["Status"] not in (
                "SUCCESS",
                "NO_ACQUIRED_INPUT",
            )
            for item in parser_results
        ),
    }

    report = {
        "ArtifactName": MODULE,
        "Status": overall_status,
        "ParserResults": parser_results,
    }

    write_json(
        derived_root / f"Recent Items_{current_run_id}.json",
        report,
    )

    print(f"Module: {MODULE} v{VERSION}")
    print(f"Run ID: {current_run_id}")
    print(f"Status: {overall_status}")
    print(f"Evidence: {evidence_root}")
    print(f"Derived: {derived_root}")
    print(f"Files seen: {files_seen}")
    print(f"Files acquired: {files_acquired}")
    print(f"Acquisition errors: {len(acquisition_errors)}")
    print(f"Parser runs: {len(parser_results)}")

    if overall_status in (
        "PARTIAL",
        "VERIFICATION_FAILED",
        "SOURCE_UNAVAILABLE",
    ):
        return 1

    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Custos A45 - Recent Items and Jump Lists"
    )

    parser.add_argument(
        "--case-root",
        default=str(DEFAULT_CASE_ROOT),
        help="Custos case root directory.",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Destination directory for all generated files (default: --case-root).",
    )
    parser.add_argument(
        "--exclude-path",
        action="append",
        default=[],
        help="Exact generated runtime or tool path to exclude from source traversal; repeatable.",
    )
    parser.add_argument(
        "--tools-root",
        default=str(DEFAULT_TOOLS_ROOT),
        help="Root containing LECmd and JLECmd folders.",
    )
    parser.add_argument(
        "--all-profiles",
        action="store_true",
        help="Examine eligible profiles under C:\\Users.",
    )
    parser.add_argument(
        "--include-empty-profiles",
        action="store_true",
        help="Record absent Recent directories as unavailable sources.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=PARSER_TIMEOUT_SECONDS,
        help="Parser timeout in seconds.",
    )

    return parser.parse_args()


def output_directory_is_available(path: Path) -> bool:
    if not path.exists():
        return True
    if not path.is_dir():
        print(f"ERROR: Output path is not a directory: {path}", file=sys.stderr)
        return False
    try:
        reserved_paths = [path / "Recent Items_Files"]
        reserved_paths.extend(path.glob("Recent Items_*.json"))
        reserved_paths.extend(path.glob("Recent Items_*.json.tmp"))
        collisions = [
            item
            for item in reserved_paths
            if item.exists() or item.is_symlink()
        ]
        if collisions:
            print(
                "ERROR: A45 output collision; choose another destination. "
                "Existing files/directories were not overwritten: "
                + ", ".join(str(item) for item in collisions),
                file=sys.stderr,
            )
            return False
    except OSError as exc:
        print(f"ERROR: Cannot inspect output directory {path}: {exc}", file=sys.stderr)
        return False
    return True


def main() -> int:
    if os.name != "nt":
        print("[FATAL] A45 must run on Windows.", file=sys.stderr)
        return 2

    if not is_admin():
        print(
            "[FATAL] Administrator privileges are required by this "
            "launcher policy. Run launch.bat and approve the UAC "
            "prompt. No collection was started.",
            file=sys.stderr,
        )
        return 2

    args = parse_args()

    if args.timeout <= 0:
        print("[FATAL] --timeout must be greater than zero.")
        return 2

    try:
        return collect(args)
    except Exception as exc:
        print(f"[FATAL] {exc}", file=sys.stderr)
        traceback.print_exc()
        return 2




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
