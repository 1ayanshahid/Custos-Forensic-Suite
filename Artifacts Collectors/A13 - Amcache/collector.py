
"""
Custos Forensic Suite - A13 Amcache Collector
Version: 2.1.0

VSS is the default acquisition mode. DirectCopy is available only as an explicit override.

Run:
python collector.py

Optional:
    python collector.py --use-vss
    python collector.py --direct-copy

Requires:
    Windows 10/11 x64
    Elevated Administrator session
    Windows PowerShell and WMI/VSS support

launch.bat delegates to the workspace helper.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import uuid

from datetime import datetime, timezone
from pathlib import Path


MODULE = "A13_Amcache"
VERSION = "2.1.0"


def _canonical_integrity_report(report):
    # Isolated embedded implementation: collector globals cannot shadow its imports.
    _inline_namespace = {}
    exec('"""Canonical post-save integrity reports; never evidence of acquisition-time hashing."""\nimport hashlib\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\n\ndef _now():\n    return datetime.now(timezone.utc).isoformat()\n\n\ndef _metadata(info):\n    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino)\n\n\ndef _read_hash(path):\n    digest = hashlib.sha256()\n    with path.open(\'rb\') as stream:\n        for chunk in iter(lambda: stream.read(1024 * 1024), b\'\'):\n            digest.update(chunk)\n    return digest.hexdigest()\n\n\ndef canonical_report(source):\n    root = Path(source[\'output_directory\']).resolve()\n    outputs = []\n    for original in source.get(\'outputs\', []):\n        entry = dict.fromkeys((\'path\', \'size_bytes\', \'sha256\', \'verification_sha256\',\n                              \'verification_status\', \'error\'))\n        entry[\'path\'] = original[\'path\']\n        entry[\'verification_status\'] = \'failed\'\n        try:\n            path = (root / original[\'path\']).resolve()\n            path.relative_to(root)\n            before = path.stat()\n            metadata = _metadata(before)\n            entry[\'size_bytes\'] = before.st_size\n            entry[\'sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during first read\')\n            entry[\'verification_sha256\'] = _read_hash(path)\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during independent verification read\')\n            if entry[\'sha256\'] != entry[\'verification_sha256\']:\n                raise RuntimeError(\'Saved-file SHA-256 mismatch between independent reads\')\n            entry[\'verification_status\'] = \'verified\'\n        except (OSError, ValueError, RuntimeError) as exc:\n            entry[\'error\'] = str(exc)\n        outputs.append(entry)\n    failed = any(item[\'verification_status\'] == \'failed\' for item in outputs)\n    return {\n        \'schema_version\': 1,\n        \'artifact_name\': source.get(\'artifact_name\') or root.name.removesuffix(\'_Output\'),\n        \'collector\': source.get(\'collector\', \'collector.py\'),\n        \'hash_algorithm\': \'SHA-256\',\n        \'verification_status\': \'failed\' if failed else \'verified\' if outputs else \'not_run\',\n        \'verification_method\': \'Two independent reads of saved output files; SHA-256 comparison and size, mtime, ctime, device and file identity stability checks. Not acquisition-time hashing.\',\n        \'collection_status\': \'partial\' if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_status\'),\n        \'collection_exit_code\': 1 if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_exit_code\'),\n        \'output_directory\': str(root),\n        \'outputs\': sorted(outputs, key=lambda item: item[\'path\'].casefold()),\n        \n        \'error\': source.get(\'error\'),\n        \'errors\': source.get(\'errors\', []),\n        \'generated_at_utc\': _now(),\n    }\n', _inline_namespace)
    report.setdefault('artifact_name', _inline_namespace['Path'](__file__).resolve().parent.name.split(' - ', 1)[1])
    canonical = _inline_namespace['canonical_report'](report)
    return canonical


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with _report_open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def is_admin() -> bool:
    try:
        return os.name == "nt" and bool(
            ctypes.windll.shell32.IsUserAnAdmin()
        )
    except Exception:
        return False


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with _report_open(path, "x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(data, indent=2, ensure_ascii=False))
        stream.write("\n")


POWERSHELL_SCRIPT = r"""
param(
    [Parameter(Mandatory=$true)][string]$Destination,
    [Parameter(Mandatory=$true)][string]$WindowsRoot,
    [switch]$UseVss
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$result = [ordered]@{
    Status = 'FAILED'
    SourceMode = if ($UseVss) { 'VSS' } else { 'DirectCopy' }
    StartedUtc = [DateTime]::UtcNow.ToString('o')
    ShadowId = $null
    ShadowDevice = $null
    Files = @()
    Errors = @()
}

try {
    $sourceRoot = $WindowsRoot

    if ($UseVss) {
        $volume = [System.IO.Path]::GetPathRoot($WindowsRoot)

        $created = Invoke-CimMethod `
            -ClassName Win32_ShadowCopy `
            -MethodName Create `
            -Arguments @{
                Volume = $volume
                Context = 'ClientAccessible'
            }

        if ($created.ReturnValue -ne 0) {
            throw "VSS creation failed. ReturnValue=$($created.ReturnValue)"
        }

        $shadow = Get-CimInstance Win32_ShadowCopy |
            Where-Object { $_.ID -eq $created.ShadowID } |
            Select-Object -First 1

        if (-not $shadow) {
            throw 'Shadow copy was created, but its metadata was not found.'
        }

        $result.ShadowId = $shadow.ID
        $result.ShadowDevice = $shadow.DeviceObject

        $relativeWindowsPath = $WindowsRoot.Substring($volume.Length).TrimStart('\')
        $sourceRoot = Join-Path $shadow.DeviceObject $relativeWindowsPath
    }

    $sourceDirectory = Join-Path $sourceRoot 'AppCompat\Programs'

    if (-not (Test-Path -LiteralPath $sourceDirectory -PathType Container)) {
        throw "Amcache directory not found or inaccessible: $sourceDirectory"
    }

    New-Item -ItemType Directory -Path $Destination -Force | Out-Null

    $items = @(
        Get-ChildItem -LiteralPath $sourceDirectory -File -ErrorAction Stop |
        Where-Object {
            $_.Name -in @('Amcache.hve', 'Amcache.hve.LOG1', 'Amcache.hve.LOG2')
        }
    )

    if ($items.Count -eq 0) {
        $result.Status = 'SOURCE_AVAILABLE_EMPTY'
    }

    foreach ($item in $items) {
        $entry = [ordered]@{
            Name = $item.Name
            SourcePath = $item.FullName
            SourceLength = $item.Length
            SourceLastWriteTimeUtc = $item.LastWriteTimeUtc.ToString('o')
            SourceSHA256 = $null
            DestinationPath = $null
            DestinationLength = $null
            DestinationSHA256 = $null
            SourceCopyHashMatch = $false
            Status = 'FAILED'
            Error = $null
        }

        try {
            # VSS source files are read from a stable point-in-time snapshot.
            # DirectCopy may fail when Windows has the hive open.
            $sourceHash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
            $target = Join-Path $Destination $item.Name

            if (Test-Path -LiteralPath $target) {
                throw "Output collision; existing file was not overwritten: $target"
            }
            [System.IO.File]::Copy($item.FullName, $target, $false)

            $copied = Get-Item -LiteralPath $target -ErrorAction Stop
            $copyHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash

            $entry.SourceSHA256 = $sourceHash
            $entry.DestinationPath = $target
            $entry.DestinationLength = $copied.Length
            $entry.DestinationSHA256 = $copyHash
            $entry.SourceCopyHashMatch = ($sourceHash -eq $copyHash)

            if ($entry.SourceCopyHashMatch -and $item.Length -eq $copied.Length) {
                $entry.Status = 'VERIFIED'
            } else {
                $entry.Status = 'VERIFICATION_FAILED'
                $entry.Error = 'Source/copy hash or length mismatch.'
                $result.Errors += "$($item.Name): source/copy verification failed."
            }
        }
        catch {
            $entry.Error = $_.Exception.Message
            $result.Errors += "$($item.Name): $($_.Exception.Message)"
        }

        $result.Files += $entry
    }

    if ($result.Status -ne 'SOURCE_AVAILABLE_EMPTY') {
        $failed = @($result.Files | Where-Object {
            $_.Status -ne 'VERIFIED'
        }).Count

        if ($failed -gt 0) {
            $result.Status = if (@($result.Files | Where-Object {
                $_.Status -eq 'VERIFIED'
            }).Count -gt 0) { 'PARTIAL' } else { 'FAILED' }
        } else {
            $result.Status = 'SUCCESS'
        }
    }
}
catch {
    $result.Errors += $_.Exception.Message

    if ($result.Files.Count -gt 0 -and @($result.Files | Where-Object {
        $_.Status -eq 'VERIFIED'
    }).Count -gt 0) {
        $result.Status = 'PARTIAL'
    } else {
        $result.Status = 'FAILED'
    }
}

$result.CompletedUtc = [DateTime]::UtcNow.ToString('o')
$result | ConvertTo-Json -Depth 10 -Compress
"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Custos A13 Amcache acquisition"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "Amcache_Output",
        help="Destination directory for all collected and generated files.",
    )
    acquisition_mode = parser.add_mutually_exclusive_group()
    acquisition_mode.add_argument(
        "--use-vss",
        dest="use_vss",
        action="store_true",
        help="Acquire from a Volume Shadow Copy (the default)",
    )
    acquisition_mode.add_argument(
        "--direct-copy",
        dest="use_vss",
        action="store_false",
        help="Read the live hive directly (may fail while Windows has it open)",
    )
    parser.set_defaults(use_vss=True)
    args = parser.parse_args()

    if os.name != "nt":
        print("[FATAL] This collector requires Windows.")
        return 2

    if not is_admin():
        print("[FATAL] Run this collector in an elevated Administrator terminal.")
        return 2
    output_dir = args.output_dir.expanduser().resolve()
    files_dir = output_dir / "Amcache_Files"
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
    planned_outputs = [
        output_dir / "Amcache_Summary.json",
        *(
            files_dir / name
            for name in (
                "Amcache.hve",
                "Amcache.hve.LOG1",
                "Amcache.hve.LOG2",
            )
        ),
    ]
    collisions = [path for path in planned_outputs if path.exists()]
    if collisions:
        print(
            "[FATAL] Output collision; no files were overwritten: "
            + ", ".join(str(path) for path in collisions),
            file=sys.stderr,
        )
        return 2

    for obsolete_output in (
        files_dir / "Amcache_Acquisition.ps1",
        files_dir / "PowerShell.stdout.bin",
        files_dir / "PowerShell.stderr.bin",
    ):
        if obsolete_output.is_file():
            obsolete_output.unlink()

    evidence_dir = files_dir
    acquired_dir = files_dir
    derived_dir = output_dir

    output_dir.mkdir(parents=True, exist_ok=True)
    files_dir.mkdir(parents=True, exist_ok=True)

    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    started = utc_now()

    with tempfile.TemporaryDirectory(prefix="custos_a13_") as script_directory:
        script_path = Path(script_directory) / "Amcache_Acquisition.ps1"
        script_path.write_text(POWERSHELL_SCRIPT, encoding="utf-8")
        command = [
            "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-File", str(script_path),
            "-Destination", str(acquired_dir),
            "-WindowsRoot", str(system_root),
        ]
        if args.use_vss:
            command.append("-UseVss")

        try:
            proc = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as exc:
            proc = None
            execution_error = str(exc)
        else:
            execution_error = None

    stdout = proc.stdout if proc else b""
    stderr = proc.stderr if proc else b""
    stderr_text = stderr.decode("utf-8", errors="replace").strip() if stderr else ""

    ps_data = {}
    errors = []

    if execution_error:
        errors.append(f"Could not start PowerShell: {execution_error}")

    try:
        text = stdout.decode("utf-8", errors="strict").strip()
        if text:
            ps_data = json.loads(text)
        else:
            errors.append("PowerShell returned no JSON output.")
    except Exception as exc:
        errors.append(f"PowerShell output parsing failed: {exc}")

    errors.extend(ps_data.get("Errors", []))

    files = ps_data.get("Files", [])
    verified_count = sum(1 for item in files if item.get("Status") == "VERIFIED")
    failed_count = len(files) - verified_count

    ps_exit = proc.returncode if proc else None
    if ps_exit not in (0, None):
        errors.append(f"PowerShell exited with code {ps_exit}.")

    ps_status = ps_data.get("Status", "FAILED")
    if errors or failed_count:
        final_status = "PARTIAL" if verified_count else "FAILED"
    elif ps_status == "SOURCE_AVAILABLE_EMPTY":
        final_status = "SOURCE_AVAILABLE_EMPTY"
    elif verified_count:
        final_status = "SUCCESS"
    else:
        final_status = "FAILED"

    acquisition = {
        "Module": MODULE,
        "Version": VERSION,
        "RunId": run_id,
        "StartedUtc": started,
        "CompletedUtc": utc_now(),
        "HostName": platform.node(),
        "OperatingSystem": platform.platform(),
        "PythonVersion": platform.python_version(),
        "Administrator": True,
        "SourceDirectory": str(system_root / "AppCompat" / "Programs"),
        "AcquisitionMode": "VSS" if args.use_vss else "DirectCopy",
        "PowerShellExitCode": ps_exit,
        "PowerShellStderr": stderr_text or None,
        "PowerShellStatus": ps_status,
        "ShadowId": ps_data.get("ShadowId"),
        "ShadowDevice": ps_data.get("ShadowDevice"),
        "FinalStatus": final_status,
        "Files": files,
        "Errors": errors,
        "Notes": [
            "Source-to-copy SHA-256 comparison is performed by PowerShell.",
            "VSS snapshots are not automatically deleted.",
            "A successful copy does not itself prove application execution.",
            "DirectCopy may fail because Windows keeps the hive open.",
        ],
    }

    summary = {
        "Module": MODULE,
        "RunId": run_id,
        "Status": final_status,
        "AcquiredFileCount": verified_count,
        "FailedOrUnverifiedFileCount": failed_count,
        "ErrorCount": len(errors),
        "PowerShellStderr": stderr_text or None,
        "AcquisitionMode": acquisition["AcquisitionMode"],
        "ShadowId": acquisition["ShadowId"],
        "AcquiredFilesDirectory": str(acquired_dir),
        "Files": files,
        "Errors": errors,
    }
    summary_path = derived_dir / "Amcache_Summary.json"
    write_json(summary_path, summary)

    print(json.dumps(summary, indent=2))
    print(f"\nEvidence: {evidence_dir}")
    print(f"Summary:  {summary_path}")

    if args.use_vss and acquisition["ShadowId"]:
        print("\n[NOTICE] VSS snapshot retained; it was not automatically deleted.")
        print(f"Shadow ID: {acquisition['ShadowId']}")

    if final_status not in ("SUCCESS", "SOURCE_AVAILABLE_EMPTY"):
        print("[WARNING] Review the collection details and acquisition logs.")
        return 1

    return 0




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
