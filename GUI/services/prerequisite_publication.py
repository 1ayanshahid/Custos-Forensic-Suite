from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import stat
from pathlib import Path
from typing import Any


MIRROR_MANIFEST = ".custos-prerequisite-mirror.json"
_EXTENDED_PREFIX = "\\\\?\\"
_EXTENDED_UNC_PREFIX = "\\\\?\\UNC\\"


class PrerequisitePublicationError(RuntimeError):
    pass


def _io_path(path: Path) -> Path:
    if os.name != "nt":
        return path
    absolute = os.path.abspath(os.fspath(path))
    if absolute.startswith(_EXTENDED_PREFIX):
        return Path(absolute)
    if absolute.startswith("\\\\"):
        return Path(_EXTENDED_UNC_PREFIX + absolute[2:])
    return Path(_EXTENDED_PREFIX + absolute)


def _logical_path(path: Path) -> Path:
    value = os.fsdecode(path)
    if value[: len(_EXTENDED_UNC_PREFIX)].casefold() == _EXTENDED_UNC_PREFIX.casefold():
        value = "\\\\" + value[len(_EXTENDED_UNC_PREFIX):]
    elif value.startswith(_EXTENDED_PREFIX):
        value = value[len(_EXTENDED_PREFIX):]
    return Path(value)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with _io_path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _walk_files(root: Path) -> tuple[list[Path], list[Path]]:
    directories: list[Path] = []
    files: list[Path] = []

    def raise_walk_error(error: OSError) -> None:
        raise error

    for current, names, filenames in os.walk(
        os.fspath(_io_path(root)),
        followlinks=False,
        onerror=raise_walk_error,
    ):
        current_path = _logical_path(Path(current))
        for name in names:
            path = current_path / name
            if _io_path(path).is_symlink():
                raise PrerequisitePublicationError(
                    f"Prerequisite output contains a symbolic link: {path}"
                )
            directories.append(path)
        for name in filenames:
            path = current_path / name
            metadata = _io_path(path).stat(follow_symlinks=False)
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                raise PrerequisitePublicationError(
                    f"Prerequisite output contains a non-regular file: {path}"
                )
            files.append(path)
    return directories, files


def publish_verified_prerequisite_copy(
    source: Path,
    destination: Path,
    artifact_id: str,
) -> dict[str, Any]:
    source = source.expanduser()
    if _io_path(source).is_symlink() or not _io_path(source).is_dir():
        raise PrerequisitePublicationError(
            f"Prerequisite output directory is unavailable or unsafe: {source}"
        )
    source = source.resolve(strict=True)
    destination = destination.expanduser().absolute()
    run_root = source.parent.parent.resolve()
    if (
        source.parent.name.casefold() != "prerequisite artifact result"
        or destination.parent.resolve() != run_root
        or not destination.name.casefold().startswith(f"{artifact_id} - ".casefold())
        or not source.is_relative_to(run_root)
    ):
        raise PrerequisitePublicationError(
            "Prerequisite publication paths do not identify a direct artifact folder in this run."
        )
    if _io_path(destination).exists() or _io_path(destination).is_symlink():
        raise PrerequisitePublicationError(
            f"Refusing to overwrite an existing artifact folder: {destination}"
        )

    directories, files = _walk_files(source)
    if not files or all(
        path.name.casefold() == "custos_prerequisite_context.json"
        for path in files
    ):
        raise PrerequisitePublicationError(
            f"No finalized {artifact_id} evidence is available to publish."
        )
    required_bytes = sum(_io_path(path).stat().st_size for path in files)
    estimated_required_bytes = required_bytes + max(4096, len(files) * 256)
    available_bytes = shutil.disk_usage(_io_path(run_root)).free
    if estimated_required_bytes > available_bytes:
        raise PrerequisitePublicationError(
            f"Insufficient free space to publish {artifact_id}: "
            f"need approximately {estimated_required_bytes} bytes, "
            f"have {available_bytes} bytes."
        )

    staging = run_root.parent / f".custos-{artifact_id.lower()}-publish-{secrets.token_hex(8)}"
    staging_created = False
    try:
        _io_path(staging).mkdir()
        staging_created = True
        for directory in directories:
            relative = directory.relative_to(source)
            _io_path(staging / relative).mkdir(parents=True, exist_ok=True)

        entries = []
        for original in files:
            relative = original.relative_to(source)
            staged = staging / relative
            _io_path(staged.parent).mkdir(parents=True, exist_ok=True)
            before = _io_path(original).stat()
            source_hash = _sha256_file(original)
            shutil.copyfile(_io_path(original), _io_path(staged))
            after = _io_path(original).stat()
            staged_metadata = _io_path(staged).stat()
            staged_hash = _sha256_file(staged)
            if (
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or before.st_size != staged_metadata.st_size
                or source_hash != staged_hash
            ):
                raise PrerequisitePublicationError(
                    f"Copied prerequisite file failed SHA-256 verification: {original}"
                )
            entries.append({
                "path": relative.as_posix(),
                "size_bytes": before.st_size,
                "sha256": source_hash,
                "modified_ns": staged_metadata.st_mtime_ns,
            })

        _, files_after_copy = _walk_files(source)
        if {
            path.relative_to(source).as_posix().casefold()
            for path in files_after_copy
        } != {
            path.relative_to(source).as_posix().casefold()
            for path in files
        }:
            raise PrerequisitePublicationError(
                f"{artifact_id} prerequisite contents changed during publication."
            )

        manifest = {
            "schema_version": 1,
            "artifact_id": artifact_id,
            "source_directory": source.relative_to(run_root).as_posix(),
            "verification_status": "verified",
            "files": sorted(entries, key=lambda item: item["path"].casefold()),
        }
        manifest_path = staging / MIRROR_MANIFEST
        with _io_path(manifest_path).open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(manifest, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

        # Keep verification metadata readable while hiding it in Explorer's default view.
        if os.name == "nt" and artifact_id in {"A08", "A09"}:
            import ctypes
            from ctypes import wintypes
            set_attributes = ctypes.WinDLL("kernel32", use_last_error=True).SetFileAttributesW
            set_attributes.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
            set_attributes.restype = wintypes.BOOL
            for helper in (manifest_path, staging / "custos_prerequisite_context.json"):
                path = _io_path(helper)
                if path.is_file():
                    attributes = path.stat().st_file_attributes
                    set_attributes(str(path), attributes | stat.FILE_ATTRIBUTE_HIDDEN)

        if _io_path(destination).exists() or _io_path(destination).is_symlink():
            raise PrerequisitePublicationError(
                f"Refusing to overwrite an existing artifact folder: {destination}"
            )
        os.rename(_io_path(staging), _io_path(destination))
        return manifest
    except BaseException as original_error:
        if staging_created and _io_path(staging).exists():
            try:
                shutil.rmtree(_io_path(staging))
            except OSError as cleanup_error:
                raise PrerequisitePublicationError(
                    f"Publication failed ({original_error}); temporary output "
                    f"could not be cleaned up at {staging}: {cleanup_error}"
                ) from cleanup_error
        raise


def is_verified_prerequisite_mirror(
    source: Path,
    destination: Path,
    artifact_id: str,
) -> bool:
    try:
        if _io_path(source).is_symlink() or _io_path(destination).is_symlink():
            return False
        source = source.expanduser().resolve(strict=True)
        destination = destination.expanduser().resolve(strict=True)
        if (
            not _io_path(source).is_dir()
            or not _io_path(destination).is_dir()
        ):
            return False
        manifest_path = destination / MIRROR_MANIFEST
        if manifest_path.is_symlink() or not _io_path(manifest_path).is_file():
            return False
        manifest = json.loads(_io_path(manifest_path).read_text(encoding="utf-8"))
        if (
            not isinstance(manifest, dict)
            or manifest.get("schema_version") != 1
            or manifest.get("artifact_id") != artifact_id
            or manifest.get("verification_status") != "verified"
            or manifest.get("source_directory") != source.relative_to(source.parent.parent).as_posix()
            or not isinstance(manifest.get("files"), list)
        ):
            return False
        expected: dict[str, tuple[int, int]] = {}
        for item in manifest["files"]:
            if not isinstance(item, dict):
                return False
            relative = item.get("path")
            size = item.get("size_bytes")
            digest = item.get("sha256")
            modified_ns = item.get("modified_ns")
            if (
                not isinstance(relative, str)
                or Path(relative).is_absolute()
                or ".." in Path(relative).parts
                or not isinstance(size, int)
                or not isinstance(digest, str)
                or len(digest) != 64
                or not isinstance(modified_ns, int)
            ):
                return False
            expected[relative.replace("\\", "/").casefold()] = (size, modified_ns)

        _, target_files = _walk_files(destination)
        actual = {}
        for path in target_files:
            relative = path.relative_to(destination).as_posix()
            if relative.casefold() == MIRROR_MANIFEST.casefold():
                continue
            metadata = _io_path(path).stat()
            actual[relative.casefold()] = (metadata.st_size, metadata.st_mtime_ns)
        return actual == expected
    except (
        OSError,
        ValueError,
        TypeError,
        json.JSONDecodeError,
        PrerequisitePublicationError,
    ):
        return False
