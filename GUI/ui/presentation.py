from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


_PROFILE_CODES = {
    "quick": "QCK",
    "standard": "STD",
    "custom": "CUS",
}
_READABLE_RUN_FOLDER = re.compile(
    r".+-(?:QCK|STD|CUS)-\d{8}-\d{6}(?:-[A-Z0-9]+)?"
)
RunReferenceRecord = (
    tuple[str | None, str, str | None, str]
    | tuple[str | None, str, str | None, str, str]
)


def format_decimal_size(size: int | None) -> str:
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        return "Unavailable"
    value = float(size)
    if value < 1000:
        return f"{size:,} B"
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1000
        if value < 1000 or unit == "TB":
            return f"{value:.1f} {unit}"
    raise AssertionError("Unreachable decimal size unit.")


def _reference_base(
    case_reference: str | None,
    profile: str,
    started_at: str | None,
    run_id: str,
) -> str:
    profile_code = _PROFILE_CODES.get(profile.strip().casefold())
    if not case_reference or not case_reference.strip() or not profile_code or not started_at:
        return run_id
    try:
        parsed = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
    except ValueError:
        return run_id
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    timestamp = parsed.astimezone(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"{case_reference}-{profile_code}-{timestamp}"


def readable_run_references(
    records: Iterable[RunReferenceRecord],
) -> dict[str, str]:
    prepared = []
    physical_references = {}
    for record in records:
        case_reference, profile, started_at, run_id = record[:4]
        prepared.append(
            (run_id, _reference_base(case_reference, profile, started_at, run_id))
        )
        if len(record) > 4 and record[4]:
            folder_name = Path(record[4]).name
            if _READABLE_RUN_FOLDER.fullmatch(folder_name):
                physical_references[run_id] = folder_name
    by_base: dict[str, list[str]] = defaultdict(list)
    for run_id, base in prepared:
        by_base[base].append(run_id)

    references: dict[str, str] = {}
    used: set[str] = set()
    for base, run_ids in by_base.items():
        if len(run_ids) == 1:
            references[run_ids[0]] = base
            used.add(base)
            continue

        suffixes = {}
        for run_id in run_ids:
            suffix = re.sub(r"[^A-Za-z0-9]", "", run_id).upper()
            suffixes[run_id] = suffix or hashlib.sha256(run_id.encode("utf-8")).hexdigest().upper()

        width = min(6, min(len(value) for value in suffixes.values()))
        while True:
            candidates = {
                run_id: f"{base}-{suffix[-width:]}"
                for run_id, suffix in suffixes.items()
            }
            if (
                len(set(candidates.values())) == len(candidates)
                and not (set(candidates.values()) & used)
            ):
                break
            if width >= max(len(value) for value in suffixes.values()):
                candidates = {
                    run_id: f"{base}-{suffixes[run_id]}"
                    for run_id in run_ids
                }
                break
            width += 1

        for run_id, reference in candidates.items():
            references[run_id] = reference
            used.add(reference)

    reference_groups: dict[str, list[str]] = defaultdict(list)
    for run_id, reference in references.items():
        reference_groups[reference].append(run_id)
    base_by_run = {run_id: base for run_id, base in prepared}
    for reference, run_ids in reference_groups.items():
        if len(run_ids) > 1:
            for run_id in run_ids:
                references[run_id] = f"{base_by_run[run_id]}-{run_id.upper()}"
    references.update(physical_references)
    return references
