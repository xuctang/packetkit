"""Shared plot packet protocol validation and finalization."""

from __future__ import annotations

import csv
import json
import math
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packetkit.checksums import CHECKSUM_FILE_NAME, file_sha256, read_checksums, write_checksums
from packetkit.errors import PacketProtocolError
from packetkit.paths import assert_lightweight_packet, packet_size_bytes, resolve_packet_path
from packetkit.policy import PacketPolicy


MANIFEST_FILE_NAME = "manifest.json"
MANIFEST_REQUIRED_FIELDS = frozenset(
    {
        "artifact_type",
        "repo",
        "study_id",
        "packet_id",
        "created_at_utc",
        "source",
        "tables",
        "plot_specs",
        "packet_size_bytes",
    }
)
TABLE_REQUIRED_FIELDS = frozenset({"name", "path", "primary_key", "columns"})
COLUMN_REQUIRED_FIELDS = frozenset({"dtype", "unit", "nullable"})
PLOT_SPEC_REQUIRED_FIELDS = frozenset({"id", "path", "kind", "table"})
COLUMN_REFERENCE_FIELDS = frozenset(
    {
        "x",
        "y",
        "z",
        "value",
        "group",
        "series",
        "category",
        "column",
        "stack",
        "start",
        "end",
        "time",
        "time_start",
        "time_end",
        "node",
        "edge",
        "latitude",
        "longitude",
        "sort_by",
        "weight",
        "facet",
        "row",
        "label_column",
    }
)
MULTI_COLUMN_REFERENCE_FIELDS = frozenset({"columns", "values", "groups", "group_by"})


def validate_packet(packet_dir: str | Path, policy: PacketPolicy) -> dict[str, Any]:
    """Validate a plot packet and return its manifest."""

    packet_path = Path(packet_dir)
    if not packet_path.is_dir():
        raise PacketProtocolError(f"packet directory not found: {packet_path}")
    assert_lightweight_packet(packet_path, policy)
    manifest = _load_manifest(packet_path)
    _validate_manifest_shape(manifest, policy)
    table_columns = _validate_tables(packet_path, manifest, policy)
    spec_paths = _validate_plot_specs(packet_path, manifest, table_columns, policy)
    table_paths = {table["path"] for table in manifest["tables"]}
    _validate_file_inventory(packet_path, table_paths=table_paths, spec_paths=spec_paths, policy=policy)
    _validate_checksums(packet_path)
    _validate_packet_size(packet_path, manifest, policy)
    return manifest


def finalize_packet(
    packet_dir: str | Path,
    manifest: dict[str, Any],
    policy: PacketPolicy,
    *,
    max_iterations: int = 10,
    validate: bool = True,
) -> dict[str, Any]:
    """Write manifest/checksums, stabilize packet size, and validate the result."""

    packet_path = Path(packet_dir)
    if not packet_path.is_dir():
        raise PacketProtocolError(f"packet directory not found: {packet_path}")
    if not isinstance(manifest, dict):
        raise PacketProtocolError("manifest must be a JSON object")
    working = dict(manifest)
    for _ in range(max_iterations):
        _write_json(packet_path / MANIFEST_FILE_NAME, working)
        write_checksums(packet_path)
        actual_size = packet_size_bytes(packet_path)
        if working.get("packet_size_bytes") == actual_size:
            if validate:
                validate_packet(packet_path, policy)
            return working
        working["packet_size_bytes"] = actual_size
    raise PacketProtocolError("packet size did not stabilize while finalizing manifest")


def _load_manifest(packet_dir: Path) -> dict[str, Any]:
    path = packet_dir / MANIFEST_FILE_NAME
    if not path.is_file():
        raise PacketProtocolError("missing manifest.json")
    return _load_json_object(path, "manifest.json")


def _validate_manifest_shape(manifest: dict[str, Any], policy: PacketPolicy) -> None:
    missing = sorted(MANIFEST_REQUIRED_FIELDS - set(manifest))
    if missing:
        raise PacketProtocolError(f"manifest is missing required fields: {', '.join(missing)}")
    if manifest["artifact_type"] != "plot_packet":
        raise PacketProtocolError("manifest artifact_type must be exactly 'plot_packet'")
    if manifest["repo"] != policy.repo_name:
        raise PacketProtocolError(f"manifest repo must be {policy.repo_name}")
    for field_name in ("study_id", "packet_id", "created_at_utc"):
        if not isinstance(manifest[field_name], str) or not manifest[field_name]:
            raise PacketProtocolError(f"manifest {field_name} must be a non-empty string")
    _parse_utc_datetime(manifest["created_at_utc"], "manifest.created_at_utc")
    if not isinstance(manifest["source"], dict):
        raise PacketProtocolError("manifest source must be an object")
    if isinstance(manifest["tables"], str) or not isinstance(manifest["tables"], list):
        raise PacketProtocolError("manifest tables must be a list")
    if not manifest["tables"]:
        raise PacketProtocolError("manifest tables must not be empty")
    if isinstance(manifest["plot_specs"], str) or not isinstance(manifest["plot_specs"], list):
        raise PacketProtocolError("manifest plot_specs must be a list")
    if not manifest["plot_specs"]:
        raise PacketProtocolError("manifest plot_specs must not be empty")
    if not isinstance(manifest["packet_size_bytes"], int) or manifest["packet_size_bytes"] < 0:
        raise PacketProtocolError("manifest packet_size_bytes must be a non-negative integer")


def _validate_tables(
    packet_dir: Path,
    manifest: dict[str, Any],
    policy: PacketPolicy,
) -> dict[str, set[str]]:
    table_columns: dict[str, set[str]] = {}
    seen_names: set[str] = set()
    seen_paths: set[str] = set()
    for index, table in enumerate(manifest["tables"]):
        if not isinstance(table, dict):
            raise PacketProtocolError(f"manifest.tables[{index}] must be an object")
        _require_fields(table, TABLE_REQUIRED_FIELDS, f"manifest.tables[{index}]")
        name = _required_string(table, "name", f"manifest.tables[{index}]")
        if name in seen_names:
            raise PacketProtocolError(f"duplicate table name in manifest: {name}")
        seen_names.add(name)
        path = _table_path(packet_dir, table["path"], policy)
        path_text = str(table["path"])
        if path_text in seen_paths:
            raise PacketProtocolError(f"duplicate table path in manifest: {path_text}")
        seen_paths.add(path_text)
        if not path.is_file():
            raise PacketProtocolError(f"listed table file is missing: {table['path']}")
        columns = _validate_column_contract(table["columns"], name, policy)
        primary_key = _validate_primary_key(table["primary_key"], name, columns)
        _validate_table_csv(path, name, columns, primary_key)
        table_columns[name] = set(columns)
    return table_columns


def _validate_column_contract(
    raw_columns: Any,
    table_name: str,
    policy: PacketPolicy,
) -> dict[str, dict[str, Any]]:
    if not isinstance(raw_columns, dict) or not raw_columns:
        raise PacketProtocolError(f"table {table_name} columns must be a non-empty object")
    columns: dict[str, dict[str, Any]] = {}
    for column_name, column_spec in raw_columns.items():
        if not isinstance(column_name, str) or not column_name:
            raise PacketProtocolError(f"table {table_name} column names must be non-empty strings")
        if not isinstance(column_spec, dict):
            raise PacketProtocolError(f"column spec for {table_name}.{column_name} must be an object")
        _require_fields(column_spec, COLUMN_REQUIRED_FIELDS, f"column spec {table_name}.{column_name}")
        dtype = column_spec["dtype"]
        if dtype not in policy.valid_dtypes:
            raise PacketProtocolError(f"column {table_name}.{column_name} has invalid dtype: {dtype}")
        if column_spec["unit"] is not None and not isinstance(column_spec["unit"], str):
            raise PacketProtocolError(f"column {table_name}.{column_name} unit must be null or a string")
        if not isinstance(column_spec["nullable"], bool):
            raise PacketProtocolError(f"column {table_name}.{column_name} nullable must be boolean")
        columns[column_name] = dict(column_spec)
    return columns


def _validate_primary_key(raw_primary_key: Any, table_name: str, columns: dict[str, Any]) -> tuple[str, ...]:
    if isinstance(raw_primary_key, str) or not isinstance(raw_primary_key, list):
        raise PacketProtocolError(f"table {table_name} primary_key must be a list")
    primary_key = tuple(raw_primary_key)
    if any(not isinstance(column, str) or not column for column in primary_key):
        raise PacketProtocolError(f"table {table_name} primary_key must contain only strings")
    if len(set(primary_key)) != len(primary_key):
        raise PacketProtocolError(f"table {table_name} primary_key contains duplicate columns")
    for column in primary_key:
        if column not in columns:
            raise PacketProtocolError(
                f"table {table_name} primary key references undeclared column: {column}"
            )
    return primary_key


def _validate_table_csv(
    path: Path,
    table_name: str,
    columns: dict[str, dict[str, Any]],
    primary_key: tuple[str, ...],
) -> None:
    with path.open(newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        if reader.fieldnames is None:
            raise PacketProtocolError(f"table CSV has no header row: {path}")
        header = list(reader.fieldnames)
        declared = set(columns)
        actual = set(header)
        undeclared = sorted(actual - declared)
        if undeclared:
            raise PacketProtocolError(
                f"table {table_name} has undeclared columns: {', '.join(undeclared)}"
            )
        missing = sorted(declared - actual)
        if missing:
            raise PacketProtocolError(
                f"table {table_name} is missing declared columns: {', '.join(missing)}"
            )
        seen_keys: set[tuple[str, ...]] = set()
        for row_index, row in enumerate(reader, start=2):
            for column_name, column_spec in columns.items():
                value = row.get(column_name, "")
                if _is_blank(value):
                    if not column_spec["nullable"]:
                        raise PacketProtocolError(
                            f"table {table_name} column {column_name} is blank but non-nullable"
                        )
                    continue
                _parse_typed_value(value, column_spec["dtype"], f"{table_name}.{column_name} row {row_index}")
            if primary_key:
                key = tuple(row[column] for column in primary_key)
                if key in seen_keys:
                    raise PacketProtocolError(f"table {table_name} has duplicate primary key values")
                seen_keys.add(key)


def _validate_plot_specs(
    packet_dir: Path,
    manifest: dict[str, Any],
    table_columns: dict[str, set[str]],
    policy: PacketPolicy,
) -> set[str]:
    spec_paths: set[str] = set()
    seen_ids: set[str] = set()
    for index, entry in enumerate(manifest["plot_specs"]):
        if not isinstance(entry, dict):
            raise PacketProtocolError(f"manifest.plot_specs[{index}] must be an object")
        _require_fields(entry, PLOT_SPEC_REQUIRED_FIELDS, f"manifest.plot_specs[{index}]")
        spec_path = _spec_path(packet_dir, entry["path"])
        if not spec_path.is_file():
            raise PacketProtocolError(f"listed plot spec file is missing: {entry['path']}")
        if str(entry["path"]) in spec_paths:
            raise PacketProtocolError(f"duplicate plot spec path in manifest: {entry['path']}")
        spec_paths.add(str(entry["path"]))
        spec = _load_json_object(spec_path, f"plot spec {entry['path']}")
        merged = dict(entry)
        merged.update(spec)
        _validate_single_plot_spec(merged, table_columns, policy)
        for key in ("id", "path", "kind", "table"):
            if key in spec and spec[key] != entry[key]:
                raise PacketProtocolError(f"plot spec {entry['path']} {key} does not match manifest")
        plot_id = merged["id"]
        if plot_id in seen_ids:
            raise PacketProtocolError(f"duplicate plot spec id: {plot_id}")
        seen_ids.add(plot_id)
    return spec_paths


def _validate_single_plot_spec(
    spec: dict[str, Any],
    table_columns: dict[str, set[str]],
    policy: PacketPolicy,
) -> None:
    _require_fields(spec, PLOT_SPEC_REQUIRED_FIELDS, f"plot spec {spec.get('id', '<unknown>')}")
    plot_id = _required_string(spec, "id", "plot spec")
    kind = _required_string(spec, "kind", f"plot spec {plot_id}")
    table_name = _required_string(spec, "table", f"plot spec {plot_id}")
    if kind not in policy.valid_plot_kinds:
        raise PacketProtocolError(f"plot spec {plot_id} has invalid kind: {kind}")
    if table_name not in table_columns:
        raise PacketProtocolError(f"plot spec {plot_id} references missing table: {table_name}")
    _reject_style_fields(spec, f"plot spec {plot_id}", policy)
    missing_columns = sorted(_collect_column_refs(spec) - table_columns[table_name])
    if missing_columns:
        raise PacketProtocolError(
            f"plot spec {plot_id} references missing column(s): {', '.join(missing_columns)}"
        )


def _collect_column_refs(spec: dict[str, Any]) -> set[str]:
    refs: set[str] = set()
    for key in COLUMN_REFERENCE_FIELDS:
        value = spec.get(key)
        if isinstance(value, str):
            refs.add(value)
    for key in MULTI_COLUMN_REFERENCE_FIELDS:
        value = spec.get(key)
        if isinstance(value, str):
            refs.add(value)
        elif isinstance(value, list):
            refs.update(item for item in value if isinstance(item, str))
    filters = spec.get("filters")
    if isinstance(filters, list):
        for item in filters:
            if isinstance(item, dict) and isinstance(item.get("column"), str):
                refs.add(item["column"])
    sort = spec.get("sort")
    if isinstance(sort, str):
        refs.add(sort)
    elif isinstance(sort, dict):
        for key in ("column", "by"):
            if isinstance(sort.get(key), str):
                refs.add(sort[key])
    return refs


def _reject_style_fields(value: Any, context: str, policy: PacketPolicy) -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            if key in policy.forbidden_style_keys:
                raise PacketProtocolError(f"{context} contains styling field: {key}")
            _reject_style_fields(nested, f"{context}.{key}", policy)
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            _reject_style_fields(nested, f"{context}[{index}]", policy)


def _validate_file_inventory(
    packet_dir: Path,
    *,
    table_paths: set[str],
    spec_paths: set[str],
    policy: PacketPolicy,
) -> None:
    expected = {MANIFEST_FILE_NAME, CHECKSUM_FILE_NAME, *table_paths, *spec_paths}
    for path in packet_dir.rglob("*"):
        rel = path.relative_to(packet_dir)
        rel_text = rel.as_posix()
        top_level = rel.parts[0]
        if top_level not in policy.allowed_top_level_entries:
            raise PacketProtocolError(f"packet contains unexpected file or directory: {rel_text}")
        if path.is_dir():
            if len(rel.parts) != 1 or top_level not in {"tables", "specs"}:
                raise PacketProtocolError(f"packet contains unexpected directory: {rel_text}")
            continue
        if rel_text not in expected:
            raise PacketProtocolError(f"packet contains unexpected file: {rel_text}")


def _validate_checksums(packet_dir: Path) -> None:
    checksums = read_checksums(packet_dir / CHECKSUM_FILE_NAME)
    files = {
        path.relative_to(packet_dir).as_posix()
        for path in packet_dir.rglob("*")
        if path.is_file() and path.name != CHECKSUM_FILE_NAME
    }
    missing = sorted(files - set(checksums))
    if missing:
        raise PacketProtocolError(f"missing checksum entry for: {', '.join(missing)}")
    extra = sorted(set(checksums) - files)
    if extra:
        raise PacketProtocolError(f"checksum references missing file: {', '.join(extra)}")
    for relative_path, expected_digest in checksums.items():
        actual_digest = file_sha256(resolve_packet_path(packet_dir, relative_path, "checksum path"))
        if actual_digest != expected_digest:
            raise PacketProtocolError(f"checksum mismatch for: {relative_path}")


def _validate_packet_size(
    packet_dir: Path,
    manifest: dict[str, Any],
    policy: PacketPolicy,
) -> None:
    actual = packet_size_bytes(packet_dir)
    if manifest["packet_size_bytes"] != actual:
        raise PacketProtocolError(
            f"manifest packet_size_bytes {manifest['packet_size_bytes']} does not match actual size {actual}"
        )
    if actual > policy.packet_size_cap_bytes:
        raise PacketProtocolError(
            f"packet size {actual} exceeds repo-local cap {policy.packet_size_cap_bytes}"
        )


def _table_path(packet_dir: Path, path_value: Any, policy: PacketPolicy) -> Path:
    path = resolve_packet_path(packet_dir, path_value, "table path")
    rel = path.relative_to(packet_dir.resolve())
    if rel.parent != Path("tables") or path.suffix != ".csv":
        raise PacketProtocolError(f"table path must match tables/*.csv: {path_value}")
    if policy.allowed_table_files and rel.name not in policy.allowed_table_files:
        raise PacketProtocolError(f"table file is not allowed for this repo: {rel.name}")
    return path


def _spec_path(packet_dir: Path, path_value: Any) -> Path:
    path = resolve_packet_path(packet_dir, path_value, "plot spec path")
    rel = path.relative_to(packet_dir.resolve())
    if rel.parent != Path("specs") or path.suffix != ".json":
        raise PacketProtocolError(f"plot spec path must match specs/*.json: {path_value}")
    return path


def _parse_typed_value(value: str, dtype: str, label: str) -> Any:
    try:
        if dtype == "integer":
            if not re.fullmatch(r"[+-]?\d+", value):
                raise ValueError(value)
            return int(value)
        if dtype == "float":
            parsed = float(value)
            if not math.isfinite(parsed):
                raise ValueError(value)
            return parsed
        if dtype == "boolean":
            if value.lower() not in {"true", "false"}:
                raise ValueError(value)
            return value.lower() == "true"
        if dtype == "datetime":
            return _parse_utc_datetime(value, label)
        if dtype == "string":
            return value
    except ValueError as exc:
        raise PacketProtocolError(f"{label} failed {dtype} parsing: {value}") from exc
    raise PacketProtocolError(f"{label} has unsupported dtype: {dtype}")


def _parse_utc_datetime(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise PacketProtocolError(f"{label} must be a non-empty datetime string")
    try:
        text = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise PacketProtocolError(f"{label} is not a valid datetime: {value}") from exc
    if parsed.tzinfo is None:
        raise PacketProtocolError(f"{label} must include UTC timezone information")
    if parsed.utcoffset() != UTC.utcoffset(None):
        raise PacketProtocolError(f"{label} must be UTC")
    return parsed


def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise PacketProtocolError(f"{label} must be valid JSON: {path}") from exc
    if not isinstance(payload, dict):
        raise PacketProtocolError(f"{label} must be a JSON object: {path}")
    return payload


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _require_fields(payload: dict[str, Any], required: frozenset[str], label: str) -> None:
    missing = sorted(required - set(payload))
    if missing:
        raise PacketProtocolError(f"{label} is missing required fields: {', '.join(missing)}")


def _required_string(payload: dict[str, Any], field_name: str, label: str) -> str:
    value = payload.get(field_name)
    if not isinstance(value, str) or not value:
        raise PacketProtocolError(f"{label}.{field_name} must be a non-empty string")
    return value


def _is_blank(value: str | None) -> bool:
    return value is None or value == ""


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")
