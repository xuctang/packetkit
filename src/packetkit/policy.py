"""Repo-provided policy for shared plot packet validation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


VALID_DTYPES = frozenset({"integer", "float", "string", "boolean", "datetime"})
VALID_PLOT_KINDS = frozenset(
    {
        "line",
        "scatter",
        "bar",
        "stacked_bar",
        "histogram",
        "heatmap",
        "gantt",
        "map",
        "table",
    }
)
FORBIDDEN_STYLE_KEYS = frozenset(
    {
        "title",
        "label",
        "labels",
        "x_label",
        "y_label",
        "xlabel",
        "ylabel",
        "grid",
        "color",
        "colors",
        "font",
        "fonts",
        "figure_size",
        "figsize",
        "dpi",
        "format",
        "export",
        "export_format",
        "line_style",
        "line_styles",
        "linestyle",
        "legend_label",
        "legend_labels",
        "marker_style",
        "marker",
    }
)
FORBIDDEN_PATH_PARTS = frozenset(
    {
        ".git",
        "__pycache__",
        "cache",
        "checkpoints",
        "datasets",
        "outputs",
        "raw",
        "research_cases",
        "run_cases",
    }
)
FORBIDDEN_SUFFIXES = frozenset(
    {
        ".ckpt",
        ".joblib",
        ".jsonl",
        ".log",
        ".npz",
        ".parquet",
        ".pkl",
        ".pickle",
        ".pt",
        ".pth",
    }
)
ALLOWED_TOP_LEVEL_ENTRIES = frozenset({"checksums.sha256", "manifest.json", "specs", "tables"})


@dataclass(frozen=True)
class PacketPolicy:
    """Repo-local validation policy for the shared packet protocol.

    Empty allowlists mean "no repo-specific restriction" for that dimension.
    Packet shape, checksums, dtype parsing, path safety, and plot-spec column
    references are always enforced.
    """

    repo_name: str
    packet_size_cap_bytes: int
    allowed_table_files: frozenset[str] = field(default_factory=frozenset)
    valid_dtypes: frozenset[str] = VALID_DTYPES
    valid_plot_kinds: frozenset[str] = VALID_PLOT_KINDS
    forbidden_style_keys: frozenset[str] = FORBIDDEN_STYLE_KEYS
    forbidden_path_parts: frozenset[str] = FORBIDDEN_PATH_PARTS
    forbidden_suffixes: frozenset[str] = FORBIDDEN_SUFFIXES
    allowed_top_level_entries: frozenset[str] = ALLOWED_TOP_LEVEL_ENTRIES

    def __post_init__(self) -> None:
        if not isinstance(self.repo_name, str) or not self.repo_name:
            raise ValueError("repo_name is required")
        if not isinstance(self.packet_size_cap_bytes, int) or self.packet_size_cap_bytes < 0:
            raise ValueError("packet_size_cap_bytes must be a non-negative integer")
        for field_name in (
            "allowed_table_files",
            "valid_dtypes",
            "valid_plot_kinds",
            "forbidden_style_keys",
            "forbidden_path_parts",
            "forbidden_suffixes",
            "allowed_top_level_entries",
        ):
            values = getattr(self, field_name)
            if isinstance(values, str) or not isinstance(values, frozenset):
                raise ValueError(f"{field_name} must be a frozenset of strings")
            if any(not isinstance(value, str) or not value for value in values):
                raise ValueError(f"{field_name} must contain only non-empty strings")


def load_policy(path: str | Path) -> PacketPolicy:
    """Load a policy JSON file."""

    policy_path = Path(path)
    try:
        payload = json.loads(
            policy_path.read_text(encoding="utf-8"),
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"policy must be valid JSON: {policy_path}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"policy must be a JSON object: {policy_path}")
    return policy_from_mapping(payload)


def policy_from_mapping(payload: dict[str, Any]) -> PacketPolicy:
    """Build a policy from a mapping loaded from a repo-owned config file."""

    allowed = {
        "repo_name",
        "packet_size_cap_bytes",
        "allowed_table_files",
        "valid_dtypes",
        "valid_plot_kinds",
        "forbidden_style_keys",
        "forbidden_path_parts",
        "forbidden_suffixes",
        "allowed_top_level_entries",
    }
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise ValueError(f"policy has unsupported fields: {unknown}")
    return PacketPolicy(
        repo_name=_required_string(payload, "repo_name"),
        packet_size_cap_bytes=_required_int(payload, "packet_size_cap_bytes"),
        allowed_table_files=frozenset(_string_list(payload.get("allowed_table_files", []))),
        valid_dtypes=frozenset(_string_list(payload.get("valid_dtypes", sorted(VALID_DTYPES)))),
        valid_plot_kinds=frozenset(
            _string_list(payload.get("valid_plot_kinds", sorted(VALID_PLOT_KINDS)))
        ),
        forbidden_style_keys=frozenset(
            _string_list(payload.get("forbidden_style_keys", sorted(FORBIDDEN_STYLE_KEYS)))
        ),
        forbidden_path_parts=frozenset(
            _string_list(payload.get("forbidden_path_parts", sorted(FORBIDDEN_PATH_PARTS)))
        ),
        forbidden_suffixes=frozenset(
            _string_list(payload.get("forbidden_suffixes", sorted(FORBIDDEN_SUFFIXES)))
        ),
        allowed_top_level_entries=frozenset(
            _string_list(payload.get("allowed_top_level_entries", sorted(ALLOWED_TOP_LEVEL_ENTRIES)))
        ),
    )


def _required_string(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"policy.{key} must be a non-empty string")
    return value


def _required_int(payload: dict[str, Any], key: str) -> int:
    value = payload.get(key)
    if not isinstance(value, int) or value < 0:
        raise ValueError(f"policy.{key} must be a non-negative integer")
    return value


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str) or not isinstance(value, list):
        raise ValueError("policy list fields must be lists of strings")
    if any(not isinstance(item, str) or not item for item in value):
        raise ValueError("policy list fields must contain only non-empty strings")
    return value


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")
