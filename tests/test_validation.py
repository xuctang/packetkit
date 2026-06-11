from __future__ import annotations

import json
from pathlib import Path

import pytest

from packetkit import PacketPolicy, PacketProtocolError, finalize_packet, validate_packet
from packetkit.checksums import write_checksums


def test_valid_packet_passes(tmp_path: Path) -> None:
    packet = _write_valid_packet(tmp_path)

    manifest = validate_packet(packet, _policy())

    assert manifest["artifact_type"] == "plot_packet"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda packet: (packet / "manifest.json").unlink(), "missing manifest"),
        (
            lambda packet: (packet / "tables" / "metrics.csv").write_text(
                "run_id,iteration,score,extra\nrun-1,1,0.1,x\n",
                encoding="utf-8",
            ),
            "undeclared columns",
        ),
        (
            lambda packet: (packet / "tables" / "metrics.csv").write_text(
                "run_id,iteration,score\nrun-1,one,0.1\n",
                encoding="utf-8",
            ),
            "failed integer parsing",
        ),
        (
            lambda packet: (packet / "tables" / "metrics.csv").write_text(
                "run_id,iteration,score\n,1,0.1\n",
                encoding="utf-8",
            ),
            "blank but non-nullable",
        ),
        (
            lambda packet: (packet / "tables" / "metrics.csv").write_text(
                "run_id,iteration,score\nrun-1,1,0.1\nrun-1,1,0.2\n",
                encoding="utf-8",
            ),
            "duplicate primary key",
        ),
        (
            lambda packet: _write_json(
                packet / "specs" / "score.json",
                {
                    "id": "score",
                    "kind": "line",
                    "path": "specs/score.json",
                    "table": "metrics",
                    "x": "iteration",
                    "y": "missing",
                },
            ),
            "references missing column",
        ),
        (
            lambda packet: _mutate_manifest(
                packet,
                {"created_at_utc": "2026-05-28T00:00:00"},
            ),
            "UTC timezone",
        ),
        (
            lambda packet: _mutate_manifest(
                packet,
                {"created_at_utc": "2026-05-28T00:00:00-08:00"},
            ),
            "must be UTC",
        ),
        (
            lambda packet: _mutate_manifest(packet, {"tables": []}),
            "tables must not be empty",
        ),
        (
            lambda packet: _mutate_manifest(packet, {"plot_specs": []}),
            "plot_specs must not be empty",
        ),
        (
            lambda packet: _mutate_first_table(packet, {"primary_key": ["run_id", "run_id"]}),
            "primary_key contains duplicate columns",
        ),
        (
            lambda packet: _duplicate_first_table(packet),
            "duplicate table path",
        ),
        (
            lambda packet: _duplicate_first_plot_spec(packet),
            "duplicate plot spec path",
        ),
        (
            lambda packet: _write_json(
                packet / "specs" / "score.json",
                {
                    "id": "score",
                    "kind": "line",
                    "path": "specs/mismatch.json",
                    "table": "metrics",
                    "x": "iteration",
                    "y": "score",
                },
            ),
            "path does not match manifest",
        ),
        (
            lambda packet: _write_json(
                packet / "specs" / "score.json",
                {
                    "id": "score",
                    "kind": "line",
                    "path": "specs/score.json",
                    "sort_by": "missing",
                    "table": "metrics",
                    "x": "iteration",
                    "y": "score",
                },
            ),
            "references missing column",
        ),
        (
            lambda packet: _write_json(
                packet / "specs" / "score.json",
                {
                    "group_by": ["missing_group"],
                    "id": "score",
                    "kind": "line",
                    "path": "specs/score.json",
                    "table": "metrics",
                    "time_start": "iteration",
                    "time_end": "missing_end",
                    "x": "iteration",
                    "y": "score",
                },
            ),
            "references missing column",
        ),
        (
            lambda packet: _add_boolean_column(packet, "1"),
            "failed boolean parsing",
        ),
    ],
)
def test_rejects_contract_violations(tmp_path: Path, mutate, message: str) -> None:
    packet = _write_valid_packet(tmp_path)
    mutate(packet)
    if (packet / "manifest.json").exists():
        _write_manifest(packet, _read_manifest(packet))
        write_checksums(packet)

    with pytest.raises(PacketProtocolError, match=message):
        validate_packet(packet, _policy())


def test_rejects_checksum_mismatch(tmp_path: Path) -> None:
    packet = _write_valid_packet(tmp_path)
    (packet / "tables" / "metrics.csv").write_text(
        "run_id,iteration,score\nrun-1,1,0.9\n",
        encoding="utf-8",
    )

    with pytest.raises(PacketProtocolError, match="checksum mismatch"):
        validate_packet(packet, _policy())


def test_rejects_non_standard_json_constants(tmp_path: Path) -> None:
    packet = _write_valid_packet(tmp_path)
    (packet / "manifest.json").write_text('{"artifact_type": NaN}\n', encoding="utf-8")

    with pytest.raises(PacketProtocolError, match="valid JSON"):
        validate_packet(packet, _policy())


def test_finalize_can_refresh_artifacts_without_validation(tmp_path: Path) -> None:
    packet = _write_valid_packet(tmp_path)
    manifest = _read_manifest(packet)
    (packet / "tables" / "metrics.csv").write_text(
        "run_id,iteration,score\nrun-1,bad,0.1\n",
        encoding="utf-8",
    )

    finalize_packet(packet, manifest, _policy(), validate=False)

    with pytest.raises(PacketProtocolError, match="failed integer parsing"):
        validate_packet(packet, _policy())


def test_rejects_unexpected_file(tmp_path: Path) -> None:
    packet = _write_valid_packet(tmp_path)
    (packet / "specs" / "extra.json").write_text("{}", encoding="utf-8")

    with pytest.raises(PacketProtocolError, match="unexpected file"):
        validate_packet(packet, _policy())


def test_rejects_forbidden_heavy_file(tmp_path: Path) -> None:
    packet = _write_valid_packet(tmp_path)
    (packet / "raw.pkl").write_bytes(b"raw")

    with pytest.raises(PacketProtocolError, match="excluded file type"):
        validate_packet(packet, _policy())


def test_rejects_oversized_packet(tmp_path: Path) -> None:
    packet = _write_valid_packet(tmp_path)

    with pytest.raises(PacketProtocolError, match="exceeds repo-local cap"):
        validate_packet(packet, PacketPolicy(repo_name="ExampleRepo", packet_size_cap_bytes=1))


def test_allows_non_style_key_containing_style_substring(tmp_path: Path) -> None:
    packet = _write_valid_packet(tmp_path)
    spec_path = packet / "specs" / "score.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    spec["baseline_column"] = "score"
    _write_json(spec_path, spec)
    _write_manifest(packet, _read_manifest(packet))

    validate_packet(packet, _policy())


def _write_valid_packet(tmp_path: Path) -> Path:
    packet = tmp_path / "packet"
    (packet / "tables").mkdir(parents=True)
    (packet / "specs").mkdir()
    (packet / "tables" / "metrics.csv").write_text(
        "run_id,iteration,score\nrun-1,1,0.1\n",
        encoding="utf-8",
    )
    spec = {
        "id": "score",
        "kind": "line",
        "path": "specs/score.json",
        "table": "metrics",
        "x": "iteration",
        "y": "score",
    }
    _write_json(packet / "specs" / "score.json", spec)
    manifest = {
        "artifact_type": "plot_packet",
        "repo": "ExampleRepo",
        "study_id": "study",
        "packet_id": "packet",
        "created_at_utc": "2026-05-28T00:00:00Z",
        "source": {
            "pc_run_dir": "/data/runs/example",
            "repo_commit": "a" * 40,
            "branch": "dev",
            "run_config": "configs/example.yaml",
            "extraction_command": "scripts/extract_plot_packet.py",
            "raw_artifacts": ["metrics.json"],
        },
        "tables": [
            {
                "name": "metrics",
                "path": "tables/metrics.csv",
                "primary_key": ["run_id", "iteration"],
                "columns": {
                    "run_id": {"dtype": "string", "unit": None, "nullable": False},
                    "iteration": {"dtype": "integer", "unit": None, "nullable": False},
                    "score": {"dtype": "float", "unit": "fraction", "nullable": False},
                },
            }
        ],
        "plot_specs": [spec],
        "packet_size_bytes": 0,
    }
    finalize_packet(packet, manifest, _policy())
    return packet


def _policy() -> PacketPolicy:
    return PacketPolicy(
        repo_name="ExampleRepo",
        packet_size_cap_bytes=25 * 1024 * 1024,
        allowed_table_files=frozenset({"metrics.csv"}),
    )


def _write_json(path: Path, payload: dict[str, object]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_manifest(packet: Path, payload: dict[str, object]) -> None:
    actual_size = -1
    working = dict(payload)
    for _ in range(10):
        _write_json(packet / "manifest.json", working)
        write_checksums(packet)
        new_size = sum(path.stat().st_size for path in packet.rglob("*") if path.is_file())
        if new_size == actual_size:
            return
        actual_size = new_size
        working["packet_size_bytes"] = new_size
    raise AssertionError("packet size did not stabilize")


def _read_manifest(packet: Path) -> dict[str, object]:
    return json.loads((packet / "manifest.json").read_text(encoding="utf-8"))


def _mutate_manifest(packet: Path, updates: dict[str, object]) -> None:
    manifest = _read_manifest(packet)
    manifest.update(updates)
    _write_manifest(packet, manifest)


def _mutate_first_table(packet: Path, updates: dict[str, object]) -> None:
    manifest = _read_manifest(packet)
    manifest["tables"][0].update(updates)
    _write_manifest(packet, manifest)


def _duplicate_first_table(packet: Path) -> None:
    manifest = _read_manifest(packet)
    duplicate = dict(manifest["tables"][0])
    duplicate["name"] = "metrics_copy"
    manifest["tables"].append(duplicate)
    _write_manifest(packet, manifest)


def _duplicate_first_plot_spec(packet: Path) -> None:
    manifest = _read_manifest(packet)
    manifest["plot_specs"].append(dict(manifest["plot_specs"][0]))
    _write_manifest(packet, manifest)


def _add_boolean_column(packet: Path, value: str) -> None:
    manifest = _read_manifest(packet)
    columns = manifest["tables"][0]["columns"]
    columns["enabled"] = {"dtype": "boolean", "unit": None, "nullable": False}
    (packet / "tables" / "metrics.csv").write_text(
        f"run_id,iteration,score,enabled\nrun-1,1,0.1,{value}\n",
        encoding="utf-8",
    )
    _write_manifest(packet, manifest)
