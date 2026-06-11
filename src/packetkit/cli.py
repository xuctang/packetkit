"""CLI for shared plot packet validation and finalization."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from packetkit.errors import PacketProtocolError
from packetkit.policy import load_policy
from packetkit.validation import finalize_packet, validate_packet


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
        if args.command == "validate":
            manifest = validate_packet(args.packet_dir, policy)
            _print_json(
                {
                    "status": "valid",
                    "repo": manifest["repo"],
                    "study_id": manifest["study_id"],
                    "packet_id": manifest["packet_id"],
                }
            )
            return 0
        if args.command == "finalize":
            manifest = _load_manifest(args.manifest)
            finalized = finalize_packet(args.packet_dir, manifest, policy)
            _print_json(
                {
                    "status": "finalized",
                    "repo": finalized["repo"],
                    "study_id": finalized["study_id"],
                    "packet_id": finalized["packet_id"],
                    "packet_size_bytes": finalized["packet_size_bytes"],
                }
            )
            return 0
        parser.error("missing command")
    except (OSError, PacketProtocolError, ValueError) as exc:
        print(f"packetkit: error: {exc}", file=sys.stderr)
        return 2
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="packetkit")
    subparsers = parser.add_subparsers(dest="command")

    validate = subparsers.add_parser("validate", help="validate a plot packet")
    validate.add_argument("--packet-dir", required=True)
    validate.add_argument("--policy", required=True)

    finalize = subparsers.add_parser("finalize", help="write checksums and validate a packet")
    finalize.add_argument("--packet-dir", required=True)
    finalize.add_argument("--manifest", required=True)
    finalize.add_argument("--policy", required=True)

    return parser


def _load_manifest(path: str | Path) -> dict[str, object]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("manifest must be a JSON object")
    return payload


def _print_json(payload: dict[str, object]) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))
