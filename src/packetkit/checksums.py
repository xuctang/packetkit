"""Checksum helpers for plot packets."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from packetkit.errors import PacketProtocolError


CHECKSUM_FILE_NAME = "checksums.sha256"
CHECKSUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def packet_files_for_checksum(packet_dir: Path) -> list[Path]:
    return sorted(
        path
        for path in packet_dir.rglob("*")
        if path.is_file() and path.name != CHECKSUM_FILE_NAME
    )


def write_checksums(packet_dir: Path) -> Path:
    checksum_path = packet_dir / CHECKSUM_FILE_NAME
    rows = []
    for path in packet_files_for_checksum(packet_dir):
        rows.append((path.relative_to(packet_dir).as_posix(), file_sha256(path)))
    with checksum_path.open("w", encoding="utf-8") as file:
        for relative_path, digest in rows:
            file.write(f"{digest}  {relative_path}\n")
    return checksum_path


def read_checksums(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise PacketProtocolError("missing checksums.sha256")
    checksums: dict[str, str] = {}
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = CHECKSUM_LINE_RE.match(line)
        if match is None:
            raise PacketProtocolError(f"invalid checksum line {line_number}: {raw_line}")
        digest, relative_path = match.groups()
        if relative_path in checksums:
            raise PacketProtocolError(f"duplicate checksum entry: {relative_path}")
        checksums[relative_path] = digest
    return checksums
