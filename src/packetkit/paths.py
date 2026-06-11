"""Path and file safety helpers for plot packets."""

from __future__ import annotations

from pathlib import Path

from packetkit.errors import PacketProtocolError
from packetkit.policy import PacketPolicy


def packet_size_bytes(packet_dir: Path) -> int:
    return sum(path.stat().st_size for path in packet_dir.rglob("*") if path.is_file())


def resolve_packet_path(packet_dir: Path, relative_path: object, label: str) -> Path:
    if not isinstance(relative_path, str) or not relative_path:
        raise PacketProtocolError(f"{label} must be a non-empty relative path")
    rel = Path(relative_path)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise PacketProtocolError(f"{label} must be a clean relative path: {relative_path}")
    resolved = (packet_dir / rel).resolve()
    try:
        resolved.relative_to(packet_dir.resolve())
    except ValueError as exc:
        raise PacketProtocolError(f"{label} must stay inside packet directory: {relative_path}") from exc
    return resolved


def assert_lightweight_packet(packet_dir: str | Path, policy: PacketPolicy) -> None:
    """Reject symlinks, forbidden path parts, and forbidden heavy file suffixes."""

    root = Path(packet_dir)
    if not root.is_dir():
        raise PacketProtocolError(f"packet directory not found: {root}")
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        rel_text = rel.as_posix()
        if path.is_symlink():
            raise PacketProtocolError(f"packet contains symlink: {rel_text}")
        if any(part in policy.forbidden_path_parts for part in rel.parts):
            raise PacketProtocolError(f"packet contains excluded path component: {rel_text}")
        if path.is_file() and path.suffix in policy.forbidden_suffixes:
            raise PacketProtocolError(f"packet contains excluded file type: {rel_text}")
