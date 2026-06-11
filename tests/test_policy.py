from __future__ import annotations

import json

import pytest

from packetkit.policy import load_policy


def test_load_policy_rejects_unknown_fields(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(
        json.dumps(
            {
                "repo_name": "Repo",
                "packet_size_cap_bytes": 1,
                "unexpected": True,
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="unsupported fields"):
        load_policy(path)


def test_load_policy_accepts_minimal_policy(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(
        json.dumps({"repo_name": "Repo", "packet_size_cap_bytes": 1}),
        encoding="utf-8",
    )

    policy = load_policy(path)

    assert policy.repo_name == "Repo"
    assert policy.packet_size_cap_bytes == 1
