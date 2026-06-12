# packetkit

Shared validation and finalization for lightweight research result packets.

This package owns only generic packet mechanics:

- manifest shape validation
- packet path safety
- table CSV contract validation
- plot-spec column reference validation
- checksum generation and verification
- packet size checks
- lightweight packet file safety

Consuming repositories still own raw artifact parsing, table schemas, extraction
configuration, research-case integration, and rendering.

## Public API

```python
from packetkit import PacketPolicy, finalize_packet, validate_packet

policy = PacketPolicy(
    repo_name="ExampleRepo",
    packet_size_cap_bytes=25 * 1024 * 1024,
    allowed_table_files=frozenset({"metrics.csv"}),
)

manifest = validate_packet("plot_packets/study/packet", policy)
finalize_packet("plot_packets/study/packet", manifest, policy)
```

## CLI

```bash
packetkit validate --packet-dir plot_packets/study/packet --policy configs/plot_packets/policy.json
packetkit finalize --packet-dir plot_packets/study/packet --manifest manifest.json --policy configs/plot_packets/policy.json
```

The policy file is repo-owned. It must not contain raw run paths, secrets, or
source artifact payloads.

## License

MIT.
