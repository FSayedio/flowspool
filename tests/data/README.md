# Test data

These files are written by hand. They are not real traffic.

- Every address comes from the ranges reserved for documentation
  (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, RFC 5737).
- Every server name ends in `.example`, which is reserved (RFC 2606).

`snapshots_v1.jsonl` holds two snapshots in version 1 of the format described
in `SNAPSHOT-FORMAT.md`; the first is the example shown there.

Test captures are not stored here. `tests/pcapgen.py` writes them, packet by
packet, while the tests run.
