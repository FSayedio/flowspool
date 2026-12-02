# Flow snapshot format, version 1

This is the contract between a program that tracks live network flows (an
*engine*, such as flowspool) and a program that shows them (a *viewer*). Any
engine that writes this format can be used with any viewer that reads it.

Status: draft for review. Nothing here is final until version 1 is released.

## Lines

- A stream is UTF-8 text with one JSON object per line, ending in `\n`
  ([JSON Lines](https://jsonlines.org/)).
- Each line is one complete snapshot. A viewer never has to join lines, and can
  start reading at any line.
- Engines write one snapshot per interval, normally every 10 seconds.
- Lines can be long (one entry per flow). Viewers should accept lines of at
  least 16 MiB.

## A snapshot

Shown on several lines for reading; on the wire it is one line.

```json
{
  "format": "flowsnap",
  "version": 1,
  "time": 1767225610.0,
  "interval": 10.0,
  "source": {
    "engine": "flowspool",
    "engine_version": "0.1.0",
    "labeler": "nDPI 6.0.0",
    "interface": "eth0",
    "bytes": "frame"
  },
  "stats": {"flows": 2, "packets": 61, "dropped": 0},
  "flows": [
    {
      "id": "1",
      "start": 1767225600.2,
      "age": 9.8,
      "transport": "tcp",
      "client": {"ip": "192.0.2.10", "port": 51001},
      "server": {"ip": "198.51.100.20", "port": 443},
      "app": "TLS",
      "domain": "www.example",
      "bytes_up": 3000,
      "bytes_down": 40000,
      "ended": false
    },
    {
      "id": "2",
      "start": 1767225603.5,
      "age": 6.5,
      "transport": "udp",
      "client": {"ip": "192.0.2.10", "port": 51000},
      "server": {"ip": "192.0.2.1", "port": 53},
      "app": "DNS",
      "domain": "www.example",
      "bytes_up": 80,
      "bytes_down": 200,
      "ended": true
    }
  ]
}
```

### Top-level fields

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `format` | string | yes | Always `"flowsnap"`. |
| `version` | integer | yes | Format version. This document describes `1`. |
| `time` | number | yes | End of the interval, Unix time in seconds (fractions allowed). |
| `interval` | number | yes | Length of the interval in seconds. |
| `source` | object | yes | What produced the snapshot (below). |
| `flows` | array | yes | One object per flow (below). May be empty. |
| `stats` | object | no | Counters for the interval (below). |

### `source`

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `engine` | string | yes | Name of the producing program, such as `"flowspool"` or `"zeek-flowsnap"`. |
| `engine_version` | string | yes | Its version. |
| `labeler` | string | yes | What assigned the `app` labels, with its version, such as `"nDPI 6.0.0"`. Labels from different labelers or versions are not directly comparable. |
| `bytes` | string | yes | What the byte counts measure: `"frame"` (whole captured frames, link-layer header included), `"ip"` (IP packets, headers included) or `"payload"` (transport payload only). |
| `interface` | string | no | The capture interface, when there is one. |

### `stats`

All optional, all integers, all for this interval only.

| Field | Meaning |
| --- | --- |
| `flows` | Number of entries in `flows`. |
| `packets` | Packets the engine processed. |
| `dropped` | Packets the capture dropped before the engine saw them. Non-zero means counts in this snapshot are too low. |
| `untracked` | Packets not counted because the engine's flow table was full. |

### A flow

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `id` | string | yes | Identifies the flow across snapshots from the same engine run. |
| `start` | number | yes | Time of the flow's first packet, Unix seconds. |
| `age` | number | yes | `time - start` of the snapshot, in seconds. |
| `transport` | string | yes | `"tcp"`, `"udp"`, `"icmp"`, `"icmpv6"`, or `"ip:N"` for another IP protocol number N. |
| `client` | object | yes | `{"ip": string, "port": integer}`: the side that started the flow. |
| `server` | object | yes | `{"ip": string, "port": integer}`: the side it contacted. |
| `app` | string | yes | Application label, such as `"TLS.YouTube"` (carrying protocol, then application). Empty string when not known. |
| `domain` | string | yes | Server name from DNS, TLS, QUIC or HTTP. Empty string when not known. |
| `bytes_up` | integer | yes | Bytes sent by the client since `start`. |
| `bytes_down` | integer | yes | Bytes sent by the server since `start`. |
| `ended` | boolean | yes | `true` if the flow ended during this interval. |
| `packets_up` | integer | no | Packets sent by the client since `start`. |
| `packets_down` | integer | no | Packets sent by the server since `start`. |
| `last` | number | no | Time of the flow's latest packet, Unix seconds. |
| `client_guessed` | boolean | no | `true` if the engine could not see who started the flow and chose the client by other means (see below). |

Rules:

- Addresses are written in their normal text form (`192.0.2.10`,
  `2001:db8::10`). Ports are `0` for transports without ports.
- A snapshot lists every flow the engine is tracking at `time`, plus every flow
  that ended during the interval. An ended flow appears in exactly one snapshot,
  with `ended: true`, and then disappears.
- Byte and packet counts are totals since the flow started, never reset. A
  viewer that wants per-interval figures subtracts the previous snapshot's
  counts for the same `id`.
- Total bytes are `bytes_up + bytes_down`; the format does not repeat them.
- Flows are in no particular order.
- **Client and server.** When the engine sees a TCP flow begin (a SYN without
  ACK, or the SYN-ACK answering it), the side that sent the SYN is the client.
  Otherwise the side that sent the first packet seen is the client, unless only
  the other side uses a well-known port (1 to 1023), in which case that other
  side is the server. The engine sets `client_guessed: true` for TCP flows whose
  beginning it did not see, and for any flow where the port rule overrode the
  first sender.

## Versions and compatibility

- Viewers must ignore fields they do not know.
- Adding an optional field does not change `version`.
- Removing a field, making an optional field required, or changing what a field
  means increases `version`.
- A viewer that meets a `format` other than `"flowsnap"`, or a `version` higher
  than it supports, should say so plainly and stop, rather than guess.

## Getting snapshots to a viewer

The format does not depend on how lines are carried. A viewer should accept any
of:

1. **A UNIX socket** (stream). The viewer connects and reads lines. This is how
   flowspool delivers snapshots: its socket sends the latest snapshot as soon
   as a viewer connects, then each new one, to any number of viewers.
2. **Standard input**, for example `flowspool watch | viewer -`.
3. **A file** that the engine appends to, read from the end like `tail -f`.

A viewer that also reads keys from the terminal waits on both at once with
`select()` or `poll()`: the snapshot source (socket, file or pipe) and the
terminal. When snapshots arrive on standard input, the viewer reads keys from
`/dev/tty` instead.

## Producing the format from other tools

These sketches check that the format is not tied to nDPI.

### Zeek

Zeek writes `conn.log` only when a connection ends, but a script can poll live
connections, as Zeek's own `ConnPolling` framework does
([polling.zeek](https://github.com/zeek/zeek/blob/master/scripts/base/protocols/conn/polling.zeek)).
An adapter script would:

- keep a set of connection ids, adding on `new_connection` and removing on
  `connection_state_remove` (and writing the removed connection with
  `ended: true` in the next snapshot);
- every 10 seconds (`schedule 10sec`), call `lookup_connection` for each id and
  write one line with `start = c$start_time`, `bytes_up = c$orig$num_bytes_ip`,
  `bytes_down = c$resp$num_bytes_ip` (so `source.bytes` is `"ip"`),
  `app` from `c$service`, and `domain` from `c$ssl$server_name`,
  `c$quic$server_name`, the HTTP host or the DNS query;
- set `source.labeler` to `"Zeek <version>"`.

Zeek is not packaged in Debian 13.

### Suricata

Suricata's eve `flow` records are written only when a flow ends; there is no
option to write them at intervals
([eve-json-format](https://github.com/OISF/suricata/blob/main/doc/userguide/output/eve/eve-json-format.rst),
[Redmine #2301](https://redmine.openinfosecfoundation.org/issues/2301)).
An adapter reading eve output could therefore only fill in ended flows:
`start` from `flow.start`, `bytes_up`/`bytes_down` from `flow.bytes_toserver`
and `flow.bytes_toclient`, `app` from `app_proto`, and `domain` by joining
`dns`, `tls.sni`, `http.hostname` or `quic.sni` records on `flow_id`. Snapshots
of active flows would need a Suricata plugin.
