# isis-rust

A **minimalist**, pure-Rust IS-IS (ISO/IEC 10589) and Segment Routing MPLS (RFC 8667) routing daemon (`isisd`) and control CLI (`isisctl`).

## Design Goals

- **Minimalist & focused:** Implements the core IS-IS control plane needed for modern wide-metric IPv4/IPv6 and Segment Routing MPLS networks (P2P 3-way handshake, LAN DIS, L1/L2 LSP flooding, CSNP/PSNP sync, RFC 5305/5308/5120 wide metrics & multi-topology, RFC 8405 SPF delay, and RFC 8667 SR-MPLS SRGB / Prefix-SID / Adjacency-SID) without legacy daemon bloat.
- **Sans-I/O protocol core:** `isis-core` is deterministic and I/O-free, enabling fast multi-router simulation tests without root privileges or raw sockets.
- **Pure-netns native:** Designed to run dozens or hundreds of isolated instances inside Linux network namespaces (`--netns`, per-instance `--control-socket`, live config reload) with a tiny memory footprint.
- **Direct Linux Netlink FIB & MPLS LFIB:** Programs kernel IPv4/IPv6 routes (`RTPROT_ISIS` = 187) and MPLS label switching (`AF_MPLS` push/swap/pop) directly via `rtnetlink` with zero shell-outs.
- **Strict safety:** `#![forbid(unsafe_code)]`, zero-panic PDU/TLV codecs, pedantic Clippy, and `cargo-deny` quality gates.

## Workspace Crates

| Crate | Role |
| :--- | :--- |
| `isis-wire` | Zero-panic IS-IS PDU, TLV, SR Sub-TLV codecs and ISO Fletcher-16 checksum |
| `isis-core` | Sans-I/O P2P/LAN adjacency FSMs, LSDB, CSNP/PSNP sync, Dijkstra SPF, SR-MPLS LFIB |
| `isis-config` | Declarative YAML/JSON configuration schema, validation, and live reload diffing |
| `isis-net` | Linux `AF_PACKET` L2 LLC transport, `rtnetlink` IP & `AF_MPLS` FIB/LFIB adapter, link watcher |
| `isis-rpc` | Unix-socket NDJSON control protocol for status queries and live reload |
| `isisd` | Async daemon binary wiring `isis-core`, `isis-net`, and `isis-rpc` |
| `isisctl` | CLI client (`adjacencies`, `lsdb`, `routes`, `labels`, `reload`, `health`) |

## Quick Start

```bash
# Run full quality gates
make ci

# Start a daemon in a network namespace
isisd --config /path/to/isis.yaml --control-socket /run/isis/sat-1.sock

# Inspect state
isisctl --socket /run/isis/sat-1.sock adjacencies --json
isisctl --socket /run/isis/sat-1.sock labels
```

## License

Licensed under [GPL-3.0-only](LICENSE).
