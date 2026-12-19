# isis-rust

A **minimalist**, pure-Rust IS-IS (ISO/IEC 10589) and Segment Routing MPLS (RFC 8667) routing daemon (`isisd`) and control CLI (`isisctl`).

## Design Goals

- **Minimalist & focused:** Implements the core IS-IS control plane needed for modern wide-metric IPv4/IPv6 and Segment Routing MPLS networks (P2P 3-way handshake, L1/L2 LSP flooding, CSNP/PSNP sync, RFC 5305/5308 wide metrics, RFC 8405 SPF delay, and RFC 8667 SR-MPLS SRGB / Prefix-SID / Adjacency-SID) without legacy daemon bloat.
- **Sans-I/O protocol core:** `isis-core` is deterministic and I/O-free, enabling fast multi-router simulation tests without root privileges or raw sockets.
- **Pure-netns native:** Designed to run dozens or hundreds of isolated instances inside Linux network namespaces (`--netns`, per-instance `--control-socket`, live config reload) with a tiny memory footprint.
- **Direct Linux Netlink FIB & MPLS LFIB:** Programs kernel IPv4/IPv6 routes (`RTPROT_ISIS` = 187, with `LWTUNNEL_ENCAP_MPLS`) and MPLS label switching (`AF_MPLS` push/swap/pop) directly via `rtnetlink` with zero shell-outs.
- **Strict safety:** `#![forbid(unsafe_code)]`, zero-panic PDU/TLV codecs, pedantic Clippy, and `cargo-deny` quality gates.

## Documentation

- [Configuration Reference](docs/configuration.md) — full YAML/JSON schema, ISO NET format, SR-MPLS fields, defaults, and validation rules
- [Usage Guide](docs/usage.md) — privileges, MPLS sysctls, CLI flags, 3-node SR-MPLS `netns` walkthrough, live reload, and `isisctl`
- [RFC Compliance Matrix](docs/rfc-matrix.md) — implemented ISO/RFC specifications
- Examples: [`examples/minimal.yaml`](examples/minimal.yaml), [`examples/sr-mpls.yaml`](examples/sr-mpls.yaml)

## Quick Start

Create a minimal SR-MPLS config (`isis.yaml`):

```yaml
hostname: sat-1
net: 49.0001.1921.6800.1001.00
router_id: 10.255.0.1
segment_routing:
  enabled: true
  node_prefix_sid_index: 1
interfaces:
  - name: lo
    passive: true
  - name: eth0
    metric: 10
```

Build and run:

```bash
# Build release binaries
cargo build --release --bins

# Start isisd inside a network namespace
sudo ./target/release/isisd --netns sat-1 --config isis.yaml --control-socket /run/isis/sat-1.sock

# Inspect adjacencies, routes, and MPLS LFIB labels
./target/release/isisctl --socket /run/isis/sat-1.sock adjacencies --json
./target/release/isisctl --socket /run/isis/sat-1.sock labels --json

# Reload after editing isis.yaml
./target/release/isisctl --socket /run/isis/sat-1.sock reload
```

## Workspace Crates

| Crate | Role |
| :--- | :--- |
| `isis-wire` | Zero-panic IS-IS PDU, TLV, SR Sub-TLV codecs and ISO Fletcher-16 checksum |
| `isis-core` | Sans-I/O P2P adjacency FSM, LSDB, CSNP/PSNP sync, Dijkstra SPF, SR-MPLS LFIB |
| `isis-config` | Declarative YAML/JSON configuration schema and validator |
| `isis-net` | Linux `AF_PACKET` L2 LLC transport, `rtnetlink` IP & `AF_MPLS` FIB/LFIB adapter, interface discovery |
| `isis-rpc` | Unix-socket NDJSON control protocol for status queries and live reload |
| `isisd` | Async daemon binary wiring `isis-core`, `isis-net`, and `isis-rpc` |
| `isisctl` | CLI client (`health`, `adjacencies`, `lsdb`, `routes`, `labels`, `snapshot`, `reload`) |

## Development

```bash
make ci   # fmt-check, clippy -D warnings, nextest, llvm-cov >= 80%, cargo-deny, cargo doc
```

## License

Licensed under [GPL-3.0-only](LICENSE).
