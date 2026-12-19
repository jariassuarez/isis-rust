# Usage Guide — `isis-rust`

## Building

```bash
cargo build --release --bins
# Binaries:
#   target/release/isisd
#   target/release/isisctl
```

---

## Required Privileges & Kernel Modules

Because `isisd` speaks Layer-2 IS-IS frames over `AF_PACKET` and programs Linux IP + MPLS routing tables via Netlink:
- `CAP_NET_RAW` — send/receive Layer-2 `AF_PACKET` IEEE 802.3 + LLC frames.
- `CAP_NET_ADMIN` — install/remove IP routes (`RTPROT_ISIS = 187`) and `AF_MPLS` LFIB entries.
- `CAP_SYS_ADMIN` — only required if passing `--netns` so `isisd` enters the namespace itself.
- **For Segment Routing MPLS:** the host kernel needs `mpls_router` and `mpls_iptunnel` loaded (`modprobe mpls_router mpls_iptunnel`), plus per-namespace sysctls:
  ```bash
  sysctl -w net.mpls.platform_labels=1048575
  sysctl -w net.mpls.conf.<iface>.input=1
  ```

---

## Running `isisd`

```bash
isisd \
  --config /path/to/isis.yaml \
  --control-socket /run/isis/sat-1.sock \
  --netns sat-1 \
  --log-format text
```

### CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-c, --config <PATH>` | *(required)* | Path to YAML or JSON config file. |
| `--control-socket <PATH>` | `/run/isisd.sock` | Unix domain socket path for `isisctl`. |
| `--netns <NAME_OR_PATH>` | *(none)* | Enter a named namespace (`/var/run/netns/<name>`) or explicit path (`/proc/<pid>/ns/net`) before starting Tokio. |
| `--log-format <text\|json>` | `text` | Structured log format (`RUST_LOG=debug` controls verbosity). |

---

## End-to-End 3-Node SR-MPLS Netns Example

```bash
# 1. Load MPLS kernel modules (once on host)
sudo modprobe mpls_router mpls_iptunnel

# 2. Create 3 namespaces: r1 -- r2 -- r3
for n in r1 r2 r3; do sudo ip netns add "$n"; done
sudo ip link add v12 type veth peer name v21
sudo ip link add v23 type veth peer name v32
sudo ip link set v12 netns r1
sudo ip link set v21 netns r2
sudo ip link set v23 netns r2
sudo ip link set v32 netns r3

# 3. Assign IPs and enable IP + MPLS forwarding
sudo ip -n r1 addr add 10.255.0.1/32 dev lo && sudo ip -n r1 link set lo up
sudo ip -n r1 addr add 10.0.12.1/30 dev v12 && sudo ip -n r1 link set v12 up
sudo ip -n r2 addr add 10.255.0.2/32 dev lo && sudo ip -n r2 link set lo up
sudo ip -n r2 addr add 10.0.12.2/30 dev v21 && sudo ip -n r2 link set v21 up
sudo ip -n r2 addr add 10.0.23.1/30 dev v23 && sudo ip -n r2 link set v23 up
sudo ip -n r3 addr add 10.255.0.3/32 dev lo && sudo ip -n r3 link set lo up
sudo ip -n r3 addr add 10.0.23.2/30 dev v32 && sudo ip -n r3 link set v32 up

for n in r1 r2 r3; do
  sudo ip netns exec "$n" sysctl -qw net.ipv4.ip_forward=1
  sudo ip netns exec "$n" sysctl -qw net.mpls.platform_labels=1048575
  sudo ip netns exec "$n" sysctl -qw net.mpls.conf.all.input=1
done

# 4. Start one isisd per namespace (with SRGB 16000..23999, indices 1, 2, 3)
sudo ./target/release/isisd --netns r1 --config r1.yaml --control-socket /tmp/isis-r1.sock &
sudo ./target/release/isisd --netns r2 --config r2.yaml --control-socket /tmp/isis-r2.sock &
sudo ./target/release/isisd --netns r3 --config r3.yaml --control-socket /tmp/isis-r3.sock &

# 5. Inspect adjacencies, IP routes (with MPLS push encap), and MPLS LFIB
./target/release/isisctl --socket /tmp/isis-r1.sock adjacencies --json
./target/release/isisctl --socket /tmp/isis-r1.sock routes --json
./target/release/isisctl --socket /tmp/isis-r2.sock labels --json
sudo ip -n r1 route show proto 187
sudo ip -n r2 -f mpls route show
```

---

## Control CLI (`isisctl`)

```bash
isisctl --socket /run/isis/r1.sock health --json
isisctl --socket /run/isis/r1.sock adjacencies --json
isisctl --socket /run/isis/r1.sock lsdb --json
isisctl --socket /run/isis/r1.sock routes --json
isisctl --socket /run/isis/r1.sock labels --json
isisctl --socket /run/isis/r1.sock snapshot --json
isisctl --socket /run/isis/r1.sock reload
```

## Live Configuration Reload

Edit the YAML/JSON config file on disk, then either:
- Run `isisctl --socket /run/isis/r1.sock reload`, or
- Send `SIGHUP` to `isisd` (`kill -HUP <pid>`).

`isisd` re-validates the file, updates metrics/SR parameters, re-originates its LSP, and applies incremental IP + MPLS LFIB diffs without dropping unchanged `Up` adjacencies.

## Graceful Shutdown

Sending `SIGTERM` or `SIGINT` withdraws all installed IP routes (`RTPROT_ISIS = 187`) and `AF_MPLS` LFIB entries, removes the control socket, and exits cleanly.
