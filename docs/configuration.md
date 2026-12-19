# Configuration Reference — `isis-rust`

`isisd` reads a declarative **YAML** (`.yaml` / `.yml`) or **JSON** (`.json`) configuration file. Unknown keys are rejected (`deny_unknown_fields`) so typos fail fast at startup or reload.

---

## Minimal Example (Level-2 IPv4)

```yaml
hostname: sat-1
net: 49.0001.1921.6800.1001.00
router_id: 10.255.0.1
interfaces:
  - name: lo
    passive: true
  - name: eth0
    metric: 10
```

## Full Dual-Stack + Segment Routing MPLS Example

```yaml
hostname: sat-1
net: 49.0001.1921.6800.1001.00
router_id: 10.255.0.1
level: level-2
ipv6: true
hello_interval: 2
hello_multiplier: 3
lsp_gen_interval_ms: 1000

spf_delay:
  init_delay_ms: 50
  short_delay_ms: 100
  long_delay_ms: 5000
  holddown_ms: 5000
  time_to_learn_ms: 500

segment_routing:
  enabled: true
  srgb_base: 16000
  srgb_range: 8000
  node_msd: 8
  node_prefix_sid_index: 1

interfaces:
  - name: lo
    passive: true
  - name: eth0
    metric: 10
  - name: eth1
    metric: 20
    hello_interval: 1
    hello_multiplier: 3
```

## JSON Example

```json
{
  "hostname": "sat-1",
  "net": "49.0001.1921.6800.1001.00",
  "router_id": "10.255.0.1",
  "segment_routing": {
    "enabled": true,
    "node_prefix_sid_index": 1
  },
  "interfaces": [
    { "name": "lo", "passive": true },
    { "name": "eth0", "metric": 10 }
  ]
}
```

---

## Top-Level Fields

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `hostname` | string | Yes | — | Router name advertised in Dynamic Hostname TLV (137). Non-empty. |
| `net` | ISO NET string | Yes | — | ISO Network Entity Title (`<area>.<system-id>.<nsel>`, e.g. `49.0001.1921.6800.1001.00`). |
| `router_id` | IPv4 string | Yes | — | 32-bit Router ID advertised in Router Capability TLV (242). Must not be `0.0.0.0`. |
| `level` | enum | No | `level-2` | Either `level-1` or `level-2`. |
| `ipv6` | bool | No | `false` | Enable IPv6 routing (RFC 5308, NLPID `0x8E`, TLV 232 / TLV 236). |
| `hello_interval` | `u16` (seconds) | No | `2` | Default P2P IIH interval. Must be `>= 1`. |
| `hello_multiplier` | `u16` | No | `3` | Holding timer multiplier (`hold_time = hello_interval * hello_multiplier`). Must be `>= 1`. |
| `lsp_gen_interval_ms` | `u64` | No | `1000` | Minimum LSP regeneration interval in milliseconds. |
| `spf_delay` | object | No | See below | IETF RFC 8405 SPF delay backoff timers. |
| `segment_routing` | object | No | Disabled | RFC 8667 Segment Routing MPLS configuration. |
| `interfaces` | list | Yes | — | Non-empty list of participating Linux interfaces. Names must be unique. |

## `spf_delay` Fields (RFC 8405)

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `init_delay_ms` | `u64` | `50` | Delay before the first SPF run after a quiet period. |
| `short_delay_ms` | `u64` | `100` | Delay during transient bursts (`ShortWait`). |
| `long_delay_ms` | `u64` | `5000` | Delay during sustained instability (`LongWait`). |
| `holddown_ms` | `u64` | `5000` | Quiet period required before resetting to `Quiet`. |
| `time_to_learn_ms` | `u64` | `500` | Window before escalating from `ShortWait` to `LongWait`. |

## `segment_routing` Fields (RFC 8667 / RFC 8491)

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `false` | Enable IS-IS Segment Routing MPLS (TLV 242 SRGB, Prefix-SID, Adj-SID, LFIB). |
| `srgb_base` | `u32` | `16000` | SRGB starting MPLS label. Must be `>= 16`. |
| `srgb_range` | `u32` | `8000` | Number of labels in SRGB (default covers `16000..=23999`). Must be `>= 1`. |
| `node_msd` | `u8` | `8` | Base MPLS Imposition Maximum SID Depth advertised in TLV 242 Sub-TLV 23. |
| `node_prefix_sid_index` | `Option<u32>` | `null` | Node Prefix-SID index advertised on the passive loopback `/32`. Must be `< srgb_range`. |

## `interfaces[]` Fields

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `name` | string | Yes | — | Linux interface name (e.g. `lo`, `eth0`). Must be non-empty and unique. |
| `metric` | `u32` | No | `10` | Wide metric (`1..=16_777_214`) on non-passive interfaces. |
| `hello_interval` | `u16` (seconds) | No | Top-level `hello_interval` | Per-interface Hello interval override. |
| `hello_multiplier` | `u16` | No | Top-level `hello_multiplier` | Per-interface Hello multiplier override. |
| `passive` | bool | No | `false` | Advertise interface prefixes (and Node Prefix-SID on `/32`) without sending IIHs. |

---

## Understanding ISO `net` Format

An ISO NET is 8–20 hex bytes written in dot-separated groups:
```text
49.0001.1921.6800.1001.00
├──┴───┘├─────────────┘└┘
│ Area  │  System ID    │ N-Selector (00)
│(1-13B)│   (6 bytes)   │ (1 byte)
```
Every router in the same domain must have a **unique 6-byte System ID** (for example, encoding node index `0001`, `0002`, `0003` in the last bytes).
