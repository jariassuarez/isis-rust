//! Deterministic multi-router IS-IS & Segment Routing MPLS simulation tests.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use isis_core::{
    AdjacencyState, EngineConfig, InterfaceConfig, IsisAction, IsisEngine, IsisEvent,
    MplsLabelAction, SegmentRoutingConfig, SpfDelayConfig,
};
use isis_wire::SystemId;

struct VirtualBus {
    routers: BTreeMap<String, IsisEngine>,
    links: BTreeMap<(String, String), (String, String)>,
    now_ms: u64,
}

impl VirtualBus {
    fn new() -> Self {
        Self {
            routers: BTreeMap::new(),
            links: BTreeMap::new(),
            now_ms: 0,
        }
    }

    fn add_router(&mut self, name: &str, cfg: EngineConfig) {
        self.routers.insert(name.to_string(), IsisEngine::new(cfg));
    }

    fn connect(&mut self, a: (&str, &str), b: (&str, &str)) {
        self.links.insert(
            (a.0.to_string(), a.1.to_string()),
            (b.0.to_string(), b.1.to_string()),
        );
        self.links.insert(
            (b.0.to_string(), b.1.to_string()),
            (a.0.to_string(), a.1.to_string()),
        );
    }

    fn step(&mut self, delta_ms: u64) {
        self.now_ms += delta_ms;
        let names: Vec<String> = self.routers.keys().cloned().collect();
        let mut queue = VecDeque::new();
        for name in names {
            queue.push_back((
                name,
                IsisEvent::Tick {
                    now_ms: self.now_ms,
                },
            ));
        }
        self.drain(queue);
    }

    fn set_link_state(&mut self, router: &str, iface: &str, up: bool) {
        let mut queue = VecDeque::new();
        queue.push_back((
            router.to_string(),
            IsisEvent::LinkStateChanged {
                iface: iface.to_string(),
                up,
                now_ms: self.now_ms,
            },
        ));
        if let Some((peer, peer_if)) = self.links.get(&(router.to_string(), iface.to_string())) {
            queue.push_back((
                peer.clone(),
                IsisEvent::LinkStateChanged {
                    iface: peer_if.clone(),
                    up,
                    now_ms: self.now_ms,
                },
            ));
        }
        self.drain(queue);
    }

    fn drain(&mut self, mut queue: VecDeque<(String, IsisEvent)>) {
        let mut guard = 0usize;
        while let Some((target, event)) = queue.pop_front() {
            guard += 1;
            assert!(
                guard < 10_000,
                "simulation event loop exceeded safety bound"
            );
            let Some(engine) = self.routers.get_mut(&target) else {
                continue;
            };
            let actions = engine.handle_event(event);
            for action in actions {
                if let IsisAction::SendPdu { iface, bytes, .. } = action
                    && let Some((peer, peer_if)) = self.links.get(&(target.clone(), iface))
                {
                    queue.push_back((
                        peer.clone(),
                        IsisEvent::PduReceived {
                            iface: peer_if.clone(),
                            src_mac: [0x02, 0, 0, 0, 0, 1],
                            bytes,
                            now_ms: self.now_ms,
                        },
                    ));
                }
            }
        }
    }
}

fn fast_spf() -> SpfDelayConfig {
    SpfDelayConfig {
        init_delay_ms: 50,
        short_delay_ms: 50,
        long_delay_ms: 100,
        holddown_ms: 200,
        time_to_learn_ms: 100,
    }
}

fn lo_iface(v4: Ipv4Addr, v6: Ipv6Addr) -> InterfaceConfig {
    InterfaceConfig {
        name: "lo".to_string(),
        if_index: 1,
        ipv4: Ipv4Net::new(v4, 32).ok(),
        ipv6_link_local: None,
        ipv6_prefixes: Ipv6Net::new(v6, 128).into_iter().collect(),
        metric: 0,
        hello_interval: 1,
        hello_multiplier: 3,
        passive: true,
        up: true,
    }
}

fn p2p_iface(
    name: &str,
    if_index: u32,
    v4: Ipv4Net,
    ll: Ipv6Addr,
    v6: Ipv6Net,
    metric: u32,
) -> InterfaceConfig {
    InterfaceConfig {
        name: name.to_string(),
        if_index,
        ipv4: Some(v4),
        ipv6_link_local: Some(ll),
        ipv6_prefixes: vec![v6],
        metric,
        hello_interval: 1,
        hello_multiplier: 3,
        passive: false,
        up: true,
    }
}

fn sr_cfg(node_idx: u32) -> SegmentRoutingConfig {
    SegmentRoutingConfig {
        enabled: true,
        srgb_base: 16000,
        srgb_range: 8000,
        node_msd: 8,
        node_prefix_sid_index: Some(node_idx),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn three_router_sr_mpls_chain_converges_and_programs_labels() {
    let mut bus = VirtualBus::new();

    let mk_sys = |n: u8| SystemId([0x19, 0x21, 0x68, 0x00, 0x10, n]);
    let lo4 = |n: u8| Ipv4Addr::new(10, 255, 0, n);
    let lo6 = |n: u16| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n);
    let mk4 = |a: u8, b: u8| Ipv4Net::new(Ipv4Addr::new(10, 0, a, b), 30).unwrap_or_default();
    let mk6 = |a: u16, b: u16| {
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, a, 0, 0, 0, 0, b), 64).unwrap_or_default()
    };
    let ll = |n: u16| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n);

    bus.add_router(
        "R1",
        EngineConfig {
            hostname: "sat-1".to_string(),
            router_id: lo4(1),
            area: vec![0x49, 0x00, 0x01],
            system_id: mk_sys(1),
            level2: true,
            ipv6_enabled: true,
            lsp_gen_interval_ms: 1000,
            spf_delay: fast_spf(),
            sr: sr_cfg(1),
            interfaces: vec![
                lo_iface(lo4(1), lo6(1)),
                p2p_iface("eth0", 2, mk4(12, 1), ll(1), mk6(12, 1), 10),
            ],
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            hostname: "sat-2".to_string(),
            router_id: lo4(2),
            area: vec![0x49, 0x00, 0x01],
            system_id: mk_sys(2),
            level2: true,
            ipv6_enabled: true,
            lsp_gen_interval_ms: 1000,
            spf_delay: fast_spf(),
            sr: sr_cfg(2),
            interfaces: vec![
                lo_iface(lo4(2), lo6(2)),
                p2p_iface("eth0", 2, mk4(12, 2), ll(2), mk6(12, 2), 10),
                p2p_iface("eth1", 3, mk4(23, 1), ll(2), mk6(23, 1), 10),
            ],
        },
    );
    bus.add_router(
        "R3",
        EngineConfig {
            hostname: "sat-3".to_string(),
            router_id: lo4(3),
            area: vec![0x49, 0x00, 0x01],
            system_id: mk_sys(3),
            level2: true,
            ipv6_enabled: true,
            lsp_gen_interval_ms: 1000,
            spf_delay: fast_spf(),
            sr: sr_cfg(3),
            interfaces: vec![
                lo_iface(lo4(3), lo6(3)),
                p2p_iface("eth0", 2, mk4(23, 2), ll(3), mk6(23, 2), 10),
            ],
        },
    );

    bus.connect(("R1", "eth0"), ("R2", "eth0"));
    bus.connect(("R2", "eth1"), ("R3", "eth0"));

    for _ in 0..30 {
        bus.step(100);
    }

    // All adjacencies Up.
    let snap1 = bus.routers["R1"].snapshot(bus.now_ms);
    assert_eq!(snap1.adjacencies.len(), 1);
    assert_eq!(snap1.adjacencies[0].state, AdjacencyState::Up);
    assert_eq!(snap1.lsdb.len(), 3);

    // R1 must reach R3's loopback IPv4 with MPLS PUSH label 16003 (SRGB 16000 + index 3).
    let r3_v4 = IpNet::V4(Ipv4Net::new(lo4(3), 32).unwrap_or_default());
    let r1_to_r3 = bus.routers["R1"]
        .routes()
        .iter()
        .find(|r| r.prefix == r3_v4);
    assert!(r1_to_r3.is_some());
    if let Some(r) = r1_to_r3 {
        assert_eq!(r.metric, 20);
        assert_eq!(r.mpls_push_label, Some(16003));
        assert_eq!(
            r.nexthops[0].gateway,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)))
        );
    }

    // R1 must also reach R3's IPv6 loopback via link-local fe80::2.
    let r3_v6 = IpNet::V6(Ipv6Net::new(lo6(3), 128).unwrap_or_default());
    assert!(
        bus.routers["R1"]
            .routes()
            .iter()
            .any(|r| r.prefix == r3_v6 && r.metric == 20)
    );

    // A packet arriving at the SID owner must terminate locally.
    for (name, label) in [("R1", 16001), ("R2", 16002), ("R3", 16003)] {
        assert!(bus.routers[name].labels().iter().any(|entry| {
            entry.in_label == label
                && entry.action == MplsLabelAction::Pop
                && entry.nexthop.interface == "lo"
                && entry.nexthop.gateway.is_none()
        }));
    }

    // R2 (transit) must program PHP Pop for incoming label 16003 -> R3!
    let r2_lbl = bus.routers["R2"]
        .labels()
        .iter()
        .find(|l| l.in_label == 16003);
    assert!(r2_lbl.is_some(), "R2 missing LFIB entry for label 16003");
    if let Some(l) = r2_lbl {
        assert_eq!(l.action, MplsLabelAction::Pop);
        assert_eq!(l.nexthop.interface, "eth1");
    }

    // R1 (ingress) also has Swap 16003 -> 16003 in its LFIB + dynamic Adj-SID >= 24000.
    assert!(
        bus.routers["R1"]
            .labels()
            .iter()
            .any(|l| l.in_label == 16003 && l.action == MplsLabelAction::Swap(16003))
    );
    assert!(
        bus.routers["R1"]
            .labels()
            .iter()
            .any(|l| l.in_label >= 24000 && l.action == MplsLabelAction::Pop)
    );

    // Live config reload updates metric without dropping adjacency.
    let mut cfg1 = bus.routers["R1"].config().clone();
    cfg1.interfaces[1].metric = 25;
    let mut q = VecDeque::new();
    q.push_back((
        "R1".to_string(),
        IsisEvent::ConfigUpdated {
            config: cfg1,
            now_ms: bus.now_ms,
        },
    ));
    bus.drain(q);
    for _ in 0..5 {
        bus.step(100);
    }
    let r1_to_r3_after = bus.routers["R1"]
        .routes()
        .iter()
        .find(|r| r.prefix == r3_v4);
    assert_eq!(r1_to_r3_after.map(|r| r.metric), Some(35));

    // Link down removes route & LFIB entry.
    bus.set_link_state("R2", "eth1", false);
    for _ in 0..10 {
        bus.step(100);
    }
    assert!(!bus.routers["R1"].routes().iter().any(|r| r.prefix == r3_v4));

    // Graceful shutdown withdraws everything.
    if let Some(r2) = bus.routers.get_mut("R2") {
        let _ = r2.withdraw_all();
    }
    assert!(bus.routers["R2"].routes().is_empty());
    assert!(bus.routers["R2"].labels().is_empty());
}
