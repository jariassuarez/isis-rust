//! Kernel IP + MPLS LFIB abstraction, `rtnetlink` route installer, and interface discovery.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use isis_core::{FibUpdate, MplsLabelAction, MplsLabelEntry, RouteEntry};
use netlink_packet_route::address::AddressAttribute;
use netlink_packet_route::link::{LinkAttribute, LinkFlags};
use netlink_packet_route::route::{
    MplsLabel, RouteAddress, RouteAttribute, RouteLwEncapType, RouteLwTunnelEncap, RouteMessage,
    RouteMplsIpTunnel, RouteNextHop, RouteNextHopAttribute, RouteProtocol, RouteVia,
};
use rtnetlink::{Handle, RouteMessageBuilder};

use crate::error::NetError;

/// Linux `RTPROT_ISIS` (187) protocol identifier for routes owned by `isisd`.
pub const RTPROT_ISIS: u8 = 187;

/// Kernel interface state discovered via `rtnetlink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelInterface {
    /// Interface name.
    pub name: String,
    /// Kernel interface index.
    pub if_index: u32,
    /// Hardware MAC address.
    pub mac: [u8; 6],
    /// True if interface is administratively up.
    pub up: bool,
    /// Primary IPv4 address + mask, if assigned.
    pub ipv4: Option<Ipv4Net>,
    /// Link-local IPv6 address, if assigned.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// Global/ULA IPv6 prefixes assigned on this interface.
    pub ipv6_prefixes: Vec<Ipv6Net>,
}

/// Port for installing and withdrawing IS-IS IP and MPLS LFIB entries.
#[async_trait]
pub trait FibBackend: Send + Sync {
    /// Apply a batch of incremental [`FibUpdate`] operations.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] if any route or label update fails.
    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError>;
}

/// In-memory [`FibBackend`] for unit tests without root privileges.
#[derive(Debug, Default)]
pub struct FakeFibBackend {
    ip_routes: Mutex<BTreeMap<IpNet, RouteEntry>>,
    mpls_labels: Mutex<BTreeMap<u32, MplsLabelEntry>>,
}

impl FakeFibBackend {
    /// Create an empty fake FIB.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot installed IP routes.
    #[must_use]
    pub fn ip_snapshot(&self) -> Vec<RouteEntry> {
        self.ip_routes
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Snapshot installed MPLS LFIB entries.
    #[must_use]
    pub fn mpls_snapshot(&self) -> Vec<MplsLabelEntry> {
        self.mpls_labels
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }
}

#[async_trait]
impl FibBackend for FakeFibBackend {
    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError> {
        for upd in updates {
            match upd {
                FibUpdate::InstallIp(entry) => {
                    if let Ok(mut map) = self.ip_routes.lock() {
                        map.insert(entry.prefix, entry.clone());
                    }
                }
                FibUpdate::RemoveIp(prefix) => {
                    if let Ok(mut map) = self.ip_routes.lock() {
                        map.remove(prefix);
                    }
                }
                FibUpdate::InstallMpls(entry) => {
                    if let Ok(mut map) = self.mpls_labels.lock() {
                        map.insert(entry.in_label, entry.clone());
                    }
                }
                FibUpdate::RemoveMpls(label) => {
                    if let Ok(mut map) = self.mpls_labels.lock() {
                        map.remove(label);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Linux `rtnetlink` implementation of [`FibBackend`] supporting IPv4, IPv6, MPLS push encap, and `AF_MPLS` LFIB.
#[derive(Clone)]
pub struct RtnetlinkFibBackend {
    handle: Handle,
    // Linux includes priority in the route key. A replace with a new
    // priority leaves the previous route live until explicitly withdrawn.
    priorities: std::sync::Arc<tokio::sync::Mutex<BTreeMap<IpNet, u32>>>,
}

impl RtnetlinkFibBackend {
    /// Wrap an existing `rtnetlink::Handle`.
    #[must_use]
    pub fn new(handle: Handle) -> Self {
        Self {
            handle,
            priorities: std::sync::Arc::default(),
        }
    }

    fn withdrawal(prefix: IpNet, metric: u32) -> RouteMessage {
        let proto = RouteProtocol::Other(RTPROT_ISIS);
        match prefix {
            IpNet::V4(v4) => RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(v4.network(), v4.prefix_len())
                .protocol(proto)
                .priority(metric)
                .build(),
            IpNet::V6(v6) => RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(v6.network(), v6.prefix_len())
                .protocol(proto)
                .priority(metric)
                .build(),
        }
    }

    async fn remove_route(&self, prefix: IpNet, metric: u32) -> Result<(), NetError> {
        let msg = Self::withdrawal(prefix, metric);
        match self.handle.route().del(msg).execute().await {
            Ok(()) => Ok(()),
            // The kernel also withdraws routes when a link goes down.
            Err(rtnetlink::Error::NetlinkError(err))
                if err.code == -nix::libc::ESRCH || err.code == -nix::libc::ENOENT =>
            {
                Ok(())
            }
            Err(source) => Err(NetError::Rtnetlink {
                context: format!("remove route {prefix} metric {metric}"),
                source,
            }),
        }
    }

    async fn resolve_if_indices(&self) -> Result<BTreeMap<String, u32>, NetError> {
        let mut links = self.handle.link().dump().execute();
        let mut map = BTreeMap::new();
        while let Some(link) = links
            .try_next()
            .await
            .map_err(|source| NetError::Rtnetlink {
                context: "list links".to_string(),
                source,
            })?
        {
            let idx = link.header.index;
            for attr in link.attributes {
                if let LinkAttribute::IfName(name) = attr {
                    map.insert(name, idx);
                }
            }
        }
        Ok(map)
    }

    /// Build a Netlink [`RouteMessage`] for an IPv4/IPv6 route (with optional MPLS ingress push).
    ///
    /// # Errors
    ///
    /// Returns [`NetError::InterfaceNotFound`] if a next-hop interface is absent from `if_map`.
    pub fn build_ip_route_message(
        entry: &RouteEntry,
        if_map: &BTreeMap<String, u32>,
    ) -> Result<RouteMessage, NetError> {
        let proto = RouteProtocol::Other(RTPROT_ISIS);
        let mut msg = match entry.prefix {
            IpNet::V4(v4) => {
                let mut builder = RouteMessageBuilder::<Ipv4Addr>::new_static()
                    .destination_prefix(v4.network(), v4.prefix_len())
                    .protocol(proto)
                    .priority(entry.metric);
                if entry.nexthops.len() == 1 || entry.mpls_push_label.is_some() {
                    if let Some(nh) = entry.nexthops.first() {
                        let if_idx = *if_map
                            .get(&nh.interface)
                            .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
                        builder = builder.output_interface(if_idx);
                        if let Some(IpAddr::V4(gw)) = nh.gateway {
                            builder = builder.gateway(gw);
                        }
                    }
                } else if entry.nexthops.len() > 1 {
                    let mut hops = Vec::with_capacity(entry.nexthops.len());
                    for nh in &entry.nexthops {
                        let if_idx = *if_map
                            .get(&nh.interface)
                            .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
                        let mut rnh = RouteNextHop::default();
                        rnh.interface_index = if_idx;
                        if let Some(IpAddr::V4(gw)) = nh.gateway {
                            rnh.attributes
                                .push(RouteNextHopAttribute::Gateway(RouteAddress::Inet(gw)));
                        }
                        hops.push(rnh);
                    }
                    builder = builder.multipath(hops);
                }
                builder.build()
            }
            IpNet::V6(v6) => {
                let mut builder = RouteMessageBuilder::<Ipv6Addr>::new_static()
                    .destination_prefix(v6.network(), v6.prefix_len())
                    .protocol(proto)
                    .priority(entry.metric);
                if let Some(nh) = entry.nexthops.first() {
                    let if_idx = *if_map
                        .get(&nh.interface)
                        .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
                    builder = builder.output_interface(if_idx);
                    if let Some(IpAddr::V6(gw)) = nh.gateway {
                        builder = builder.gateway(gw);
                    }
                }
                builder.build()
            }
        };

        if let Some(label) = entry.mpls_push_label {
            msg.attributes
                .push(RouteAttribute::EncapType(RouteLwEncapType::Mpls));
            msg.attributes
                .push(RouteAttribute::Encap(vec![RouteLwTunnelEncap::Mpls(
                    RouteMplsIpTunnel::Destination(vec![MplsLabel::new(label, 0, true, 0)]),
                )]));
        }
        Ok(msg)
    }

    /// Build a Netlink `AF_MPLS` [`RouteMessage`] for an LFIB `Pop` or `Swap` entry.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::InterfaceNotFound`] if the outgoing interface is absent.
    pub fn build_mpls_route_message(
        entry: &MplsLabelEntry,
        if_map: &BTreeMap<String, u32>,
    ) -> Result<RouteMessage, NetError> {
        let if_idx = *if_map
            .get(&entry.nexthop.interface)
            .ok_or_else(|| NetError::InterfaceNotFound(entry.nexthop.interface.clone()))?;
        let mut msg = RouteMessageBuilder::<MplsLabel>::new_static()
            .label(MplsLabel::new(entry.in_label, 0, true, 0))
            .protocol(RouteProtocol::Other(RTPROT_ISIS))
            .output_interface(if_idx)
            .build();
        if let Some(gw) = entry.nexthop.gateway {
            let via = match gw {
                IpAddr::V4(v4) => RouteVia::Inet(v4),
                IpAddr::V6(v6) => RouteVia::Inet6(v6),
            };
            msg.attributes.push(RouteAttribute::Via(via));
        }
        if let MplsLabelAction::Swap(out_label) = entry.action {
            msg.attributes
                .push(RouteAttribute::NewDestinationLabels(vec![MplsLabel::new(
                    out_label, 0, true, 0,
                )]));
        }
        Ok(msg)
    }
}

#[async_trait]
impl FibBackend for RtnetlinkFibBackend {
    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError> {
        if updates.is_empty() {
            return Ok(());
        }
        let mut priorities = self.priorities.lock().await;
        let if_map = self.resolve_if_indices().await?;
        for upd in updates {
            match upd {
                FibUpdate::InstallIp(entry) => {
                    let msg = Self::build_ip_route_message(entry, &if_map)?;
                    self.handle
                        .route()
                        .replace(msg)
                        .execute()
                        .await
                        .map_err(|source| NetError::Rtnetlink {
                            context: format!("install IP route {}", entry.prefix),
                            source,
                        })?;
                    if let Some(&old) = priorities.get(&entry.prefix)
                        && old != entry.metric
                    {
                        self.remove_route(entry.prefix, old).await?;
                    }
                    priorities.insert(entry.prefix, entry.metric);
                }
                FibUpdate::RemoveIp(prefix) => {
                    if let Some(&metric) = priorities.get(prefix) {
                        self.remove_route(*prefix, metric).await?;
                        priorities.remove(prefix);
                    }
                }
                FibUpdate::InstallMpls(entry) => {
                    let msg = Self::build_mpls_route_message(entry, &if_map)?;
                    self.handle
                        .route()
                        .replace(msg)
                        .execute()
                        .await
                        .map_err(|source| NetError::Rtnetlink {
                            context: format!("install MPLS label {}", entry.in_label),
                            source,
                        })?;
                }
                FibUpdate::RemoveMpls(label) => {
                    let msg = RouteMessageBuilder::<MplsLabel>::new()
                        .label(MplsLabel::new(*label, 0, true, 0))
                        .protocol(RouteProtocol::Other(RTPROT_ISIS))
                        .build();
                    let _ = self.handle.route().del(msg).execute().await;
                }
            }
        }
        Ok(())
    }
}

/// Discover all network interfaces, MAC addresses, and IPv4/IPv6 addresses via `rtnetlink`.
///
/// # Errors
///
/// Returns [`NetError::Rtnetlink`] on Netlink query failure.
pub async fn discover_interfaces(handle: &Handle) -> Result<Vec<KernelInterface>, NetError> {
    let mut by_idx: BTreeMap<u32, KernelInterface> = BTreeMap::new();
    let mut links = handle.link().dump().execute();
    while let Some(link) = links
        .try_next()
        .await
        .map_err(|source| NetError::Rtnetlink {
            context: "discover links".to_string(),
            source,
        })?
    {
        let idx = link.header.index;
        let up = link.header.flags.contains(LinkFlags::Up);
        let mut name = String::new();
        let mut mac = [0u8; 6];
        for attr in link.attributes {
            match attr {
                LinkAttribute::IfName(n) => name = n,
                LinkAttribute::Address(bytes) if bytes.len() == 6 => {
                    mac.copy_from_slice(&bytes);
                }
                _ => {}
            }
        }
        if !name.is_empty() {
            by_idx.insert(
                idx,
                KernelInterface {
                    name,
                    if_index: idx,
                    mac,
                    up,
                    ipv4: None,
                    ipv6_link_local: None,
                    ipv6_prefixes: Vec::new(),
                },
            );
        }
    }

    let mut addrs = handle.address().dump().execute();
    while let Some(addr) = addrs
        .try_next()
        .await
        .map_err(|source| NetError::Rtnetlink {
            context: "discover addresses".to_string(),
            source,
        })?
    {
        let idx = addr.header.index;
        let prefix_len = addr.header.prefix_len;
        let Some(entry) = by_idx.get_mut(&idx) else {
            continue;
        };
        for attr in addr.attributes {
            if let AddressAttribute::Address(ip) = attr {
                match ip {
                    IpAddr::V4(v4) => {
                        if !v4.is_loopback()
                            && entry.ipv4.is_none()
                            && let Ok(net) = Ipv4Net::new(v4, prefix_len)
                        {
                            entry.ipv4 = Some(net);
                        }
                    }
                    IpAddr::V6(v6) => {
                        if v6.is_unicast_link_local() {
                            if entry.ipv6_link_local.is_none() {
                                entry.ipv6_link_local = Some(v6);
                            }
                        } else if !v6.is_loopback()
                            && let Ok(net) = Ipv6Net::new(v6, prefix_len)
                        {
                            entry.ipv6_prefixes.push(net);
                        }
                    }
                }
            }
        }
    }

    Ok(by_idx.into_values().collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn withdrawal_selects_only_the_previous_protocol_priority() -> Result<(), ipnet::AddrParseError>
    {
        use netlink_packet_route::route::RouteAttribute;
        for address in ["10.128.0.1/32", "2001:db8::1/128"] {
            let prefix = address.parse()?;
            let old = RtnetlinkFibBackend::withdrawal(prefix, 27);
            assert_eq!(old.header.protocol, RouteProtocol::Other(RTPROT_ISIS));
            assert_eq!(old.header.destination_prefix_length, prefix.prefix_len());
            assert!(old.attributes.contains(&RouteAttribute::Priority(27)));
            assert!(!old.attributes.contains(&RouteAttribute::Priority(29)));
        }
        Ok(())
    }

    use isis_core::Nexthop;

    use super::*;

    #[tokio::test]
    async fn fake_fib_and_route_builders_cover_ip_and_mpls() {
        let fib = FakeFibBackend::new();
        let p = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap_or_default());
        let nh = Nexthop {
            interface: "eth0".to_string(),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        };
        let ip = RouteEntry {
            prefix: p,
            nexthops: vec![nh.clone()],
            metric: 10,
            mpls_push_label: Some(16002),
        };
        let lbl = MplsLabelEntry {
            in_label: 16002,
            action: MplsLabelAction::Swap(16002),
            nexthop: nh.clone(),
        };
        assert!(
            fib.apply(&[
                FibUpdate::InstallIp(ip.clone()),
                FibUpdate::InstallMpls(lbl.clone()),
            ])
            .await
            .is_ok()
        );
        assert_eq!(fib.ip_snapshot().len(), 1);
        assert_eq!(fib.mpls_snapshot().len(), 1);
        assert!(
            fib.apply(&[FibUpdate::RemoveIp(p), FibUpdate::RemoveMpls(16002)])
                .await
                .is_ok()
        );
        assert!(fib.ip_snapshot().is_empty());
        assert!(fib.mpls_snapshot().is_empty());

        let mut if_map = BTreeMap::new();
        if_map.insert("eth0".to_string(), 2);
        if_map.insert("eth1".to_string(), 3);

        assert!(
            RtnetlinkFibBackend::build_ip_route_message(&ip, &if_map).is_ok_and(|msg| {
                msg.header.kind == netlink_packet_route::route::RouteType::Unicast
                    && msg.header.table == netlink_packet_route::route::RouteHeader::RT_TABLE_MAIN
                    && msg.header.scope == netlink_packet_route::route::RouteScope::Universe
            })
        );
        assert!(
            RtnetlinkFibBackend::build_mpls_route_message(&lbl, &if_map).is_ok_and(|msg| {
                msg.header.kind == netlink_packet_route::route::RouteType::Unicast
                    && msg.header.table == netlink_packet_route::route::RouteHeader::RT_TABLE_MAIN
                    && msg.header.scope == netlink_packet_route::route::RouteScope::Universe
            })
        );

        let v6_ip = RouteEntry {
            prefix: IpNet::V6(
                Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 64)
                    .unwrap_or_default(),
            ),
            nexthops: vec![Nexthop {
                interface: "eth0".to_string(),
                gateway: Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2))),
            }],
            metric: 10,
            mpls_push_label: None,
        };
        assert!(
            RtnetlinkFibBackend::build_ip_route_message(&v6_ip, &if_map).is_ok_and(|msg| {
                msg.header.kind == netlink_packet_route::route::RouteType::Unicast
                    && msg.header.table == netlink_packet_route::route::RouteHeader::RT_TABLE_MAIN
                    && msg.header.scope == netlink_packet_route::route::RouteScope::Universe
            })
        );

        let ecmp = RouteEntry {
            prefix: p,
            nexthops: vec![
                nh,
                Nexthop {
                    interface: "eth1".to_string(),
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2))),
                },
            ],
            metric: 10,
            mpls_push_label: None,
        };
        assert!(RtnetlinkFibBackend::build_ip_route_message(&ecmp, &if_map).is_ok());
    }

    #[tokio::test]
    async fn discover_interfaces_lists_loopback_unprivileged() {
        let Ok((conn, handle, _)) = rtnetlink::new_connection() else {
            return;
        };
        tokio::spawn(conn);
        let ifaces = discover_interfaces(&handle).await;
        assert!(ifaces.is_ok());
        if let Ok(list) = ifaces {
            assert!(list.iter().any(|i| i.name == "lo"));
        }
    }
}
