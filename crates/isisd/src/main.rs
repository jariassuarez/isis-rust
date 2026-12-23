//! Minimalist pure-Rust IS-IS & Segment Routing MPLS routing daemon (`isisd`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use isis_config::{ConfigLevel, IsisConfig};
use isis_core::{
    EngineConfig, InterfaceConfig, IsisAction, IsisEngine, IsisEvent, SegmentRoutingConfig,
    SpfDelayConfig,
};
use isis_net::{
    FibBackend, IsisL2Socket, KernelInterface, RtnetlinkFibBackend, discover_interfaces,
    enter_netns,
};
use isis_rpc::{RpcRequest, RpcResponse, serve_connection};
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

/// Minimalist pure-Rust IS-IS & Segment Routing MPLS daemon.
#[derive(Debug, Parser)]
#[command(name = "isisd", version, about)]
struct Cli {
    /// Path to YAML or JSON configuration file.
    #[arg(short, long)]
    config: PathBuf,
    /// Unix domain socket path for `isisctl` control queries.
    #[arg(long, default_value = "/run/isisd.sock")]
    control_socket: PathBuf,
    /// Optional Linux network namespace name or path to enter before starting.
    #[arg(long)]
    netns: Option<String>,
    /// Log output format (`text` or `json`).
    #[arg(long, default_value = "text")]
    log_format: String,
}

struct InboundPdu {
    iface: String,
    src_mac: [u8; 6],
    bytes: Vec<u8>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(&cli.log_format);

    if let Some(ns) = &cli.netns {
        enter_netns(ns).with_context(|| format!("failed to enter netns {ns}"))?;
        info!(netns = %ns, "entered network namespace");
    }

    daemon_runtime()?.block_on(run_daemon(cli))
}

fn daemon_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build tokio runtime")
}

#[test]
fn one_event_loop_per_router() -> Result<()> {
    let runtime = daemon_runtime()?;
    assert_eq!(
        runtime.handle().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::CurrentThread
    );
    Ok(())
}

fn init_tracing(format: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if format.eq_ignore_ascii_case("json") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

fn build_engine_config(
    file_cfg: &IsisConfig,
    kernel_ifaces: &[KernelInterface],
) -> Result<EngineConfig> {
    let net = file_cfg.parsed_net()?;
    let by_name: BTreeMap<&str, &KernelInterface> =
        kernel_ifaces.iter().map(|k| (k.name.as_str(), k)).collect();
    let mut interfaces = Vec::with_capacity(file_cfg.interfaces.len());
    for ic in &file_cfg.interfaces {
        let kernel = by_name.get(ic.name.as_str()).copied();
        interfaces.push(InterfaceConfig {
            name: ic.name.clone(),
            if_index: kernel.map_or(0, |k| k.if_index),
            ipv4: kernel.and_then(|k| k.ipv4),
            ipv6_link_local: kernel.and_then(|k| k.ipv6_link_local),
            ipv6_prefixes: kernel.map_or_else(Vec::new, |k| k.ipv6_prefixes.clone()),
            metric: ic.metric,
            hello_interval: ic.hello_interval.unwrap_or(file_cfg.hello_interval),
            hello_multiplier: ic.hello_multiplier.unwrap_or(file_cfg.hello_multiplier),
            passive: ic.passive,
            up: kernel.is_some_and(|k| k.up),
        });
    }
    Ok(EngineConfig {
        hostname: file_cfg.hostname.clone(),
        router_id: file_cfg.router_id,
        area: net.area,
        system_id: net.system_id,
        level2: matches!(file_cfg.level, ConfigLevel::Level2),
        ipv6_enabled: file_cfg.ipv6,
        lsp_gen_interval_ms: file_cfg.lsp_gen_interval_ms,
        spf_delay: SpfDelayConfig {
            init_delay_ms: file_cfg.spf_delay.init_delay_ms,
            short_delay_ms: file_cfg.spf_delay.short_delay_ms,
            long_delay_ms: file_cfg.spf_delay.long_delay_ms,
            holddown_ms: file_cfg.spf_delay.holddown_ms,
            time_to_learn_ms: file_cfg.spf_delay.time_to_learn_ms,
        },
        sr: SegmentRoutingConfig {
            enabled: file_cfg.segment_routing.enabled,
            srgb_base: file_cfg.segment_routing.srgb_base,
            srgb_range: file_cfg.segment_routing.srgb_range,
            node_msd: file_cfg.segment_routing.node_msd,
            node_prefix_sid_index: file_cfg.segment_routing.node_prefix_sid_index,
        },
        interfaces,
    })
}

fn bind_l2_sockets(
    cfg: &EngineConfig,
    kernel_ifaces: &[KernelInterface],
    pkt_tx: &mpsc::Sender<InboundPdu>,
) -> BTreeMap<String, Arc<IsisL2Socket>> {
    let macs: BTreeMap<&str, [u8; 6]> = kernel_ifaces
        .iter()
        .map(|k| (k.name.as_str(), k.mac))
        .collect();
    let mut socks = BTreeMap::new();
    for iface in &cfg.interfaces {
        if iface.passive || !iface.up || iface.if_index == 0 {
            continue;
        }
        let mac = macs.get(iface.name.as_str()).copied().unwrap_or([0; 6]);
        match IsisL2Socket::bind(&iface.name, iface.if_index, mac) {
            Ok(sock) => {
                let sock = Arc::new(sock);
                socks.insert(iface.name.clone(), Arc::clone(&sock));
                let tx = pkt_tx.clone();
                let name = iface.name.clone();
                tokio::spawn(async move {
                    loop {
                        match sock.recv_pdu().await {
                            Ok((src_mac, bytes)) => {
                                if tx
                                    .send(InboundPdu {
                                        iface: name.clone(),
                                        src_mac,
                                        bytes,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!(iface = %name, %err, "IS-IS L2 recv error");
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                        }
                    }
                });
            }
            Err(err) => warn!(iface = %iface.name, %err, "failed to bind IS-IS L2 socket"),
        }
    }
    socks
}

async fn apply_actions(
    actions: Vec<IsisAction>,
    socks: &BTreeMap<String, Arc<IsisL2Socket>>,
    fib: &dyn FibBackend,
) {
    for action in actions {
        match action {
            IsisAction::SendPdu {
                iface,
                dst_mac,
                bytes,
            } => {
                if let Some(sock) = socks.get(&iface)
                    && let Err(err) = sock.send_pdu(dst_mac, &bytes).await
                {
                    warn!(%iface, %err, "failed to send IS-IS PDU");
                }
            }
            IsisAction::Fib(updates) => {
                if let Err(err) = fib.apply(&updates).await {
                    error!(%err, count = updates.len(), "failed to apply IP/MPLS FIB updates");
                }
            }
        }
    }
}

fn prepare_socket_listener(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    UnixListener::bind(path).with_context(|| format!("bind control socket {}", path.display()))
}

#[allow(clippy::too_many_lines)]
async fn run_daemon(cli: Cli) -> Result<()> {
    let file_cfg = IsisConfig::from_file(&cli.config)
        .with_context(|| format!("load config {}", cli.config.display()))?;

    let (conn, handle, _) = rtnetlink::new_connection().context("open rtnetlink connection")?;
    tokio::spawn(conn);

    let kernel_ifaces = discover_interfaces(&handle).await?;
    let engine_cfg = build_engine_config(&file_cfg, &kernel_ifaces)?;
    let mut engine = IsisEngine::new(engine_cfg.clone());
    let fib = RtnetlinkFibBackend::new(handle.clone());

    let (pkt_tx, mut pkt_rx) = mpsc::channel::<InboundPdu>(1024);
    let mut socks = bind_l2_sockets(&engine_cfg, &kernel_ifaces, &pkt_tx);

    let listener = prepare_socket_listener(&cli.control_socket)?;
    info!(
        system_id = %engine_cfg.system_id,
        sr_enabled = engine_cfg.sr.enabled,
        socket = %cli.control_socket.display(),
        "isisd started"
    );

    let start = Instant::now();
    let now_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut sighup = signal(SignalKind::hangup()).context("register SIGHUP")?;
    let mut sigterm = signal(SignalKind::terminate()).context("register SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("register SIGINT")?;

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let actions = engine.handle_event(IsisEvent::Tick { now_ms: now_ms() });
                apply_actions(actions, &socks, &fib).await;
            }
            Some(pkt) = pkt_rx.recv() => {
                let actions = engine.handle_event(IsisEvent::PduReceived {
                    iface: pkt.iface,
                    src_mac: pkt.src_mac,
                    bytes: pkt.bytes,
                    now_ms: now_ms(),
                });
                apply_actions(actions, &socks, &fib).await;
            }
            accept_res = listener.accept() => {
                if let Ok((stream, _)) = accept_res {
                    let snap = engine.snapshot(now_ms());
                    let mut should_reload = false;
                    let _ = serve_connection(stream, |req| {
                        let resp = match req {
                            RpcRequest::Health => RpcResponse::Ok {
                                data: serde_json::json!({
                                    "status": "ok",
                                    "system_id": snap.system_id,
                                    "adjacencies": snap.adjacencies.len(),
                                    "routes": snap.routes.len(),
                                    "labels": snap.labels.len(),
                                }),
                            },
                            RpcRequest::Snapshot => to_rpc_ok(&snap),
                            RpcRequest::Adjacencies => to_rpc_ok(&snap.adjacencies),
                            RpcRequest::Lsdb => to_rpc_ok(&snap.lsdb),
                            RpcRequest::Routes => to_rpc_ok(&snap.routes),
                            RpcRequest::Labels => to_rpc_ok(&snap.labels),
                            RpcRequest::Reload => {
                                should_reload = true;
                                RpcResponse::Ok {
                                    data: serde_json::json!({ "reloaded": true }),
                                }
                            }
                        };
                        async move { resp }
                    }).await;
                    if should_reload {
                        reload_config(&cli.config, &handle, &mut engine, &mut socks, &pkt_tx, &fib, now_ms()).await;
                    }
                }
            }
            _ = sighup.recv() => {
                info!("received SIGHUP, reloading configuration");
                reload_config(&cli.config, &handle, &mut engine, &mut socks, &pkt_tx, &fib, now_ms()).await;
            }
            _ = sigterm.recv() => {
                info!("received SIGTERM, shutting down");
                break;
            }
            _ = sigint.recv() => {
                info!("received SIGINT, shutting down");
                break;
            }
        }
    }

    let withdraw = engine.withdraw_all();
    if let Err(err) = fib.apply(&withdraw).await {
        warn!(%err, "failed to withdraw routes/labels on shutdown");
    }
    let _ = std::fs::remove_file(&cli.control_socket);
    Ok(())
}

async fn reload_config(
    config_path: &Path,
    handle: &rtnetlink::Handle,
    engine: &mut IsisEngine,
    socks: &mut BTreeMap<String, Arc<IsisL2Socket>>,
    pkt_tx: &mpsc::Sender<InboundPdu>,
    fib: &dyn FibBackend,
    ts_ms: u64,
) {
    match IsisConfig::from_file(config_path) {
        Ok(new_file) => match discover_interfaces(handle).await {
            Ok(k_ifaces) => match build_engine_config(&new_file, &k_ifaces) {
                Ok(new_cfg) => {
                    *socks = bind_l2_sockets(&new_cfg, &k_ifaces, pkt_tx);
                    let actions = engine.handle_event(IsisEvent::ConfigUpdated {
                        config: new_cfg,
                        now_ms: ts_ms,
                    });
                    apply_actions(actions, socks, fib).await;
                    info!("configuration reloaded successfully");
                }
                Err(err) => error!(%err, "invalid configuration on reload"),
            },
            Err(err) => error!(%err, "failed to re-discover interfaces on reload"),
        },
        Err(err) => error!(%err, "failed to reload configuration"),
    }
}

fn to_rpc_ok<T: serde::Serialize>(val: &T) -> RpcResponse {
    match serde_json::to_value(val) {
        Ok(data) => RpcResponse::Ok { data },
        Err(err) => RpcResponse::Error {
            message: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn build_engine_config_and_cli_work() {
        let cfg = IsisConfig::from_yaml_str(
            "hostname: sat-1\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 10.255.0.1\nipv6: true\nsegment_routing:\n  enabled: true\n  node_prefix_sid_index: 1\ninterfaces:\n  - name: lo\n    passive: true\n  - name: eth0\n    metric: 15\n",
        );
        assert!(cfg.is_ok());
        let Ok(cfg) = cfg else { return };
        let k_ifaces = vec![
            KernelInterface {
                name: "lo".to_string(),
                if_index: 1,
                mac: [0; 6],
                up: true,
                ipv4: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 255, 0, 1), 32).ok(),
                ipv6_link_local: None,
                ipv6_prefixes: vec![],
            },
            KernelInterface {
                name: "eth0".to_string(),
                if_index: 2,
                mac: [0x02, 0, 0, 0, 0, 1],
                up: true,
                ipv4: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 1), 30).ok(),
                ipv6_link_local: Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                ipv6_prefixes: vec![],
            },
        ];
        let eng = build_engine_config(&cfg, &k_ifaces);
        assert!(eng.is_ok());
        if let Ok(e) = eng {
            assert!(e.sr.enabled);
            assert_eq!(e.interfaces[1].metric, 15);
            assert!(matches!(to_rpc_ok(&e.router_id), RpcResponse::Ok { .. }));
        }

        let cli = Cli::try_parse_from([
            "isisd",
            "--config",
            "/tmp/isis.yaml",
            "--control-socket",
            "/tmp/isis.sock",
            "--netns",
            "sat-1",
        ]);
        assert!(cli.is_ok());
    }

    #[tokio::test]
    async fn apply_actions_and_prepare_socket_work() {
        let fib = isis_net::FakeFibBackend::new();
        let socks = BTreeMap::new();
        let actions = vec![
            IsisAction::SendPdu {
                iface: "eth0".to_string(),
                dst_mac: isis_wire::ALL_ISS_MAC,
                bytes: vec![],
            },
            IsisAction::Fib(vec![isis_core::FibUpdate::InstallMpls(
                isis_core::MplsLabelEntry {
                    in_label: 16002,
                    action: isis_core::MplsLabelAction::Pop,
                    nexthop: isis_core::Nexthop {
                        interface: "eth0".to_string(),
                        gateway: None,
                    },
                },
            )]),
        ];
        apply_actions(actions, &socks, &fib).await;
        assert_eq!(fib.mpls_snapshot().len(), 1);

        let dir = tempfile::tempdir();
        if let Ok(d) = dir {
            let sock = d.path().join("sub").join("isisd.sock");
            assert!(prepare_socket_listener(&sock).is_ok());
            assert!(prepare_socket_listener(&sock).is_ok());
        }
    }
}
