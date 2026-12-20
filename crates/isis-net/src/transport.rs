//! Safe Linux Layer-2 `AF_PACKET` (`ETH_P_ALL` / IEEE 802.3 + LLC) transport and network namespace entry.

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use isis_wire::LLC_HEADER;
use nix::sched::{CloneFlags, setns};
use nix::sys::socket::{MsgFlags, recv, send};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;

use crate::error::NetError;

/// Enter a Linux network namespace specified by name (`/var/run/netns/<name>`) or explicit path.
///
/// Must be called on the main thread **before** building the `tokio` runtime.
///
/// # Errors
///
/// Returns [`NetError`] if opening the namespace or calling `setns` fails.
pub fn enter_netns(spec: &str) -> Result<(), NetError> {
    let path: PathBuf = if spec.contains('/') {
        PathBuf::from(spec)
    } else {
        Path::new("/var/run/netns").join(spec)
    };
    let file = std::fs::File::open(&path).map_err(|source| NetError::Io {
        context: format!("open netns {}", path.display()),
        source,
    })?;
    setns(&file, CloneFlags::CLONE_NEWNET).map_err(|source| NetError::Nix {
        context: format!("setns {}", path.display()),
        source,
    })?;
    Ok(())
}

/// Wrap a raw IS-IS PDU in an IEEE 802.3 + 802.2 LLC (`0xFE 0xFE 0x03`) Ethernet frame.
#[must_use]
pub fn frame_isis_ethernet(dst_mac: [u8; 6], src_mac: [u8; 6], pdu: &[u8]) -> Vec<u8> {
    let llc_and_pdu_len = u16::try_from(LLC_HEADER.len() + pdu.len()).unwrap_or(u16::MAX);
    let mut frame = Vec::with_capacity(14 + LLC_HEADER.len() + pdu.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&llc_and_pdu_len.to_be_bytes());
    frame.extend_from_slice(&LLC_HEADER);
    frame.extend_from_slice(pdu);
    frame
}

/// Extract `(src_mac, isis_pdu_slice)` from an IEEE 802.3 + LLC Ethernet frame, if valid IS-IS.
#[must_use]
pub fn unframe_isis_ethernet(frame: &[u8]) -> Option<([u8; 6], &[u8])> {
    if frame.len() < 17 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([frame[12], frame[13]]));
    if !(3..=1500).contains(&length) || 14 + length > frame.len() {
        return None;
    }
    if frame[14..17] != LLC_HEADER {
        return None;
    }
    let src_mac = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
    Some((src_mac, &frame[17..14 + length]))
}

/// Async Layer-2 `AF_PACKET` socket bound to one interface for IS-IS.
pub struct IsisL2Socket {
    iface: String,
    src_mac: [u8; 6],
    inner: AsyncFd<OwnedFd>,
}

impl IsisL2Socket {
    /// Open and bind an `AF_PACKET` raw socket on `iface` (`if_index`, `src_mac`).
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] if socket creation, address lookup or packet binding fails.
    pub fn bind(iface: &str, if_index: u32, src_mac: [u8; 6]) -> Result<Self, NetError> {
        // ETH_P_ALL (0x0003) in network byte order.
        let proto = Protocol::from(i32::from(0x0003_u16.to_be()));
        let sock =
            Socket::new(Domain::PACKET, Type::RAW, Some(proto)).map_err(|source| NetError::Io {
                context: format!("create AF_PACKET socket on {iface}"),
                source,
            })?;
        sock.set_nonblocking(true).map_err(|source| NetError::Io {
            context: format!("set nonblocking on {iface}"),
            source,
        })?;
        // AF_PACKET send() needs a bound sockaddr_ll with a real ifindex.
        let address = nix::ifaddrs::getifaddrs()
            .map_err(|source| NetError::Nix {
                context: format!("resolve packet interface {iface}"),
                source,
            })?
            .filter(|item| item.interface_name == iface)
            .filter_map(|item| item.address)
            .find_map(|address| address.as_link_addr().copied())
            .filter(|link| link.ifindex() == if_index as usize)
            .ok_or_else(|| NetError::InterfaceNotFound(iface.to_owned()))?;
        nix::sys::socket::bind(sock.as_raw_fd(), &address).map_err(|source| NetError::Nix {
            context: format!("bind packet socket on {iface}"),
            source,
        })?;
        let fd: OwnedFd = sock.into();
        #[allow(deprecated)] // OwnedFd guarantees I/O safety under forbid(unsafe_code)
        let inner = AsyncFd::new(fd).map_err(|source| NetError::Io {
            context: format!("register AsyncFd on {iface}"),
            source,
        })?;
        Ok(Self {
            iface: iface.to_string(),
            src_mac,
            inner,
        })
    }

    /// Interface name this socket is bound to.
    #[must_use]
    pub fn iface(&self) -> &str {
        &self.iface
    }

    /// Send an IS-IS PDU framed in IEEE 802.3 + LLC to `dst_mac`.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] on socket send failure.
    pub async fn send_pdu(&self, dst_mac: [u8; 6], pdu: &[u8]) -> Result<(), NetError> {
        let frame = frame_isis_ethernet(dst_mac, self.src_mac, pdu);
        loop {
            let mut guard = self.inner.writable().await.map_err(|source| NetError::Io {
                context: format!("wait L2 writable on {}", self.iface),
                source,
            })?;
            match guard.try_io(|inner| {
                send(inner.as_raw_fd(), &frame, MsgFlags::empty())
                    .map(|_| ())
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
            }) {
                Ok(res) => {
                    return res.map_err(|source| NetError::Io {
                        context: format!("send IS-IS frame on {}", self.iface),
                        source,
                    });
                }
                Err(_would_block) => {}
            }
        }
    }

    /// Receive the next valid IS-IS PDU frame on this interface, ignoring our own echoed frames.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] on socket receive failure.
    pub async fn recv_pdu(&self) -> Result<([u8; 6], Vec<u8>), NetError> {
        let mut buf = vec![0u8; 4096];
        loop {
            let mut guard = self.inner.readable().await.map_err(|source| NetError::Io {
                context: format!("wait L2 readable on {}", self.iface),
                source,
            })?;
            match guard.try_io(|inner| {
                recv(inner.as_raw_fd(), &mut buf, MsgFlags::empty())
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
            }) {
                Ok(Ok(n)) => {
                    if let Some((src_mac, pdu)) = unframe_isis_ethernet(&buf[..n])
                        && src_mac != self.src_mac
                    {
                        return Ok((src_mac, pdu.to_vec()));
                    }
                }
                Ok(Err(source)) => {
                    return Err(NetError::Io {
                        context: format!("recv IS-IS frame on {}", self.iface),
                        source,
                    });
                }
                Err(_would_block) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use isis_wire::ALL_ISS_MAC;

    use super::*;

    #[test]
    fn ethernet_llc_framing_roundtrips_and_rejects_non_isis() {
        let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let payload = vec![0x83, 0x1b, 0x01, 0x00, 0x11, 0x01, 0x00, 0x00];
        let frame = frame_isis_ethernet(ALL_ISS_MAC, src, &payload);
        let parsed = unframe_isis_ethernet(&frame);
        assert_eq!(parsed, Some((src, payload.as_slice())));

        assert_eq!(unframe_isis_ethernet(&[0u8; 10]), None);
        let mut ip_frame = vec![0u8; 60];
        ip_frame[12] = 0x08;
        ip_frame[13] = 0x00;
        assert_eq!(unframe_isis_ethernet(&ip_frame), None);
    }

    #[test]
    fn enter_netns_and_l2_bind_errors_handled() {
        assert!(enter_netns("/nonexistent/isis-netns-test").is_err());
        assert!(enter_netns("nonexistent-isis-netns-name").is_err());
        let _ = IsisL2Socket::bind("nonexistent0", 9999, [0; 6]);
    }
}
