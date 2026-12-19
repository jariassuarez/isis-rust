//! Linux `AF_PACKET` L2 LLC transport, `rtnetlink` IP/MPLS FIB backend, and netns entry.

pub mod error;
pub mod fib;
pub mod transport;

pub use error::NetError;
pub use fib::{
    FakeFibBackend, FibBackend, KernelInterface, RTPROT_ISIS, RtnetlinkFibBackend,
    discover_interfaces,
};
pub use transport::{IsisL2Socket, enter_netns, frame_isis_ethernet, unframe_isis_ethernet};
