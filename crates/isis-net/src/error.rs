//! Error types for `isis-net`.

use thiserror::Error;

/// Errors produced by Linux `AF_PACKET` transport, netns entry, or Netlink IP/MPLS FIB operations.
#[derive(Debug, Error)]
pub enum NetError {
    /// OS / socket I/O error.
    #[error("network I/O error ({context}): {source}")]
    Io {
        /// Operation description.
        context: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// `nix` syscall error.
    #[error("syscall error ({context}): {source}")]
    Nix {
        /// Operation description.
        context: String,
        /// Underlying errno.
        #[source]
        source: nix::Error,
    },
    /// `rtnetlink` error.
    #[error("rtnetlink error ({context}): {source}")]
    Rtnetlink {
        /// Operation description.
        context: String,
        /// Underlying error.
        #[source]
        source: rtnetlink::Error,
    },
    /// Requested interface was not found.
    #[error("interface not found: {0}")]
    InterfaceNotFound(String),
}
