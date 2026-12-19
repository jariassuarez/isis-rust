//! Sans-I/O IS-IS & Segment Routing MPLS protocol engine: FSMs, LSDB, CSNP/PSNP, SPF, and LFIB.

pub mod engine;
pub mod spf;
pub mod types;

pub use engine::{IsisAction, IsisEngine, IsisEvent};
pub use spf::{PeerHopInfo, SpfDelay, compute_spf_and_sr, diff_fib};
pub use types::{
    AdjacencySnapshot, AdjacencyState, EngineConfig, EngineSnapshot, FibUpdate, InterfaceConfig,
    LsdbEntrySnapshot, MplsLabelAction, MplsLabelEntry, Nexthop, RouteEntry, SegmentRoutingConfig,
    SpfDelayConfig,
};
