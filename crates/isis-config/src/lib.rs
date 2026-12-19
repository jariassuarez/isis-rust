//! Declarative YAML/JSON configuration schema and validator for `isisd`.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;

use isis_wire::Net;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when loading or validating an `isisd` configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Filesystem read error.
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    /// YAML parse error.
    #[error("invalid YAML config: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    /// JSON parse error.
    #[error("invalid JSON config: {0}")]
    Json(#[from] serde_json::Error),
    /// Semantic validation error.
    #[error("invalid IS-IS configuration: {0}")]
    Validation(String),
}

/// IS-IS routing level in config files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConfigLevel {
    /// Level 1 only.
    #[serde(rename = "level-1", alias = "level1")]
    Level1,
    /// Level 2 only (default).
    #[default]
    #[serde(rename = "level-2", alias = "level2")]
    Level2,
}

/// IETF RFC 8405 SPF delay parameters (milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpfDelayFileConfig {
    /// Initial delay before first SPF run (ms).
    #[serde(default = "default_init_delay")]
    pub init_delay_ms: u64,
    /// Short delay during transient bursts (ms).
    #[serde(default = "default_short_delay")]
    pub short_delay_ms: u64,
    /// Long delay during sustained instability (ms).
    #[serde(default = "default_long_delay")]
    pub long_delay_ms: u64,
    /// Holddown timer before returning to Quiet state (ms).
    #[serde(default = "default_holddown")]
    pub holddown_ms: u64,
    /// Time-to-learn window before entering `LongWait` (ms).
    #[serde(default = "default_time_to_learn")]
    pub time_to_learn_ms: u64,
}

impl Default for SpfDelayFileConfig {
    fn default() -> Self {
        Self {
            init_delay_ms: default_init_delay(),
            short_delay_ms: default_short_delay(),
            long_delay_ms: default_long_delay(),
            holddown_ms: default_holddown(),
            time_to_learn_ms: default_time_to_learn(),
        }
    }
}

/// Segment Routing MPLS (RFC 8667) configuration block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentRoutingFileConfig {
    /// Enable IS-IS Segment Routing MPLS.
    #[serde(default)]
    pub enabled: bool,
    /// SRGB start label (default `16000`).
    #[serde(default = "default_srgb_base")]
    pub srgb_base: u32,
    /// SRGB label count (default `8000`).
    #[serde(default = "default_srgb_range")]
    pub srgb_range: u32,
    /// Node Maximum SID Depth (RFC 8491, default `8`).
    #[serde(default = "default_node_msd")]
    pub node_msd: u8,
    /// Node Prefix-SID index advertised for loopback `/32`.
    #[serde(default)]
    pub node_prefix_sid_index: Option<u32>,
}

impl Default for SegmentRoutingFileConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            srgb_base: default_srgb_base(),
            srgb_range: default_srgb_range(),
            node_msd: default_node_msd(),
            node_prefix_sid_index: None,
        }
    }
}

const fn default_init_delay() -> u64 {
    50
}
const fn default_short_delay() -> u64 {
    100
}
const fn default_long_delay() -> u64 {
    5000
}
const fn default_holddown() -> u64 {
    5000
}
const fn default_time_to_learn() -> u64 {
    500
}
const fn default_srgb_base() -> u32 {
    16000
}
const fn default_srgb_range() -> u32 {
    8000
}
const fn default_node_msd() -> u8 {
    8
}
const fn default_hello_interval() -> u16 {
    2
}
const fn default_hello_multiplier() -> u16 {
    3
}
const fn default_metric() -> u32 {
    10
}
const fn default_lsp_gen_interval_ms() -> u64 {
    1000
}

/// Per-interface IS-IS configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceFileConfig {
    /// Linux interface name (e.g. `lo`, `eth0`).
    pub name: String,
    /// Wide metric (`1..=16_777_214`).
    #[serde(default = "default_metric")]
    pub metric: u32,
    /// Optional per-interface hello interval override (seconds).
    #[serde(default)]
    pub hello_interval: Option<u16>,
    /// Optional per-interface hello multiplier override.
    #[serde(default)]
    pub hello_multiplier: Option<u16>,
    /// Passive interface (advertised without sending Hellos).
    #[serde(default)]
    pub passive: bool,
}

/// Top-level `isisd` configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsisConfig {
    /// Router hostname advertised in Dynamic Hostname TLV (137).
    pub hostname: String,
    /// ISO Network Entity Title (e.g. `49.0001.1921.6800.1001.00`).
    pub net: String,
    /// 32-bit Router ID (for TLV 242 Router Capability).
    pub router_id: Ipv4Addr,
    /// Routing level (`level-2` default).
    #[serde(default)]
    pub level: ConfigLevel,
    /// Enable IPv6 routing (RFC 5308).
    #[serde(default)]
    pub ipv6: bool,
    /// Default hello interval in seconds.
    #[serde(default = "default_hello_interval")]
    pub hello_interval: u16,
    /// Default hello multiplier.
    #[serde(default = "default_hello_multiplier")]
    pub hello_multiplier: u16,
    /// Minimum LSP regeneration interval (ms).
    #[serde(default = "default_lsp_gen_interval_ms")]
    pub lsp_gen_interval_ms: u64,
    /// IETF RFC 8405 SPF delay parameters.
    #[serde(default)]
    pub spf_delay: SpfDelayFileConfig,
    /// Segment Routing MPLS configuration.
    #[serde(default)]
    pub segment_routing: SegmentRoutingFileConfig,
    /// Participating interfaces.
    pub interfaces: Vec<InterfaceFileConfig>,
}

impl IsisConfig {
    /// Parse and validate configuration from YAML.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on syntax or validation failure.
    pub fn from_yaml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_yaml_ng::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse and validate configuration from JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on syntax or validation failure.
    pub fn from_json_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_json::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and validate configuration from a YAML or JSON file path.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on I/O, parse, or validation error.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)?;
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            Self::from_json_str(&text)
        } else {
            Self::from_yaml_str(&text)
        }
    }

    /// Parse the ISO NET into structured area & System ID.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if `self.net` is invalid.
    pub fn parsed_net(&self) -> Result<Net, ConfigError> {
        self.net
            .parse::<Net>()
            .map_err(|e| ConfigError::Validation(e.to_string()))
    }

    /// Validate all semantic invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if any constraint fails.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.hostname.trim().is_empty() {
            return Err(ConfigError::Validation(
                "hostname must not be empty".to_string(),
            ));
        }
        let _ = self.parsed_net()?;
        if self.router_id.is_unspecified() {
            return Err(ConfigError::Validation(
                "router_id must not be 0.0.0.0".to_string(),
            ));
        }
        if self.hello_interval == 0 || self.hello_multiplier == 0 {
            return Err(ConfigError::Validation(
                "hello_interval and hello_multiplier must be >= 1".to_string(),
            ));
        }
        if self.segment_routing.enabled {
            if self.segment_routing.srgb_base < 16 || self.segment_routing.srgb_range == 0 {
                return Err(ConfigError::Validation(
                    "SRGB base must be >= 16 and range >= 1".to_string(),
                ));
            }
            if let Some(idx) = self.segment_routing.node_prefix_sid_index
                && idx >= self.segment_routing.srgb_range
            {
                return Err(ConfigError::Validation(format!(
                    "node_prefix_sid_index {idx} exceeds SRGB range {}",
                    self.segment_routing.srgb_range
                )));
            }
        }
        if self.interfaces.is_empty() {
            return Err(ConfigError::Validation(
                "at least one interface must be configured".to_string(),
            ));
        }
        let mut seen = BTreeSet::new();
        for iface in &self.interfaces {
            if iface.name.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "interface name must not be empty".to_string(),
                ));
            }
            if !seen.insert(iface.name.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate interface name: {}",
                    iface.name
                )));
            }
            if !iface.passive && (iface.metric == 0 || iface.metric > 16_777_214) {
                return Err(ConfigError::Validation(format!(
                    "non-passive interface {} metric must be in 1..=16777214",
                    iface.name
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_and_json_config_parse_and_validate() {
        let yaml = r"
hostname: sat-1
net: 49.0001.1921.6800.1001.00
router_id: 10.255.0.1
ipv6: true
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
";
        let cfg = IsisConfig::from_yaml_str(yaml);
        assert!(cfg.is_ok());
        if let Ok(c) = cfg {
            assert!(c.segment_routing.enabled);
            assert_eq!(c.interfaces.len(), 2);
        }

        let json = r#"{"hostname":"sat-2","net":"49.0001.1921.6800.1002.00","router_id":"10.255.0.2","interfaces":[{"name":"eth0"}]}"#;
        assert!(IsisConfig::from_json_str(json).is_ok());

        let dir = tempfile::tempdir();
        if let Ok(d) = dir {
            let y = d.path().join("isis.yaml");
            let j = d.path().join("isis.json");
            let _ = std::fs::write(&y, yaml);
            let _ = std::fs::write(&j, json);
            assert!(IsisConfig::from_file(&y).is_ok());
            assert!(IsisConfig::from_file(&j).is_ok());
        }
    }

    #[test]
    fn rejects_invalid_configs() {
        assert!(IsisConfig::from_yaml_str("hostname: \"\"\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n").is_err());
        assert!(
            IsisConfig::from_yaml_str(
                "hostname: a\nnet: bad\nrouter_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n"
            )
            .is_err()
        );
        assert!(IsisConfig::from_yaml_str("hostname: a\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 0.0.0.0\ninterfaces:\n  - name: eth0\n").is_err());
        assert!(IsisConfig::from_yaml_str("hostname: a\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 1.1.1.1\nhello_interval: 0\ninterfaces:\n  - name: eth0\n").is_err());
        assert!(IsisConfig::from_yaml_str("hostname: a\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 1.1.1.1\nsegment_routing:\n  enabled: true\n  srgb_base: 5\ninterfaces:\n  - name: eth0\n").is_err());
        assert!(IsisConfig::from_yaml_str("hostname: a\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 1.1.1.1\nsegment_routing:\n  enabled: true\n  srgb_range: 10\n  node_prefix_sid_index: 10\ninterfaces:\n  - name: eth0\n").is_err());
        assert!(
            IsisConfig::from_yaml_str(
                "hostname: a\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 1.1.1.1\ninterfaces: []\n"
            )
            .is_err()
        );
        assert!(IsisConfig::from_yaml_str("hostname: a\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n  - name: eth0\n").is_err());
        assert!(IsisConfig::from_yaml_str("hostname: a\nnet: 49.0001.1921.6800.1001.00\nrouter_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n    metric: 0\n").is_err());
    }

    #[test]
    fn bundled_example_configs_validate() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        for name in ["minimal.yaml", "sr-mpls.yaml"] {
            let p = root.join(name);
            assert!(
                IsisConfig::from_file(&p).is_ok(),
                "example config {} failed validation",
                p.display()
            );
        }
    }
}
