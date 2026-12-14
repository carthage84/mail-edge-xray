//! Runtime configuration loaded from environment variables.

use std::net::{IpAddr, SocketAddr};
use thiserror::Error;

/// Errors raised when parsing environment configuration.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("invalid socket address for {var} ('{value}'): {reason}")]
    InvalidSocketAddr {
        var: &'static str,
        value: String,
        reason: String,
    },

    #[error("invalid IP address in {var} ('{value}'): {reason}")]
    InvalidIpAddr {
        var: &'static str,
        value: String,
        reason: String,
    },

    #[error("invalid integer for {var} ('{value}'): {reason}")]
    InvalidNumber {
        var: &'static str,
        value: String,
        reason: String,
    },

    #[error("{var} must be greater than zero")]
    ZeroNotAllowed { var: &'static str },
}

/// Application runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub bind_addr: SocketAddr,
    pub blocked_ips: Vec<IpAddr>,
    pub self_allowlist: Vec<String>,
    pub dns_servers: Vec<SocketAddr>,
    pub max_concurrent_scans: usize,
    pub cache_max_entries: usize,
    pub cache_ttl_secs: u64,
    pub scan_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub rate_limit_per_min: u32,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8787".parse().expect("valid default bind_addr"),
            blocked_ips: Vec::new(),
            self_allowlist: Vec::new(),
            dns_servers: vec![
                "1.1.1.1:53".parse().expect("valid default primary DNS"),
                "8.8.8.8:53".parse().expect("valid default secondary DNS"),
            ],
            max_concurrent_scans: 8,
            cache_max_entries: 2000,
            cache_ttl_secs: 300,
            scan_timeout_secs: 10,
            connect_timeout_secs: 3,
            request_timeout_secs: 5,
            rate_limit_per_min: 30,
        }
    }
}

impl AppConfig {
    /// Load configuration from process environment variables, falling back to defaults.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Load configuration using a custom key-lookup function (used in unit tests).
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();

        if let Some(raw) = non_empty(&lookup("XRAY_BIND")) {
            cfg.bind_addr = raw.parse().map_err(|e: std::net::AddrParseError| {
                ConfigError::InvalidSocketAddr {
                    var: "XRAY_BIND",
                    value: raw.to_owned(),
                    reason: e.to_string(),
                }
            })?;
        }

        if let Some(raw) = lookup("XRAY_BLOCKED_IPS") {
            cfg.blocked_ips = parse_csv(&raw)
                .map(|item| {
                    item.parse::<IpAddr>()
                        .map_err(|e| ConfigError::InvalidIpAddr {
                            var: "XRAY_BLOCKED_IPS",
                            value: item.to_owned(),
                            reason: e.to_string(),
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
        }

        if let Some(raw) = lookup("XRAY_SELF_ALLOWLIST") {
            cfg.self_allowlist = parse_csv(&raw).map(|s| s.to_ascii_lowercase()).collect();
        }

        if let Some(raw) = non_empty(&lookup("XRAY_DNS_SERVERS")) {
            cfg.dns_servers = parse_csv(raw)
                .map(|item| {
                    item.parse::<SocketAddr>()
                        .map_err(|e| ConfigError::InvalidSocketAddr {
                            var: "XRAY_DNS_SERVERS",
                            value: item.to_owned(),
                            reason: e.to_string(),
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
        }

        if let Some(raw) = non_empty(&lookup("XRAY_MAX_CONCURRENT_SCANS")) {
            cfg.max_concurrent_scans = parse_nonzero_usize("XRAY_MAX_CONCURRENT_SCANS", raw)?;
        }

        if let Some(raw) = non_empty(&lookup("XRAY_CACHE_MAX_ENTRIES")) {
            cfg.cache_max_entries = parse_nonzero_usize("XRAY_CACHE_MAX_ENTRIES", raw)?;
        }

        if let Some(raw) = non_empty(&lookup("XRAY_CACHE_TTL_SECS")) {
            cfg.cache_ttl_secs = parse_u64("XRAY_CACHE_TTL_SECS", raw)?;
        }

        if let Some(raw) = non_empty(&lookup("XRAY_SCAN_TIMEOUT_SECS")) {
            cfg.scan_timeout_secs = parse_nonzero_u64("XRAY_SCAN_TIMEOUT_SECS", raw)?;
        }

        if let Some(raw) = non_empty(&lookup("XRAY_CONNECT_TIMEOUT_SECS")) {
            cfg.connect_timeout_secs = parse_nonzero_u64("XRAY_CONNECT_TIMEOUT_SECS", raw)?;
        }

        if let Some(raw) = non_empty(&lookup("XRAY_REQUEST_TIMEOUT_SECS")) {
            cfg.request_timeout_secs = parse_nonzero_u64("XRAY_REQUEST_TIMEOUT_SECS", raw)?;
        }

        if let Some(raw) = non_empty(&lookup("XRAY_RATE_LIMIT_PER_MIN")) {
            cfg.rate_limit_per_min = parse_u32("XRAY_RATE_LIMIT_PER_MIN", raw)?;
        }

        Ok(cfg)
    }
}

fn non_empty(val: &Option<String>) -> Option<&str> {
    val.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn parse_csv(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(',').map(str::trim).filter(|s| !s.is_empty())
}

fn parse_u32(var: &'static str, raw: &str) -> Result<u32, ConfigError> {
    raw.parse::<u32>().map_err(|e| ConfigError::InvalidNumber {
        var,
        value: raw.to_owned(),
        reason: e.to_string(),
    })
}

fn parse_u64(var: &'static str, raw: &str) -> Result<u64, ConfigError> {
    raw.parse::<u64>().map_err(|e| ConfigError::InvalidNumber {
        var,
        value: raw.to_owned(),
        reason: e.to_string(),
    })
}

fn parse_nonzero_u64(var: &'static str, raw: &str) -> Result<u64, ConfigError> {
    let val = parse_u64(var, raw)?;
    if val == 0 {
        return Err(ConfigError::ZeroNotAllowed { var });
    }
    Ok(val)
}

fn parse_nonzero_usize(var: &'static str, raw: &str) -> Result<usize, ConfigError> {
    let val = raw
        .parse::<usize>()
        .map_err(|e| ConfigError::InvalidNumber {
            var,
            value: raw.to_owned(),
            reason: e.to_string(),
        })?;
    if val == 0 {
        return Err(ConfigError::ZeroNotAllowed { var });
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup_from<'a>(map: &'a HashMap<&'a str, &'a str>) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| map.get(key).map(|v| (*v).to_owned())
    }

    #[test]
    fn defaults_when_env_is_empty() {
        let map = HashMap::new();
        let cfg = AppConfig::from_lookup(lookup_from(&map)).expect("default config");
        assert_eq!(cfg, AppConfig::default());
        assert!(cfg.blocked_ips.is_empty());
        assert!(cfg.self_allowlist.is_empty());
        assert_eq!(cfg.max_concurrent_scans, 8);
    }

    #[test]
    fn valid_overrides_and_normalization() {
        let map = HashMap::from([
            ("XRAY_BIND", "0.0.0.0:9000"),
            ("XRAY_BLOCKED_IPS", " 203.0.113.10 , , 198.51.100.5 "),
            (
                "XRAY_SELF_ALLOWLIST",
                " Example.COM , , sub.BadTrip.Software ",
            ),
            ("XRAY_DNS_SERVERS", "9.9.9.9:53"),
            ("XRAY_MAX_CONCURRENT_SCANS", "16"),
            ("XRAY_CACHE_MAX_ENTRIES", "500"),
            ("XRAY_CACHE_TTL_SECS", "0"),
            ("XRAY_SCAN_TIMEOUT_SECS", "15"),
            ("XRAY_CONNECT_TIMEOUT_SECS", "4"),
            ("XRAY_REQUEST_TIMEOUT_SECS", "6"),
            ("XRAY_RATE_LIMIT_PER_MIN", "60"),
        ]);

        let cfg = AppConfig::from_lookup(lookup_from(&map)).expect("valid overrides");
        assert_eq!(cfg.bind_addr, "0.0.0.0:9000".parse::<SocketAddr>().unwrap());
        assert_eq!(
            cfg.blocked_ips,
            vec![
                "203.0.113.10".parse::<IpAddr>().unwrap(),
                "198.51.100.5".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(
            cfg.self_allowlist,
            vec!["example.com".to_owned(), "sub.badtrip.software".to_owned()]
        );
        assert_eq!(
            cfg.dns_servers,
            vec!["9.9.9.9:53".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(cfg.max_concurrent_scans, 16);
        assert_eq!(cfg.cache_max_entries, 500);
        assert_eq!(cfg.cache_ttl_secs, 0);
        assert_eq!(cfg.scan_timeout_secs, 15);
        assert_eq!(cfg.connect_timeout_secs, 4);
        assert_eq!(cfg.request_timeout_secs, 6);
        assert_eq!(cfg.rate_limit_per_min, 60);
    }

    #[test]
    fn empty_csv_vars_yield_empty_vecs() {
        let map = HashMap::from([("XRAY_BLOCKED_IPS", "  ,  "), ("XRAY_SELF_ALLOWLIST", "")]);
        let cfg = AppConfig::from_lookup(lookup_from(&map)).expect("empty csv");
        assert!(cfg.blocked_ips.is_empty());
        assert!(cfg.self_allowlist.is_empty());
    }

    #[test]
    fn rejects_invalid_bind_and_ip_and_zero_limits() {
        let bad_bind = HashMap::from([("XRAY_BIND", "not-a-socket")]);
        assert!(matches!(
            AppConfig::from_lookup(lookup_from(&bad_bind)),
            Err(ConfigError::InvalidSocketAddr {
                var: "XRAY_BIND",
                ..
            })
        ));

        let bad_ip = HashMap::from([("XRAY_BLOCKED_IPS", "999.999.999.999")]);
        assert!(matches!(
            AppConfig::from_lookup(lookup_from(&bad_ip)),
            Err(ConfigError::InvalidIpAddr {
                var: "XRAY_BLOCKED_IPS",
                ..
            })
        ));

        let bad_num = HashMap::from([("XRAY_SCAN_TIMEOUT_SECS", "abc")]);
        assert!(matches!(
            AppConfig::from_lookup(lookup_from(&bad_num)),
            Err(ConfigError::InvalidNumber {
                var: "XRAY_SCAN_TIMEOUT_SECS",
                ..
            })
        ));

        let zero_limit = HashMap::from([("XRAY_MAX_CONCURRENT_SCANS", "0")]);
        assert!(matches!(
            AppConfig::from_lookup(lookup_from(&zero_limit)),
            Err(ConfigError::ZeroNotAllowed {
                var: "XRAY_MAX_CONCURRENT_SCANS"
            })
        ));
    }
}
