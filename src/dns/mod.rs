//! Asynchronous DNS lookup abstraction and Hickory resolver implementation.

pub mod dkim;
pub mod dmarc;
pub mod mx;
pub mod spf;
pub mod transport;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use hickory_resolver::Resolver;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use thiserror::Error;

use crate::model::MxRecord;

/// Errors returned by DNS lookups.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DnsError {
    #[error("domain does not exist (NXDOMAIN)")]
    NxDomain,

    #[error("no records found for requested type (NODATA)")]
    NoData,

    #[error("DNS lookup failed: {0}")]
    LookupFailed(String),
}

/// Abstract asynchronous DNS lookup interface (implemented by HickoryDns and test mocks).
#[async_trait]
pub trait DnsLookup: Send + Sync {
    async fn txt(&self, domain: &str) -> Result<Vec<String>, DnsError>;
    async fn mx(&self, domain: &str) -> Result<Vec<MxRecord>, DnsError>;
    async fn ips(&self, domain: &str) -> Result<Vec<IpAddr>, DnsError>;
    async fn cname(&self, domain: &str) -> Result<Option<String>, DnsError>;
    async fn caa(&self, domain: &str) -> Result<Vec<String>, DnsError>;
}

/// Production DNS resolver backed by `hickory-resolver`.
#[derive(Clone)]
pub struct HickoryDns {
    resolver: TokioResolver,
    tcp_resolver: TokioResolver,
}

impl HickoryDns {
    /// Builds a resolver targeting explicit upstream DNS servers (bypassing `/etc/resolv.conf`).
    pub fn new(servers: &[SocketAddr], timeout: Duration) -> Result<Self, String> {
        if servers.is_empty() {
            return Err("at least one DNS server address is required".to_owned());
        }

        let udp_and_tcp_servers = servers
            .iter()
            .map(|addr| {
                let mut ns = NameServerConfig::udp_and_tcp(addr.ip());
                for conn in &mut ns.connections {
                    conn.port = addr.port();
                }
                ns
            })
            .collect();

        let tcp_only_servers = servers
            .iter()
            .map(|addr| {
                let mut ns = NameServerConfig::tcp(addr.ip());
                for conn in &mut ns.connections {
                    conn.port = addr.port();
                }
                ns
            })
            .collect();

        let mut opts = ResolverOpts::default();
        opts.timeout = timeout;
        opts.attempts = 2;
        opts.cache_size = 0;
        opts.edns0 = true;
        opts.try_tcp_on_error = true;
        // Avoid concurrent UDP queries racing on truncation and poisoning `disable_udp` before TCP retry.
        opts.num_concurrent_reqs = 1;

        let resolver = Resolver::builder_with_config(
            ResolverConfig::from_name_servers(udp_and_tcp_servers),
            TokioRuntimeProvider::default(),
        )
        .with_options(opts.clone())
        .build()
        .map_err(|e| e.to_string())?;

        let tcp_resolver = Resolver::builder_with_config(
            ResolverConfig::from_name_servers(tcp_only_servers),
            TokioRuntimeProvider::default(),
        )
        .with_options(opts)
        .build()
        .map_err(|e| e.to_string())?;

        Ok(Self {
            resolver,
            tcp_resolver,
        })
    }
}

#[async_trait]
impl DnsLookup for HickoryDns {
    async fn txt(&self, domain: &str) -> Result<Vec<String>, DnsError> {
        let name = fqdn(domain);
        let lookup = match self.resolver.txt_lookup(name.clone()).await {
            Ok(res) => res,
            Err(err) if should_retry_tcp(&err) => self
                .tcp_resolver
                .txt_lookup(name)
                .await
                .map_err(map_net_error)?,
            Err(err) => return Err(map_net_error(err)),
        };

        let mut records = Vec::new();
        for record in lookup.answers() {
            if let RData::TXT(txt) = &record.data {
                // RFC 7208 §3.3: concatenate multiple character-strings within a single TXT RR.
                let mut joined = String::new();
                for chunk in &txt.txt_data {
                    joined.push_str(&String::from_utf8_lossy(chunk));
                }
                records.push(joined);
            }
        }

        if records.is_empty() {
            Err(DnsError::NoData)
        } else {
            Ok(records)
        }
    }

    async fn mx(&self, domain: &str) -> Result<Vec<MxRecord>, DnsError> {
        let name = fqdn(domain);
        let lookup = match self.resolver.mx_lookup(name.clone()).await {
            Ok(res) => res,
            Err(err) if should_retry_tcp(&err) => self
                .tcp_resolver
                .mx_lookup(name)
                .await
                .map_err(map_net_error)?,
            Err(err) => return Err(map_net_error(err)),
        };

        let mut records: Vec<MxRecord> = lookup
            .answers()
            .iter()
            .filter_map(|record| {
                if let RData::MX(mx) = &record.data {
                    Some(MxRecord {
                        priority: mx.preference,
                        host: normalize_dns_name(&mx.exchange.to_string()),
                    })
                } else {
                    None
                }
            })
            .collect();

        if records.is_empty() {
            return Err(DnsError::NoData);
        }

        records.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.host.cmp(&b.host))
        });
        Ok(records)
    }

    async fn ips(&self, domain: &str) -> Result<Vec<IpAddr>, DnsError> {
        let name = fqdn(domain);
        let v4_fut = async {
            match self.resolver.ipv4_lookup(name.clone()).await {
                Ok(res) => Ok(res),
                Err(err) if should_retry_tcp(&err) => {
                    self.tcp_resolver.ipv4_lookup(name.clone()).await
                }
                Err(err) => Err(err),
            }
        };
        let v6_fut = async {
            match self.resolver.ipv6_lookup(name.clone()).await {
                Ok(res) => Ok(res),
                Err(err) if should_retry_tcp(&err) => {
                    self.tcp_resolver.ipv6_lookup(name.clone()).await
                }
                Err(err) => Err(err),
            }
        };
        let (v4_res, v6_res) = tokio::join!(v4_fut, v6_fut);

        let mut ips = Vec::new();
        let mut errs = Vec::new();

        match v4_res {
            Ok(lookup) => {
                for record in lookup.answers() {
                    if let RData::A(a) = &record.data {
                        ips.push(IpAddr::V4(a.0));
                    }
                }
            }
            Err(e) => errs.push(map_net_error(e)),
        }

        match v6_res {
            Ok(lookup) => {
                for record in lookup.answers() {
                    if let RData::AAAA(aaaa) = &record.data {
                        ips.push(IpAddr::V6(aaaa.0));
                    }
                }
            }
            Err(e) => errs.push(map_net_error(e)),
        }

        if !ips.is_empty() {
            return Ok(ips);
        }

        if errs.iter().all(|e| matches!(e, DnsError::NxDomain)) && !errs.is_empty() {
            return Err(DnsError::NxDomain);
        }

        if let Some(failed) = errs
            .iter()
            .find(|e| matches!(e, DnsError::LookupFailed(_)))
            .cloned()
        {
            return Err(failed);
        }

        Err(DnsError::NoData)
    }

    async fn cname(&self, domain: &str) -> Result<Option<String>, DnsError> {
        let name = fqdn(domain);
        let lookup_res = match self.resolver.lookup(name.clone(), RecordType::CNAME).await {
            Ok(res) => Ok(res),
            Err(err) if should_retry_tcp(&err) => {
                self.tcp_resolver.lookup(name, RecordType::CNAME).await
            }
            Err(err) => Err(err),
        };
        match lookup_res {
            Ok(lookup) => {
                for record in lookup.answers() {
                    if let RData::CNAME(cname) = &record.data {
                        return Ok(Some(normalize_dns_name(&cname.0.to_string())));
                    }
                }
                Ok(None)
            }
            Err(err) => match map_net_error(err) {
                DnsError::NxDomain | DnsError::NoData => Ok(None),
                other => Err(other),
            },
        }
    }

    async fn caa(&self, domain: &str) -> Result<Vec<String>, DnsError> {
        let name = fqdn(domain);
        let lookup = match self.resolver.lookup(name.clone(), RecordType::CAA).await {
            Ok(res) => res,
            Err(err) if should_retry_tcp(&err) => self
                .tcp_resolver
                .lookup(name, RecordType::CAA)
                .await
                .map_err(map_net_error)?,
            Err(err) => return Err(map_net_error(err)),
        };

        let records: Vec<String> = lookup
            .answers()
            .iter()
            .filter_map(|record| {
                if let RData::CAA(caa) = &record.data {
                    Some(caa.to_string())
                } else {
                    None
                }
            })
            .collect();

        if records.is_empty() {
            Err(DnsError::NoData)
        } else {
            Ok(records)
        }
    }
}

fn should_retry_tcp(err: &NetError) -> bool {
    matches!(err, NetError::Truncated)
        || err.to_string().to_ascii_lowercase().contains("truncated")
}

fn fqdn(domain: &str) -> String {
    let trimmed = domain.trim();
    if trimmed.ends_with('.') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.")
    }
}

fn normalize_dns_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn map_net_error(err: NetError) -> DnsError {
    if err.is_nx_domain() {
        DnsError::NxDomain
    } else if err.is_no_records_found() {
        DnsError::NoData
    } else {
        DnsError::LookupFailed(err.to_string())
    }
}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Deterministic in-memory DNS responder for offline unit tests.
    #[derive(Default)]
    pub struct MockDns {
        txt: HashMap<String, Result<Vec<String>, DnsError>>,
        mx: HashMap<String, Result<Vec<MxRecord>, DnsError>>,
        ips: HashMap<String, Result<Vec<IpAddr>, DnsError>>,
        cname: HashMap<String, Result<Option<String>, DnsError>>,
        caa: HashMap<String, Result<Vec<String>, DnsError>>,
        queries: AtomicUsize,
    }

    impl MockDns {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn with_txt(mut self, domain: &str, records: Vec<&str>) -> Self {
            self.txt.insert(
                domain.to_ascii_lowercase(),
                Ok(records.into_iter().map(str::to_owned).collect()),
            );
            self
        }

        pub fn with_txt_err(mut self, domain: &str, err: DnsError) -> Self {
            self.txt.insert(domain.to_ascii_lowercase(), Err(err));
            self
        }

        pub fn with_mx(mut self, domain: &str, records: Vec<MxRecord>) -> Self {
            self.mx.insert(domain.to_ascii_lowercase(), Ok(records));
            self
        }

        pub fn with_mx_err(mut self, domain: &str, err: DnsError) -> Self {
            self.mx.insert(domain.to_ascii_lowercase(), Err(err));
            self
        }

        pub fn with_ips(mut self, domain: &str, ips: Vec<IpAddr>) -> Self {
            self.ips.insert(domain.to_ascii_lowercase(), Ok(ips));
            self
        }

        pub fn with_ips_err(mut self, domain: &str, err: DnsError) -> Self {
            self.ips.insert(domain.to_ascii_lowercase(), Err(err));
            self
        }

        pub fn with_cname(mut self, domain: &str, target: Option<&str>) -> Self {
            self.cname.insert(
                domain.to_ascii_lowercase(),
                Ok(target.map(str::to_ascii_lowercase)),
            );
            self
        }

        pub fn with_caa(mut self, domain: &str, records: Vec<&str>) -> Self {
            self.caa.insert(
                domain.to_ascii_lowercase(),
                Ok(records.into_iter().map(str::to_owned).collect()),
            );
            self
        }

        pub fn query_count(&self) -> usize {
            self.queries.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl DnsLookup for MockDns {
        async fn txt(&self, domain: &str) -> Result<Vec<String>, DnsError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            self.txt
                .get(&domain.to_ascii_lowercase())
                .cloned()
                .unwrap_or(Err(DnsError::NxDomain))
        }

        async fn mx(&self, domain: &str) -> Result<Vec<MxRecord>, DnsError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            self.mx
                .get(&domain.to_ascii_lowercase())
                .cloned()
                .unwrap_or(Err(DnsError::NoData))
        }

        async fn ips(&self, domain: &str) -> Result<Vec<IpAddr>, DnsError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            self.ips
                .get(&domain.to_ascii_lowercase())
                .cloned()
                .unwrap_or(Err(DnsError::NoData))
        }

        async fn cname(&self, domain: &str) -> Result<Option<String>, DnsError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            self.cname
                .get(&domain.to_ascii_lowercase())
                .cloned()
                .unwrap_or(Ok(None))
        }

        async fn caa(&self, domain: &str) -> Result<Vec<String>, DnsError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            self.caa
                .get(&domain.to_ascii_lowercase())
                .cloned()
                .unwrap_or(Err(DnsError::NoData))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hickory_dns_constructs_with_custom_servers() {
        let servers = vec!["1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()];
        let dns = HickoryDns::new(&servers, Duration::from_secs(3));
        assert!(dns.is_ok());

        let empty: Vec<SocketAddr> = vec![];
        assert!(HickoryDns::new(&empty, Duration::from_secs(3)).is_err());
    }

    #[tokio::test]
    async fn mock_dns_tracks_queries_and_is_case_insensitive() {
        let mock = mock::MockDns::new()
            .with_txt("Example.COM", vec!["v=spf1 -all"])
            .with_cname("s1._domainkey.example.com", Some("s1.dkim.example.net"));

        assert_eq!(
            mock.txt("example.com").await.unwrap(),
            vec!["v=spf1 -all".to_owned()]
        );
        assert_eq!(
            mock.cname("S1._DOMAINKEY.example.com").await.unwrap(),
            Some("s1.dkim.example.net".to_owned())
        );
        assert_eq!(mock.txt("missing.test").await, Err(DnsError::NxDomain));
        assert_eq!(mock.query_count(), 3);
    }
}
