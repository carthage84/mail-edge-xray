//! In-memory LRU + TTL scan cache and concurrency semaphore.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

use crate::model::ScanReport;

struct CacheEntry {
    report: ScanReport,
    expires_at: Instant,
    last_accessed: u64,
}

/// Thread-safe LRU+TTL cache paired with a concurrency semaphore for outbound scans.
pub struct ScanCache {
    max_entries: usize,
    ttl: Duration,
    entries: Mutex<HashMap<String, CacheEntry>>,
    access_seq: Mutex<u64>,
    semaphore: Arc<Semaphore>,
}

impl ScanCache {
    /// Creates a new `ScanCache` with capacity `max_entries`, `ttl`, and `max_concurrent_scans`.
    pub fn new(max_entries: usize, ttl: Duration, max_concurrent_scans: usize) -> Self {
        Self {
            max_entries,
            ttl,
            entries: Mutex::new(HashMap::new()),
            access_seq: Mutex::new(0),
            semaphore: Arc::new(Semaphore::new(max_concurrent_scans.max(1))),
        }
    }

    /// Acquires a concurrency permit for running an outbound scan.
    pub async fn acquire_permit(&self) -> Result<OwnedSemaphorePermit, AcquireError> {
        self.semaphore.clone().acquire_owned().await
    }

    /// Returns a cached report with `cached = true` if present and not expired.
    pub fn get(&self, domain: &str) -> Option<ScanReport> {
        if self.ttl.is_zero() || self.max_entries == 0 {
            return None;
        }

        let key = domain.to_ascii_lowercase();
        let now = Instant::now();
        let mut map = self.entries.lock().expect("cache mutex poisoned");

        if let Some(entry) = map.get_mut(&key) {
            if entry.expires_at > now {
                entry.last_accessed = self.next_seq();
                let mut report = entry.report.clone();
                report.cached = true;
                return Some(report);
            }
            map.remove(&key);
        }

        None
    }

    /// Inserts or updates a report in the cache, evicting expired or LRU entries if full.
    pub fn insert(&self, domain: &str, mut report: ScanReport) {
        if self.ttl.is_zero() || self.max_entries == 0 {
            return;
        }

        report.cached = false;
        let key = domain.to_ascii_lowercase();
        let now = Instant::now();
        let seq = self.next_seq();
        let mut map = self.entries.lock().expect("cache mutex poisoned");

        if !map.contains_key(&key) && map.len() >= self.max_entries {
            map.retain(|_, v| v.expires_at > now);
            while map.len() >= self.max_entries {
                if let Some(lru_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.last_accessed)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&lru_key);
                } else {
                    break;
                }
            }
        }

        map.insert(
            key,
            CacheEntry {
                report,
                expires_at: now + self.ttl,
                last_accessed: seq,
            },
        );
    }

    /// Returns the number of entries currently stored in the cache.
    pub fn len(&self) -> usize {
        self.entries.lock().expect("cache mutex poisoned").len()
    }

    /// Returns `true` if the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn next_seq(&self) -> u64 {
        let mut seq = self.access_seq.lock().expect("seq mutex poisoned");
        *seq += 1;
        *seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CaaReport, CacheInfo, DkimReport, DmarcReport, DnsReport, Grade, HeaderCheck, HttpReport,
        MtaStsReport, Score, SecurityHeaders, ServerHeaders, SpfReport,
    };
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn sample_report(domain: &str) -> ScanReport {
        ScanReport {
            domain: domain.to_owned(),
            scanned_at: Utc::now(),
            cached: false,
            duration_ms: 42,
            score: Score {
                grade: Grade::A,
                errors: 0,
                warnings: 0,
                passed: 12,
            },
            dns: DnsReport {
                mx: vec![],
                detected_mail_provider: "None".to_owned(),
                spf: SpfReport {
                    records_found: 0,
                    raw: None,
                    total_lookups: 0,
                    void_lookups: 0,
                    all_qualifier: None,
                    tree: None,
                    issues: vec![],
                },
                dmarc: DmarcReport {
                    found: false,
                    records_found: 0,
                    raw: None,
                    tags: BTreeMap::new(),
                    inherited_from: None,
                    issues: vec![],
                },
                dkim: DkimReport {
                    note: String::new(),
                    probed: vec![],
                    issues: vec![],
                },
                caa: CaaReport {
                    found: false,
                    records: vec![],
                    inherited_from: None,
                    issues: vec![],
                },
                mta_sts: MtaStsReport {
                    found: false,
                    id: None,
                    raw: None,
                    tls_rpt_found: false,
                    tls_rpt_raw: None,
                    issues: vec![],
                },
                issues: vec![],
            },
            http: HttpReport {
                redirect_chain: vec![],
                www_status: None,
                tls: None,
                server_headers: ServerHeaders {
                    server: None,
                    x_powered_by: None,
                },
                security_headers: SecurityHeaders {
                    hsts: HeaderCheck {
                        present: false,
                        value: None,
                    },
                    nosniff: HeaderCheck {
                        present: false,
                        value: None,
                    },
                    frame_protection: HeaderCheck {
                        present: false,
                        value: None,
                    },
                    referrer_policy: HeaderCheck {
                        present: false,
                        value: None,
                    },
                    permissions_policy: HeaderCheck {
                        present: false,
                        value: None,
                    },
                },
                cache: CacheInfo {
                    cache_control: None,
                    cf_cache_status: None,
                    detected_cdn: None,
                    x_cache: None,
                    sets_cookie_on_home: false,
                },
                origin_leak_warning: None,
                issues: vec![],
            },
            fixes: vec![],
        }
    }

    #[test]
    fn cache_hit_sets_cached_flag_and_evicts_lru() {
        let cache = ScanCache::new(2, Duration::from_secs(60), 4);
        cache.insert("a.com", sample_report("a.com"));
        cache.insert("b.com", sample_report("b.com"));

        // Touch a.com so b.com becomes LRU.
        let hit = cache.get("A.COM").expect("cache hit");
        assert!(hit.cached);
        assert_eq!(hit.domain, "a.com");

        cache.insert("c.com", sample_report("c.com"));
        assert!(cache.get("b.com").is_none(), "b.com should be LRU-evicted");
        assert!(cache.get("a.com").is_some());
        assert!(cache.get("c.com").is_some());
    }

    #[tokio::test]
    async fn cache_expires_after_ttl_and_zero_ttl_disables() {
        let short = ScanCache::new(10, Duration::from_millis(20), 2);
        short.insert("ttl.com", sample_report("ttl.com"));
        assert!(short.get("ttl.com").is_some());
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(short.get("ttl.com").is_none());

        let disabled = ScanCache::new(10, Duration::ZERO, 2);
        disabled.insert("off.com", sample_report("off.com"));
        assert!(disabled.is_empty());
        assert!(disabled.get("off.com").is_none());
    }

    #[tokio::test]
    async fn semaphore_limits_concurrent_permits() {
        let cache = ScanCache::new(10, Duration::from_secs(60), 2);
        let p1 = cache.acquire_permit().await.unwrap();
        let p2 = cache.acquire_permit().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(15), cache.acquire_permit())
                .await
                .is_err()
        );
        drop(p1);
        drop(p2);
        assert!(cache.acquire_permit().await.is_ok());
    }
}
