//! Per-source and global request limits for passkey and directory routes.
//! Kept as router middleware so an edge service can replace it later.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderName, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

const MAX_SOURCES: usize = 10_000;

/// `requests` may arrive at once; the allowance then refills evenly over `window`.
#[derive(Clone, Copy)]
pub(super) struct Quota {
    pub requests: u32,
    pub window: Duration,
}

impl Quota {
    /// Returns the next theoretical arrival time, or how long to wait.
    fn admit(self, previous: Option<Instant>, now: Instant) -> Result<Instant, Duration> {
        let interval = self.window / self.requests;
        let arrival = previous.map_or(now, |previous| previous.max(now));
        let ahead = arrival - now;
        let tolerance = self.window - interval;
        if ahead > tolerance {
            Err(ahead - tolerance)
        } else {
            Ok(arrival + interval)
        }
    }
}

struct Usage<K> {
    global: Option<Instant>,
    sources: HashMap<K, Instant>,
}

pub(super) struct Limiter<K = IpAddr> {
    per_source: Quota,
    global: Quota,
    capacity: usize,
    usage: Mutex<Usage<K>>,
}

impl<K: Copy + Eq + std::hash::Hash> Limiter<K> {
    pub(super) fn new(per_source: Quota, global: Quota) -> Self {
        Self {
            per_source,
            global,
            capacity: MAX_SOURCES,
            usage: Mutex::new(Usage {
                global: None,
                sources: HashMap::new(),
            }),
        }
    }

    /// A rejected request consumes neither allowance, so one noisy source
    /// cannot drain the global one.
    pub(super) fn check(&self, source: K, now: Instant) -> Result<(), Duration> {
        // A poisoned lock still holds usable counters.
        let mut usage = self
            .usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = self
            .per_source
            .admit(usage.sources.get(&source).copied(), now)?;
        let global = self.global.admit(usage.global, now)?;
        if usage.sources.len() >= self.capacity && !usage.sources.contains_key(&source) {
            usage.sources.retain(|_, arrival| *arrival > now);
            if usage.sources.len() >= self.capacity {
                let oldest = usage
                    .sources
                    .iter()
                    .min_by_key(|(_, arrival)| **arrival)
                    .map(|(source, _)| *source);
                if let Some(oldest) = oldest {
                    usage.sources.remove(&oldest);
                }
            }
        }
        usage.sources.insert(source, next);
        usage.global = Some(global);
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct Gate {
    pub limiter: Arc<Limiter>,
    pub client_ip_header: Option<HeaderName>,
}

/// The address a request is counted against. A configured header is trusted
/// as written, so it must be set by a proxy that clients cannot bypass.
fn source(request: &Request, client_ip_header: Option<&HeaderName>) -> IpAddr {
    let forwarded = client_ip_header.and_then(|name| {
        let mut values = request.headers().get_all(name).iter();
        match (values.next(), values.next()) {
            (Some(value), None) => value.to_str().ok()?.trim().parse::<IpAddr>().ok(),
            _ => None,
        }
    });
    let address = forwarded
        .or_else(|| {
            request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(peer)| peer.ip())
        })
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    match address.to_canonical() {
        // One IPv6 subscriber usually holds a whole /64.
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from(u128::from(address) & (!0_u128 << 64))),
        address => address,
    }
}

pub(super) async fn limit(State(gate): State<Gate>, request: Request, next: Next) -> Response {
    let source = source(&request, gate.client_ip_header.as_ref());
    match gate.limiter.check(source, Instant::now()) {
        Ok(()) => next.run(request).await,
        Err(wait) => retry_after(wait),
    }
}

pub(super) fn retry_after(wait: Duration) -> Response {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, HeaderValue::from(seconds))],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn quota(requests: u32) -> Quota {
        Quota {
            requests,
            window: Duration::from_secs(60),
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    #[test]
    fn a_source_recovers_one_request_per_interval() {
        let limiter = Limiter::new(quota(2), quota(100));
        let now = Instant::now();
        assert_eq!(limiter.check(ip(1), now), Ok(()));
        assert_eq!(limiter.check(ip(1), now), Ok(()));
        assert_eq!(limiter.check(ip(1), now), Err(Duration::from_secs(30)));
        assert_eq!(limiter.check(ip(1), now + Duration::from_secs(30)), Ok(()));
    }

    #[test]
    fn rejected_requests_do_not_drain_the_global_allowance() {
        let limiter = Limiter::new(quota(1), quota(2));
        let now = Instant::now();
        assert_eq!(limiter.check(ip(1), now), Ok(()));
        for _ in 0..10 {
            assert!(limiter.check(ip(1), now).is_err());
        }
        assert_eq!(limiter.check(ip(2), now), Ok(()));
        assert!(limiter.check(ip(3), now).is_err());
    }

    #[test]
    fn the_source_table_stays_bounded_and_accepts_new_sources() {
        let mut limiter = Limiter::new(quota(2), quota(100));
        limiter.capacity = 2;
        let now = Instant::now();
        for last in 1..=5 {
            assert_eq!(limiter.check(ip(last), now), Ok(()));
        }
        assert_eq!(limiter.usage.lock().unwrap().sources.len(), 2);
    }

    #[test]
    fn source_uses_the_peer_unless_a_header_is_configured() {
        let name = HeaderName::from_static("cf-connecting-ip");
        let mut request = Request::new(Body::empty());
        request
            .headers_mut()
            .insert(name.clone(), HeaderValue::from_static("198.51.100.7"));
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip(1), 1)));
        assert_eq!(source(&request, None), ip(1));
        assert_eq!(
            source(&request, Some(&name)),
            IpAddr::from([198, 51, 100, 7])
        );
        request
            .headers_mut()
            .append(name.clone(), HeaderValue::from_static("198.51.100.8"));
        assert_eq!(source(&request, Some(&name)), ip(1));
    }

    #[test]
    fn ipv6_sources_are_grouped_by_prefix() {
        let at = |address: &str| {
            let mut request = Request::new(Body::empty());
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(address.parse().unwrap(), 1)));
            source(&request, None)
        };
        assert_eq!(at("2001:db8:0:1::1"), at("2001:db8:0:1:ffff::2"));
        assert_ne!(at("2001:db8:0:1::1"), at("2001:db8:0:2::1"));
        assert_eq!(at("::ffff:192.0.2.1"), ip(1));
    }
}
