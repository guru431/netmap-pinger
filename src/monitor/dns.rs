//! Share DNS answers, never policy decisions. A timed-out caller must not release
//! a resolver slot before the operating system call has actually returned.
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    sync::{Semaphore, watch},
    time::timeout,
};

const CAPACITY: usize = 1024;
type Answer = Option<IpAddr>;

fn select(answers: impl Iterator<Item = SocketAddr>) -> Answer {
    answers
        .filter(|a| !matches!(a, SocketAddr::V6(v) if v.scope_id()!=0))
        .min_by_key(|a| a.is_ipv6())
        .map(|a| a.ip())
}

pub async fn resolve(name: &str, secs: f64, limit: Arc<Semaphore>) -> Answer {
    if let Ok(ip) = name.parse() {
        return Some(ip);
    }
    let name = name.to_owned();
    system_lookup(secs, limit, move || {
        select((name.as_str(), 0).to_socket_addrs().ok()?)
    })
    .await
}

async fn system_lookup(
    secs: f64,
    limit: Arc<Semaphore>,
    lookup: impl FnOnce() -> Answer + Send + 'static,
) -> Answer {
    timeout(Duration::from_secs_f64(secs), async move {
        let permit = limit.acquire_owned().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _slot = permit;
            lookup()
        })
        .await
        .ok()?
    })
    .await
    .ok()?
}

#[derive(Default)]
struct Records {
    ready: HashMap<String, (Instant, Answer)>,
    order: VecDeque<String>,
    pending: HashMap<String, watch::Receiver<Answer>>,
}

#[derive(Default)]
pub struct DnsCache(Mutex<Records>);

struct Lookup<'a> {
    cache: &'a DnsCache,
    name: &'a str,
    sender: watch::Sender<Answer>,
}

impl Drop for Lookup<'_> {
    fn drop(&mut self) {
        // A cancelled collector also wakes joiners and allows the next lookup to retry.
        self.cache.0.lock().unwrap().pending.remove(self.name);
    }
}

impl DnsCache {
    pub async fn lookup(&self, name: &str, seconds: f64, limit: Arc<Semaphore>) -> Answer {
        if let Ok(ip) = name.parse() {
            return Some(ip);
        }
        self.lookup_with(name, seconds, Instant::now, || {
            resolve(name, seconds, limit)
        })
        .await
    }

    async fn lookup_with<F: Future<Output = Answer>>(
        &self,
        name: &str,
        seconds: f64,
        clock: impl Fn() -> Instant,
        resolve: impl FnOnce() -> F,
    ) -> Answer {
        let request = {
            let mut entries = self.0.lock().unwrap();
            if let Some(&(expiry, ip)) = entries.ready.get(name) {
                if expiry > clock() {
                    return ip;
                }
                entries.ready.remove(name);
                entries.order.retain(|key| key != name);
            }
            if let Some(pending) = entries.pending.get(name) {
                Err(pending.clone())
            } else {
                let (sender, receiver) = watch::channel(None);
                entries.pending.insert(name.to_owned(), receiver);
                Ok(Lookup {
                    cache: self,
                    name,
                    sender,
                })
            }
        };
        let request = match request {
            Ok(request) => request,
            Err(mut pending) => {
                timeout(Duration::from_secs_f64(seconds), pending.changed())
                    .await
                    .ok()?
                    .ok()?;
                return *pending.borrow();
            }
        };
        let ip = resolve().await;
        let ttl = Duration::from_secs(if ip.is_some() { 30 } else { 5 });
        let mut entries = self.0.lock().unwrap();
        if entries.ready.len() == CAPACITY
            && let Some(oldest) = entries.order.pop_front()
        {
            entries.ready.remove(&oldest);
        }
        entries.order.push_back(name.to_owned());
        entries.ready.insert(name.to_owned(), (clock() + ttl, ip));
        request.sender.send_replace(ip);
        ip
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_does_not_release_the_operating_system_slot_early() {
        let slots = Arc::new(Semaphore::new(1));
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(system_lookup(30., slots.clone(), move || {
            entered.send(()).unwrap();
            wait.blocking_recv().unwrap();
            None
        }));
        started.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(slots.try_acquire().is_err());
        release.send(()).unwrap();
        let _slot = slots.acquire().await.unwrap();
    }

    #[test]
    fn scoped_addresses_are_skipped_and_ipv4_is_preferred() {
        let replies = [
            "[fe80::a%2]:0",
            "[2001:db8::1]:0",
            "192.0.2.1:0",
            "192.0.2.2:0",
        ]
        .map(|s| s.parse::<SocketAddr>().unwrap());
        assert_eq!(select(replies.iter().copied()), Some(replies[2].ip()));
        assert_eq!(select(replies[..2].iter().copied()), Some(replies[1].ip()));
        assert_eq!(select(replies[..1].iter().copied()), None);
    }

    #[tokio::test]
    async fn coalescing_expiry_and_cancelled_queries() {
        let cache = DnsCache::default();
        let start = Instant::now();
        let clock = || start;
        let ip = Some("192.0.2.1".parse().unwrap());
        let name = "fixture.test";
        {
            let wait = cache.lookup_with(name, 2., clock, std::future::pending);
            tokio::pin!(wait);
            assert!(futures_util::poll!(&mut wait).is_pending());
        }
        let first = cache.lookup_with(name, 2., clock, || async {
            tokio::task::yield_now().await;
            ip
        });
        let second = cache.lookup_with(name, 2., clock, || async { panic!("duplicate DNS") });
        assert_eq!(tokio::join!(biased; first, second), (ip, ip));
        for (elapsed, expected, answer) in [
            (29, ip, None),
            (30, None, None),
            (34, None, ip),
            (35, ip, ip),
        ] {
            let clock = || start + Duration::from_secs(elapsed);
            assert_eq!(
                cache
                    .lookup_with(name, 2., clock, || async { answer })
                    .await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn capacity_evicts_oldest_and_keeps_caching_new_names() {
        let cache = DnsCache::default();
        let start = Instant::now();
        for i in 0..=CAPACITY {
            cache
                .lookup_with(
                    &format!("host-{i}.example"),
                    1.,
                    || start,
                    || async { None },
                )
                .await;
        }
        let entries = cache.0.lock().unwrap();
        assert!(entries.pending.is_empty());
        assert_eq!(entries.ready.len(), CAPACITY);
        assert!(!entries.ready.contains_key("host-0.example"));
        assert!(
            entries
                .ready
                .contains_key(&format!("host-{CAPACITY}.example"))
        );
    }
}
