//! A single echo to an approved address, shared by collectors and manual diagnostics.
use crate::monitor::{ProbeSlots, Sample};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::process::Child;

fn down() -> Sample {
    Sample::new("down", None, "Нет ответа ICMP")
}

#[cfg(any(windows, all(test, target_os = "linux")))]
async fn blocking<T: Send + 'static>(
    slots: &Arc<impl Send + Sync + 'static>,
    operation: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    // Skip cancelled work in the queue. Once IP Helper starts, hold the
    // collector's permits or the diagnostic reservation until it returns.
    let slots = Arc::downgrade(slots);
    tokio::task::spawn_blocking(move || {
        let _slots = slots.upgrade()?;
        Some(operation())
    })
    .await
    .ok()
    .flatten()
}

#[cfg(windows)]
async fn native(
    ip: IpAddr,
    deadline: Duration,
    slots: &Arc<impl Send + Sync + 'static>,
) -> Option<Sample> {
    use ping_rs::{IpStatus, PingError};
    let result = blocking(slots, move || {
        ping_rs::send_ping(&ip, deadline, &[0; 32], None)
    })
    .await?;
    match result {
        Ok(reply) if reply.address == ip => {
            let rtt = if reply.rtt == 0 {
                0.5
            } else {
                f64::from(reply.rtt)
            };
            Some(if rtt <= deadline.as_secs_f64() * 1000. {
                Sample::new("up", Some(rtt), "")
            } else {
                down()
            })
        }
        Err(
            PingError::TimedOut
            | PingError::IpError(
                IpStatus::DestinationNetworkUnreachable
                | IpStatus::DestinationHostUnreachable
                | IpStatus::DestinationProtocolUnreachable
                | IpStatus::DestinationPortUnreachable
                | IpStatus::DestinationUnreachable
                | IpStatus::DestinationProhibited
                | IpStatus::TtlExpired
                | IpStatus::TimeExceeded,
            ),
        ) => Some(down()),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
async fn native(
    ip: IpAddr,
    deadline: Duration,
    _slots: &Arc<impl Send + Sync + 'static>,
) -> Option<Sample> {
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::{
        net::UdpSocket,
        time::{Instant, timeout},
    };
    let (domain, proto, request, reply) = if ip.is_ipv4() {
        (Domain::IPV4, Protocol::ICMPV4, 8, 0)
    } else {
        (Domain::IPV6, Protocol::ICMPV6, 128, 129)
    };
    // Linux ping sockets supply the checksum and identifier. No raw socket or capability.
    let socket = Socket::new(domain, Type::DGRAM, Some(proto)).ok()?;
    socket.set_nonblocking(true).ok()?;
    let socket = UdpSocket::from_std(socket.into()).ok()?;
    let mut packet = [0u8; 40];
    packet[0] = request;
    packet[7] = 1;
    getrandom::fill(&mut packet[8..]).ok()?;
    let start = Instant::now();
    let result = timeout(deadline, async {
        socket.send_to(&packet, (ip, 0)).await?;
        let mut buf = [0; 64];
        loop {
            let (len, peer) = socket.recv_from(&mut buf).await?;
            if peer.ip() == ip
                && len == packet.len()
                && buf[0] == reply
                && buf[1] == 0
                && buf[6..len] == packet[6..]
            {
                return Ok::<_, std::io::Error>(start.elapsed().as_secs_f64() * 1000.);
            }
        }
    })
    .await;
    match result {
        Ok(Ok(ms)) => Some(Sample::new("up", Some(ms), "")),
        Err(_) => Some(down()),
        Ok(Err(_)) => None,
    }
}

pub async fn ping(ip: IpAddr, seconds: f64, slots: Arc<ProbeSlots>) -> Sample {
    echo(ip, seconds, &slots, &mut None).await
}

pub(super) async fn echo(
    ip: IpAddr,
    seconds: f64,
    slots: &Arc<impl Send + Sync + 'static>,
    running: &mut Option<Child>,
) -> Sample {
    #[cfg(any(windows, target_os = "linux"))]
    if let Some(sample) = native(ip, Duration::from_secs_f64(seconds), slots).await {
        return sample;
    }
    crate::diagnostics::ping(ip, seconds, running).await
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;
    use tokio::sync::{Semaphore, oneshot};

    #[tokio::test]
    async fn cancelling_a_blocking_probe_preserves_global_and_owner_limits() {
        let pool = Arc::new(Semaphore::new(1));
        let owner = Arc::new(Semaphore::new(1));
        let slots = Arc::new((
            pool.clone().acquire_owned().await.unwrap(),
            Some(owner.clone().acquire_owned().await.unwrap()),
        ));
        let (entered, started) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let task = tokio::spawn(async move {
            blocking(&slots, move || {
                entered.send(()).unwrap();
                wait.blocking_recv().unwrap();
            })
            .await
        });
        started.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(pool.try_acquire().is_err() && owner.try_acquire().is_err());
        release.send(()).unwrap();
        let _pool_slot = pool.acquire().await.unwrap();
        let _owner_slot = owner.acquire().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires local ICMP for IPv4 and IPv6"]
    async fn native_loopback() {
        for ip in ["127.0.0.1", "::1"] {
            let slots: Arc<ProbeSlots> = Arc::new((
                Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap(),
                None,
            ));
            let sample = native(ip.parse().unwrap(), Duration::from_secs(2), &slots)
                .await
                .expect("native ICMP unavailable");
            assert_eq!(sample.status, "up", "{ip}");
            assert!(sample.rtt_ms.is_some());
        }
    }
}
