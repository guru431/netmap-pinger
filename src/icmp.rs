//! One echo per approved address. Manual diagnostics continue to stream the OS utilities.
use crate::monitor::Sample;
use std::{net::IpAddr, time::Duration};

fn down() -> Sample {
    Sample::new("down", None, "Нет ответа ICMP")
}

#[cfg(windows)]
async fn native(ip: IpAddr, deadline: Duration) -> Option<Sample> {
    use ping_rs::{IpStatus, PingError};
    // The blocking IP Helper API owns the buffers until it returns, including on timeout.
    let result =
        tokio::task::spawn_blocking(move || ping_rs::send_ping(&ip, deadline, &[0; 32], None))
            .await
            .ok()?;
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
async fn native(ip: IpAddr, deadline: Duration) -> Option<Sample> {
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

pub async fn ping(ip: IpAddr, seconds: f64) -> Sample {
    #[cfg(any(windows, target_os = "linux"))]
    if let Some(sample) = native(ip, Duration::from_secs_f64(seconds)).await {
        return sample;
    }
    crate::diagnostics::ping(ip, seconds).await
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires local ICMP for IPv4 and IPv6"]
    async fn native_loopback() {
        for ip in ["127.0.0.1", "::1"] {
            let sample = native(ip.parse().unwrap(), Duration::from_secs(2))
                .await
                .expect("native ICMP unavailable");
            assert_eq!(sample.status, "up", "{ip}");
            assert!(sample.rtt_ms.is_some());
        }
    }
}
