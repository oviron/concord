//! The UDP workloads: windowed echoes, a single ping and short sessions.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::Range;
use std::time::{Duration, Instant};

use crate::load::{Ctx, Io, Metrics, Windows, costs, io, latency_metrics};
use crate::socks::{Entry, Udp};
use crate::stats;

const LOSS_AFTER: Duration = Duration::from_millis(250);

/// What one UDP flow counted inside the measured window.
#[derive(Default)]
struct Tally {
    sent: u64,
    received: u64,
    lost: u64,
    rtts: Vec<u64>,
}

/// `flows` UDP flows, each with `window` packets of `size` bytes in flight; one missing for
/// `LOSS_AFTER` counts as lost and frees its slot.
pub(crate) async fn run(ctx: &Ctx, size: usize, window: usize, flows: usize) -> Io<Metrics> {
    let size = size.max(16);
    let mut opened = Vec::with_capacity(flows);
    for _ in 0..flows {
        let flow = Udp::open(ctx.entry, ctx.at(ctx.ports.udp))
            .await
            .map_err(io("udp associate"))?;
        opened.push(flow);
    }
    let measure_from = Instant::now() + ctx.warmup;
    let end = measure_from + ctx.duration;
    let tasks: Vec<_> = opened
        .into_iter()
        .map(|flow| tokio::spawn(exchange(flow, size, window, measure_from..end)))
        .collect();
    tokio::time::sleep_until(measure_from.into()).await;
    let windows = Windows::open(ctx.pids);
    tokio::time::sleep_until(end.into()).await;
    let closed = windows.close();
    let mut tallies = Vec::with_capacity(flows);
    for task in tasks {
        tallies.push(task.await.map_err(|e| format!("udp flow: {e}"))??);
    }
    let elapsed = ctx.duration.as_secs_f64();
    let received: u64 = tallies.iter().map(|t| t.received).sum();
    if received == 0 {
        return Err("no UDP packet came back".into());
    }
    let sent: u64 = tallies.iter().map(|t| t.sent).sum();
    let lost: u64 = tallies.iter().map(|t| t.lost).sum();
    let per_flow: Vec<f64> = tallies
        .iter()
        .map(|t| (t.received * size as u64) as f64 * 8.0 / 1e6 / elapsed)
        .collect();
    let mut rtts: Vec<u64> = tallies.into_iter().flat_map(|t| t.rtts).collect();
    let mut m = Metrics::new();
    let bytes = received * size as u64;
    m.insert("mbps".into(), bytes as f64 * 8.0 / 1e6 / elapsed);
    m.insert("pps".into(), received as f64 / elapsed);
    m.insert("loss_pct".into(), lost as f64 * 100.0 / sent.max(1) as f64);
    if flows > 1 {
        m.insert("jain".into(), stats::jain(&per_flow));
        m.insert(
            "min_flow_mbps".into(),
            per_flow.iter().copied().fold(f64::INFINITY, f64::min),
        );
    }
    latency_metrics(&mut m, "rtt_", &mut rtts, 1e3, "us");
    costs(&mut m, &closed, Some(bytes * 2), None);
    Ok(m)
}

/// Counts the packets whose send ended inside `measured`, and waits for each to come back or be lost.
async fn exchange(flow: Udp, size: usize, window: usize, measured: Range<Instant>) -> Io<Tally> {
    let header = flow.header_len();
    let mut packet = vec![0u8; header + size];
    let mut buf = vec![0u8; 65_536];
    let mut inflight: HashMap<u64, Instant> = HashMap::with_capacity(window * 2);
    let mut seq = 0u64;
    let mut tally = Tally::default();
    loop {
        while inflight.len() < window && Instant::now() < measured.end {
            seq += 1;
            packet[header..header + 8].copy_from_slice(&seq.to_le_bytes());
            match flow.send(&mut packet).await {
                Err(err) if interface_queue_full(&err) => break,
                sent => sent.map_err(io("udp send"))?,
            }
            let sent = Instant::now();
            inflight.insert(seq, sent);
            tally.sent += u64::from(measured.contains(&sent));
        }
        if inflight.is_empty() && Instant::now() >= measured.end {
            break;
        }
        let answer = tokio::time::timeout(Duration::from_millis(20), flow.recv(&mut buf)).await;
        let now = Instant::now();
        inflight.retain(|_, at| {
            let keep = now.duration_since(*at) < LOSS_AFTER;
            if !keep && measured.contains(at) {
                tally.lost += 1;
            }
            keep
        });
        match answer {
            Ok(Ok(payload)) if payload.len() >= 8 => {
                let id = u64::from_le_bytes(payload[..8].try_into().unwrap_or_default());
                if let Some(at) = inflight.remove(&id)
                    && measured.contains(&at)
                {
                    tally.received += 1;
                    tally.rtts.push(now.duration_since(at).as_nanos() as u64);
                }
            }
            Ok(Err(err)) => return Err(format!("udp recv: {err}")),
            Ok(Ok(_)) | Err(_) => {}
        }
    }
    Ok(tally)
}

/// Darwin fails a send with `ENOBUFS` while the outgoing interface's queue is full, instead of
/// waiting for room.
fn interface_queue_full(err: &std::io::Error) -> bool {
    cfg!(target_vendor = "apple") && err.raw_os_error() == Some(libc::ENOBUFS)
}

/// One short UDP session: a fresh socket, one 64-byte ping and its echo, then close.
pub(crate) async fn crr_once(entry: Entry, target: SocketAddr) -> std::io::Result<u64> {
    let started = Instant::now();
    let work = async {
        let flow = Udp::open(entry, target).await?;
        let mut packet = vec![0u8; flow.header_len() + 64];
        flow.send(&mut packet).await?;
        let mut buf = [0u8; 2048];
        flow.recv(&mut buf).await?;
        Ok::<_, std::io::Error>(())
    };
    match tokio::time::timeout(LOSS_AFTER, work).await {
        Ok(Ok(())) => Ok(started.elapsed().as_nanos() as u64),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(std::io::Error::other("lost")),
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Entry, Instant, Tally, Udp, exchange, interface_queue_full};

    const WINDOW: Duration = Duration::from_millis(100);

    /// One flow of two packets at a time against a peer that answers when `echo` is set.
    async fn tally_of(echo: bool, warmup: Duration, window: Duration) -> Tally {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let flow = Udp::open(Entry::Tun, peer.local_addr().unwrap())
            .await
            .unwrap();
        let peer = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((n, from)) = peer.recv_from(&mut buf).await {
                if echo {
                    peer.send_to(&buf[..n], from).await.unwrap();
                }
            }
        });
        let start = Instant::now() + warmup;
        let tally = exchange(flow, 16, 2, start..start + window).await.unwrap();
        peer.abort();
        tally
    }

    #[tokio::test]
    async fn packets_still_out_when_the_window_closes_are_waited_for_and_lost() {
        let tally = tally_of(false, Duration::ZERO, WINDOW).await;
        assert_eq!((tally.sent, tally.received, tally.lost), (2, 0, 2));
    }

    #[tokio::test]
    async fn only_packets_sent_inside_the_window_count() {
        let warmup_only = tally_of(true, WINDOW, Duration::ZERO).await;
        assert_eq!((warmup_only.sent, warmup_only.received), (0, 0));
        let tally = tally_of(true, WINDOW, WINDOW).await;
        assert!(tally.received > 0);
        assert_eq!(tally.sent, tally.received + tally.lost);
        assert_eq!(tally.rtts.len() as u64, tally.received);
    }

    #[test]
    fn a_full_interface_queue_is_backpressure_only_on_darwin() {
        let full = std::io::Error::from_raw_os_error(libc::ENOBUFS);
        assert_eq!(interface_queue_full(&full), cfg!(target_vendor = "apple"));
        let refused = std::io::Error::from_raw_os_error(libc::ECONNREFUSED);
        assert!(!interface_queue_full(&refused));
    }
}
