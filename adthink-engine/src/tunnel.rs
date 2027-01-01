//! TUN tunnel: DNS-only session loop and full-tunnel forwarding.
//!
//! The Android `VpnService` passes a detached TUN file descriptor to
//! `start(fd, mtu, dns_addr, full)`. In DNS-only mode only IPv4/UDP DNS queries
//! sent to `dns_addr:53` are answered; everything else is dropped. In
//! full-tunnel mode (Android lockdown) DNS is still answered locally, TCP is
//! terminated in a userspace stack (`netstack-smoltcp`) and relayed to the
//! real destination, UDP is NATed through per-flow sockets, ICMP echo requests
//! are answered directly, and everything else is dropped.
//!
//! The module mirrors the behavior of the old Go engine (`engine.go` and
//! `fulltunnel.go`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::Duration;

use crate::diag;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::udp::{ReadHalf, WriteHalf};
use netstack_smoltcp::{AnyIpPktFrame, Runner, Stack, TcpListener, TcpStream, UdpSocket};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

const DEFAULT_MTU: usize = 1500;
const MAX_MTU: usize = 65535;
/// Maximum concurrent forwarded TCP connections.
const MAX_TCP_CONNS: usize = 512;
/// Maximum concurrent UDP NAT flows.
const MAX_UDP_FLOWS: usize = 1024;
/// How long an idle UDP flow is kept before it is closed.
const UDP_FLOW_IDLE: Duration = Duration::from_secs(60);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_DNS_READ_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_DNS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `stop()` waits for a session to wind down before aborting it.
const STOP_WAIT: Duration = Duration::from_secs(2);

// VPN interface subnets from AdthinkVpnService (10.111.222.0/30 and
// fd10:1111:2222::/64). Traffic to these addresses is local and must never be
// dialed on the host network.
const VPN6_PREFIX: [u8; 8] = [0xfd, 0x10, 0x11, 0x11, 0x22, 0x22, 0x00, 0x00];

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_FLOW_ID: AtomicU64 = AtomicU64::new(1);
static SESS: StdMutex<Option<SessionState>> = StdMutex::new(None);

struct SessionState {
    id: u64,
    cancel_tx: watch::Sender<bool>,
    done: Arc<(StdMutex<bool>, Condvar)>,
    active: Arc<AtomicBool>,
    abort: tokio::task::AbortHandle,
}

fn sess_lock() -> std::sync::MutexGuard<'static, Option<SessionState>> {
    SESS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Starts the TUN session on `fd` (an already-detached TUN file descriptor).
///
/// Takes ownership of `fd` and closes it when the session stops. Any previous
/// session is stopped first. Returns immediately after the session tasks are
/// spawned. `dns_addr` must be an IPv4 address.
pub fn start(fd: i32, mtu: usize, dns_addr: String, full: bool) -> Result<(), String> {
    if fd < 0 {
        return Err(format!("adthink: invalid tun fd {fd}"));
    }
    let dns_ip: Ipv4Addr = dns_addr
        .trim()
        .parse()
        .map_err(|_| format!("adthink: invalid dns address \"{dns_addr}\""))?;
    let mtu = if mtu == 0 {
        DEFAULT_MTU
    } else if mtu > MAX_MTU {
        MAX_MTU
    } else {
        mtu
    };

    // Replace any previous session cleanly.
    stop();

    // Probe the fd before taking ownership so a bad descriptor gives an error
    // instead of undefined behavior.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "adthink: invalid tun fd {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: fd is a valid, open descriptor owned by the caller.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if flags & libc::O_NONBLOCK == 0 {
        let r = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if r < 0 {
            return Err(format!(
                "adthink: cannot make tun fd non-blocking: {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    let _enter = crate::rt().enter();
    diag::info(
        "tunnel",
        &format!(
            "starting TUN session fd={fd} mtu={mtu} dns={dns_ip} mode={}",
            if full { "full-tunnel" } else { "dns-only" }
        ),
    );
    // SAFETY: `owned` owns the TUN fd and keeps it open and unchanged for the
    // whole lifetime of the AsyncFd.
    let afd = Arc::new(
        unsafe { AsyncFd::register(owned) }
            .map_err(|e| format!("adthink: cannot watch tun fd: {e}"))?,
    );
    let stack = if full {
        Some(build_full_stack(mtu)?)
    } else {
        None
    };

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (writer_tx, writer_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let done = Arc::new((StdMutex::new(false), Condvar::new()));
    let active = Arc::new(AtomicBool::new(true));
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);

    let supervisor = crate::rt().spawn(run_session(
        id,
        afd,
        cancel_rx,
        writer_tx,
        writer_rx,
        dns_ip,
        mtu,
        stack,
        active.clone(),
        done.clone(),
    ));
    let abort = supervisor.abort_handle();

    *sess_lock() = Some(SessionState {
        id,
        cancel_tx,
        done,
        active,
        abort,
    });
    Ok(())
}

/// Stops the active session (if any), closes the TUN fd and cancels in-flight
/// work. Safe to call when the engine is not running. `start()` may be called
/// again after `stop()` returns.
pub fn stop() {
    let sess = { sess_lock().take() };
    let Some(sess) = sess else {
        return;
    };
    diag::info("tunnel", &format!("stop requested for session {}", sess.id));
    let _ = sess.cancel_tx.send(true);
    let (lock, cv) = &*sess.done;
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if !*guard {
        let (g, _) = cv
            .wait_timeout_while(guard, STOP_WAIT, |done| !*done)
            .unwrap_or_else(|e| e.into_inner());
        if !*g {
            drop(g);
            sess.abort.abort();
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = cv
                .wait_timeout_while(guard, Duration::from_millis(500), |done| !*done)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
    sess.active.store(false, Ordering::SeqCst);
    diag::info("tunnel", &format!("session {} stopped", sess.id));
    // Dropping `sess` drops the watch sender, which cancels any detached child
    // task still holding a receiver.
}

/// Reports whether a TUN session is active.
pub fn running() -> bool {
    let guard = sess_lock();
    match guard.as_ref() {
        Some(s) => s.active.load(Ordering::SeqCst),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Cancellation helper
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Cancel(watch::Receiver<bool>);

impl Cancel {
    fn new(rx: watch::Receiver<bool>) -> Self {
        Self(rx)
    }

    fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves when the session is cancelled (or the sender is dropped).
    async fn cancelled(&mut self) {
        if *self.0.borrow() {
            return;
        }
        loop {
            if self.0.changed().await.is_err() {
                return;
            }
            if *self.0.borrow() {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Session supervisor
// ---------------------------------------------------------------------------

struct FullStack {
    stack: Stack,
    runner: Option<Runner>,
    udp: UdpSocket,
    tcp: TcpListener,
}

fn build_full_stack(mtu: usize) -> Result<FullStack, String> {
    let (stack, runner, udp, tcp) = netstack_smoltcp::StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .mtu(mtu)
        .build()
        .map_err(|e| format!("adthink: cannot create full-tunnel stack: {e}"))?;
    let udp = udp.ok_or_else(|| "adthink: UDP stack socket missing".to_string())?;
    let tcp = tcp.ok_or_else(|| "adthink: TCP listener missing".to_string())?;
    Ok(FullStack {
        stack,
        runner,
        udp,
        tcp,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    id: u64,
    afd: Arc<AsyncFd<OwnedFd>>,
    cancel_rx: watch::Receiver<bool>,
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
    writer_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    dns_ip: Ipv4Addr,
    mtu: usize,
    stack: Option<FullStack>,
    active: Arc<AtomicBool>,
    done: Arc<(StdMutex<bool>, Condvar)>,
) {
    let cancel = Cancel::new(cancel_rx);
    let mut critical: JoinSet<&'static str> = JoinSet::new();

    let afd_w = afd.clone();
    let cancel_w = cancel.clone();
    critical.spawn(async move {
        writer_loop(afd_w, writer_rx, cancel_w).await;
        "tun-writer"
    });

    match stack {
        Some(full) => {
            let (stack_sink, stack_stream) = full.stack.split();
            if let Some(runner) = full.runner {
                critical.spawn(async move {
                    let _ = runner.await;
                    "tcp-runner"
                });
            }
            let afd_r = afd.clone();
            let cancel_r = cancel.clone();
            let wtx_r = writer_tx.clone();
            critical.spawn(async move {
                tun_full_loop(afd_r, stack_sink, cancel_r, wtx_r, dns_ip, mtu).await;
                "tun-reader"
            });
            let cancel_e = cancel.clone();
            let wtx_e = writer_tx.clone();
            critical.spawn(async move {
                stack_egress_loop(stack_stream, wtx_e, cancel_e).await;
                "tun-egress"
            });
            let cancel_t = cancel.clone();
            critical.spawn(async move {
                tcp_accept_loop(full.tcp, cancel_t, dns_ip).await;
                "tcp-accept"
            });
            let (udp_read, udp_write) = full.udp.split();
            let cancel_u = cancel.clone();
            critical.spawn(async move {
                udp_dispatch_loop(
                    udp_read,
                    Arc::new(AsyncMutex::new(udp_write)),
                    cancel_u,
                    dns_ip,
                    mtu,
                )
                .await;
                "udp-dispatch"
            });
        }
        None => {
            let afd_d = afd.clone();
            let cancel_d = cancel.clone();
            let wtx_d = writer_tx.clone();
            critical.spawn(async move {
                dns_only_loop(afd_d, cancel_d, wtx_d, dns_ip, mtu).await;
                "tun-reader"
            });
        }
    }

    diag::info("tunnel", &format!("session {id} running"));
    let mut cancel_wait = cancel.clone();
    if !cancel_wait.is_cancelled() {
        tokio::select! {
            biased;
            _ = cancel_wait.cancelled() => {}
            ended = critical.join_next() => {
                match ended {
                    Some(Ok(name)) => {
                        eprintln!("adthink: tunnel task stopped: {name}");
                        diag::error("tunnel", &format!("critical task stopped on its own: {name} (session {id}); closing tunnel"));
                    }
                    Some(Err(e)) if e.is_cancelled() => {}
                    Some(Err(e)) => {
                        eprintln!("adthink: tunnel task failed: {e}");
                        diag::error("tunnel", &format!("critical task failed: {e} (session {id}); closing tunnel"));
                    }
                    None => {}
                }
            }
        }
    }

    critical.abort_all();
    while critical.join_next().await.is_some() {}

    active.store(false, Ordering::SeqCst);
    diag::info("tunnel", &format!("session {id} ended"));
    {
        let mut g = sess_lock();
        if g.as_ref().map(|s| s.id) == Some(id) {
            *g = None;
        }
    }
    {
        let (lock, cv) = &*done;
        let mut d = lock.lock().unwrap_or_else(|e| e.into_inner());
        *d = true;
        cv.notify_all();
    }
}

// ---------------------------------------------------------------------------
// Raw TUN fd I/O
// ---------------------------------------------------------------------------

fn read_buf_size(mtu: usize) -> usize {
    (mtu + 4).max(2048).min(MAX_MTU)
}

/// Reads one raw IP packet from the TUN fd. Returns 0 for a zero-length read.
async fn read_packet(afd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> Result<usize, ()> {
    loop {
        let mut guard = match afd.readable().await {
            Ok(g) => g,
            Err(_) => return Err(()),
        };
        let res = guard.try_io(|inner| {
            let n = unsafe {
                libc::read(
                    inner.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });
        match res {
            Ok(Ok(n)) => return Ok(n),
            Ok(Err(e)) => {
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                // Persistent read errors end the session (same as Go).
                return Err(());
            }
            Err(_would_block) => continue,
        }
    }
}

/// Drains packets from the engine toward the TUN fd. Single writer, so packet
/// order is preserved and writes never interleave.
async fn writer_loop(
    afd: Arc<AsyncFd<OwnedFd>>,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    mut cancel: Cancel,
) {
    loop {
        let pkt = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            item = rx.recv() => match item {
                Some(p) => p,
                None => break,
            },
        };
        loop {
            let mut guard = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                g = afd.writable() => match g {
                    Ok(g) => g,
                    Err(_) => return,
                },
            };
            let res = guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        pkt.as_ptr() as *const libc::c_void,
                        pkt.len(),
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
            match res {
                Ok(Ok(())) => break,
                Ok(Err(e)) => {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    // Drop this packet (same as Go's writeTUN ignoring errors);
                    // a dead fd ends the reader loop instead.
                    break;
                }
                Err(_would_block) => continue,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Packet classification and builders
// ---------------------------------------------------------------------------

/// One DNS query parsed out of an IPv4/UDP packet read from the TUN.
struct DnsQuery {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
}

enum TunAction {
    Dns(DnsQuery),
    IcmpReply(Vec<u8>),
    Stack(Vec<u8>),
    Drop,
}

/// Extracts a UDP DNS query addressed to `dns_ip:53` from a raw IPv4 packet.
/// Mirrors Go `parseQuery`.
fn parse_dns_query(pkt: &[u8], dns_ip: Ipv4Addr) -> Option<DnsQuery> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total < ihl + 8 || total > pkt.len() {
        return None;
    }
    // Drop fragmented packets (MF flag or non-zero fragment offset).
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
        return None;
    }
    if pkt[9] != 17 {
        return None;
    }
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if dst_ip != dns_ip {
        return None;
    }
    let udp = &pkt[ihl..total];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if dst_port != 53 {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    Some(DnsQuery {
        src_ip: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst_ip,
        src_port,
        dst_port,
        payload: udp[8..udp_len].to_vec(),
    })
}

/// Classifies one packet read from the TUN. In DNS-only mode only local DNS
/// queries produce an action; in full-tunnel mode TCP/UDP/IPv6 frames are
/// passed to the userspace stack and ICMP echo requests are answered locally.
fn classify_tun_packet(pkt: &[u8], dns_ip: Ipv4Addr, full: bool) -> TunAction {
    if pkt.is_empty() {
        return TunAction::Drop;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return TunAction::Drop;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return TunAction::Drop;
            }
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total < ihl || total > pkt.len() {
                return TunAction::Drop;
            }
            // Drop IPv4 fragments: forwarding them would need reassembly.
            if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
                return TunAction::Drop;
            }
            let frame = &pkt[..total];
            match pkt[9] {
                17 => {
                    if let Some(q) = parse_dns_query(frame, dns_ip) {
                        return TunAction::Dns(q);
                    }
                    // Malformed or non-DNS UDP to the local DNS address must
                    // never be forwarded to the host.
                    if total >= ihl + 8 {
                        let udp = &frame[ihl..];
                        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                        let dport = u16::from_be_bytes([udp[2], udp[3]]);
                        if dst == dns_ip && dport == 53 {
                            return TunAction::Drop;
                        }
                    }
                    if full {
                        TunAction::Stack(frame.to_vec())
                    } else {
                        TunAction::Drop
                    }
                }
                6 => {
                    if full {
                        TunAction::Stack(frame.to_vec())
                    } else {
                        TunAction::Drop
                    }
                }
                1 => {
                    if full {
                        match build_icmp4_echo_reply(frame, ihl, total) {
                            Some(reply) => TunAction::IcmpReply(reply),
                            None => TunAction::Drop,
                        }
                    } else {
                        TunAction::Drop
                    }
                }
                _ => TunAction::Drop,
            }
        }
        6 => {
            if !full || pkt.len() < 40 {
                return TunAction::Drop;
            }
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let total = match 40usize.checked_add(plen) {
                Some(t) if t <= pkt.len() => t,
                _ => return TunAction::Drop,
            };
            let frame = &pkt[..total];
            match pkt[6] {
                17 | 6 => TunAction::Stack(frame.to_vec()),
                58 => match build_icmp6_echo_reply(frame, total) {
                    Some(reply) => TunAction::IcmpReply(reply),
                    None => TunAction::Drop,
                },
                _ => TunAction::Drop,
            }
        }
        _ => TunAction::Drop,
    }
}

fn sum_bytes(mut sum: u32, b: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < b.len() {
        sum += u16::from_be_bytes([b[i], b[i + 1]]) as u32;
        i += 2;
    }
    if i < b.len() {
        sum += (b[i] as u32) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Checksum of an IPv4 header whose checksum field is zero (or, when called
/// on a header that already carries its checksum, returns 0 if it is valid).
fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    finish_checksum(sum_bytes(0, hdr))
}

/// Builds the IPv4/UDP reply carrying a DNS response back to the client. The
/// UDP checksum is 0 ("no checksum"), which is valid for UDP over IPv4.
fn build_dns_reply(q: &DnsQuery, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total = 20usize.checked_add(udp_len)?;
    if total > u16::MAX as usize {
        return None;
    }
    let mut out = vec![0u8; total];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    out[8] = 64;
    out[9] = 17; // UDP
    out[12..16].copy_from_slice(&q.dst_ip.octets()); // source = DNS server
    out[16..20].copy_from_slice(&q.src_ip.octets()); // destination = client
    let ck = ipv4_header_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ck.to_be_bytes());

    let udp = &mut out[20..];
    udp[0..2].copy_from_slice(&q.dst_port.to_be_bytes());
    udp[2..4].copy_from_slice(&q.src_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    Some(out)
}

/// Builds an IPv4/ICMP echo reply for an echo request packet. Returns None
/// when the packet is not a complete echo request.
fn build_icmp4_echo_reply(pkt: &[u8], ihl: usize, total: usize) -> Option<Vec<u8>> {
    if ihl < 20 || total > pkt.len() || ihl + 8 > total || total > u16::MAX as usize {
        return None;
    }
    let icmp = &pkt[ihl..total];
    if icmp[0] != 8 || icmp[1] != 0 {
        return None;
    }
    let mut reply = icmp.to_vec();
    reply[0] = 0; // echo reply
    reply[1] = 0;
    reply[2] = 0;
    reply[3] = 0;
    let ck = finish_checksum(sum_bytes(0, &reply));
    reply[2..4].copy_from_slice(&ck.to_be_bytes());

    let out_len = 20 + reply.len();
    let mut out = vec![0u8; out_len];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(out_len as u16).to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    out[8] = 64;
    out[9] = 1;
    out[12..16].copy_from_slice(&pkt[16..20]); // source = request destination
    out[16..20].copy_from_slice(&pkt[12..16]); // destination = request source
    let ip_ck = ipv4_header_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_ck.to_be_bytes());
    out[20..].copy_from_slice(&reply);
    Some(out)
}

fn icmp6_checksum(src: &[u8], dst: &[u8], msg: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = sum_bytes(sum, src);
    sum = sum_bytes(sum, dst);
    sum = sum_bytes(sum, &(msg.len() as u32).to_be_bytes());
    sum += 58; // ICMPv6 next header
    sum = sum_bytes(sum, msg);
    finish_checksum(sum)
}

/// Builds an IPv6/ICMPv6 echo reply for an echo request packet.
fn build_icmp6_echo_reply(pkt: &[u8], total: usize) -> Option<Vec<u8>> {
    if total < 40 + 8 || total > pkt.len() {
        return None;
    }
    let icmp = &pkt[40..total];
    if icmp[0] != 128 || icmp[1] != 0 {
        return None;
    }
    let mut reply = icmp.to_vec();
    reply[0] = 129; // echo reply
    reply[1] = 0;
    reply[2] = 0;
    reply[3] = 0;
    // Reply source = request destination, reply destination = request source.
    let ck = icmp6_checksum(&pkt[24..40], &pkt[8..24], &reply);
    reply[2..4].copy_from_slice(&ck.to_be_bytes());

    let mut out = vec![0u8; 40 + reply.len()];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(reply.len() as u16).to_be_bytes());
    out[6] = 58; // ICMPv6
    out[7] = 64;
    out[8..24].copy_from_slice(&pkt[24..40]);
    out[24..40].copy_from_slice(&pkt[8..24]);
    out[40..].copy_from_slice(&reply);
    Some(out)
}

fn is_tunnel_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            o[0] == 10 && o[1] == 111 && o[2] == 222 && o[3] <= 3
        }
        IpAddr::V6(v) => {
            let o = v.octets();
            o[..8] == VPN6_PREFIX
        }
    }
}

fn udp_reply_fits(local: SocketAddr, remote: SocketAddr, payload_len: usize, mtu: usize) -> bool {
    match (local, remote) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => 20 + 8 + payload_len <= mtu,
        _ => 40 + 8 + payload_len <= mtu,
    }
}

// ---------------------------------------------------------------------------
// Local DNS handlers (UDP and TCP)
// ---------------------------------------------------------------------------

/// Fits a DNS reply for a UDP datagram inside the tunnel MTU (leaving 28 bytes
/// for the IPv4 + UDP headers). Returns None when nothing fits.
fn fit_dns_udp_reply(resp: Vec<u8>, mtu: usize) -> Option<Vec<u8>> {
    if resp.len() + 28 <= mtu {
        return Some(resp);
    }
    if mtu <= 28 {
        return None;
    }
    let cut = crate::dns::truncate_to_mtu(&resp, mtu - 28);
    if cut.is_empty() || cut.len() + 28 > mtu {
        return None;
    }
    Some(cut)
}

async fn handle_dns_udp(
    q: DnsQuery,
    mtu: usize,
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
    mut cancel: Cancel,
) {
    let resp = tokio::select! {
        biased;
        _ = cancel.cancelled() => return,
        r = crate::process_query_async(&q.payload) => r,
    };
    let Some(resp) = resp else {
        return;
    };
    let Some(resp) = fit_dns_udp_reply(resp, mtu) else {
        return;
    };
    if let Some(reply) = build_dns_reply(&q, &resp) {
        let _ = writer_tx.send(reply);
    }
}

fn spawn_dns_udp(
    q: DnsQuery,
    mtu: usize,
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
    cancel: Cancel,
) {
    tokio::spawn(handle_dns_udp(q, mtu, writer_tx, cancel));
}

async fn send_udp_via_stack(
    udp_write: &AsyncMutex<WriteHalf>,
    data: Vec<u8>,
    src: SocketAddr,
    dst: SocketAddr,
) -> bool {
    let mut guard = udp_write.lock().await;
    guard.send((data, src, dst)).await.is_ok()
}

/// DNS over UDP that arrived through the userspace stack (normally IPv4 DNS
/// is answered earlier by the raw TUN path; kept as a safety net).
async fn handle_dns_netstack(
    payload: Vec<u8>,
    local: SocketAddr,
    remote: SocketAddr,
    mtu: usize,
    udp_write: Arc<AsyncMutex<WriteHalf>>,
    mut cancel: Cancel,
) {
    let resp = tokio::select! {
        biased;
        _ = cancel.cancelled() => return,
        r = crate::process_query_async(&payload) => r,
    };
    let Some(resp) = resp else {
        return;
    };
    let hdr = match local {
        SocketAddr::V4(_) => 28,
        SocketAddr::V6(_) => 48,
    };
    let resp = if resp.len() + hdr <= mtu {
        resp
    } else if mtu > hdr {
        let cut = crate::dns::truncate_to_mtu(&resp, mtu - hdr);
        if cut.is_empty() || cut.len() + hdr > mtu {
            return;
        }
        cut
    } else {
        return;
    };
    let _ = tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        r = send_udp_via_stack(&udp_write, resp, remote, local) => r,
    };
}

/// Answers DNS-over-TCP queries to the local DNS address inside the stack so
/// they never leave through the outbound dialer and loop.
async fn handle_tcp_dns(mut stream: TcpStream, mut cancel: Cancel) {
    loop {
        let mut len_buf = [0u8; 2];
        let r = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            r = tokio::time::timeout(TCP_DNS_READ_TIMEOUT, stream.read_exact(&mut len_buf)) => r,
        };
        if !matches!(r, Ok(Ok(_))) {
            return;
        }
        let n = u16::from_be_bytes(len_buf) as usize;
        if n == 0 {
            return;
        }
        let mut msg = vec![0u8; n];
        let r = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            r = tokio::time::timeout(TCP_DNS_READ_TIMEOUT, stream.read_exact(&mut msg)) => r,
        };
        if !matches!(r, Ok(Ok(_))) {
            return;
        }
        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            r = crate::process_query_async(&msg) => r,
        };
        let Some(resp) = resp else {
            return;
        };
        if resp.len() > u16::MAX as usize {
            return;
        }
        let mut out = Vec::with_capacity(2 + resp.len());
        out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        out.extend_from_slice(&resp);
        let r = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            r = tokio::time::timeout(TCP_DNS_WRITE_TIMEOUT, stream.write_all(&out)) => r,
        };
        if !matches!(r, Ok(Ok(()))) {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// DNS-only session loop
// ---------------------------------------------------------------------------

async fn dns_only_loop(
    afd: Arc<AsyncFd<OwnedFd>>,
    mut cancel: Cancel,
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
    dns_ip: Ipv4Addr,
    mtu: usize,
) {
    let mut buf = vec![0u8; read_buf_size(mtu)];
    loop {
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            r = read_packet(&afd, &mut buf) => match r {
                Ok(n) => n,
                Err(()) => {
                    diag::error("tun", "TUN read failed (dns-only); closing reader");
                    break;
                }
            },
        };
        if n == 0 {
            continue;
        }
        if let Some(q) = parse_dns_query(&buf[..n], dns_ip) {
            spawn_dns_udp(q, mtu, writer_tx.clone(), cancel.clone());
        }
        // Everything else is dropped in DNS-only mode.
        // Everything else is dropped in DNS-only mode.
    }
}

// ---------------------------------------------------------------------------
// Full-tunnel session loops
// ---------------------------------------------------------------------------

/// Reads packets from the TUN, answers local DNS and ICMP echo requests, and
/// feeds TCP/UDP frames into the userspace stack.
async fn tun_full_loop(
    afd: Arc<AsyncFd<OwnedFd>>,
    mut stack_sink: SplitSink<Stack, AnyIpPktFrame>,
    mut cancel: Cancel,
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
    dns_ip: Ipv4Addr,
    mtu: usize,
) {
    let mut buf = vec![0u8; read_buf_size(mtu)];
    loop {
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            r = read_packet(&afd, &mut buf) => match r {
                Ok(n) => n,
                Err(()) => {
                    diag::error("tun", "TUN read failed (full-tunnel); closing reader");
                    break;
                }
            },
        };
        if n == 0 {
            continue;
        }
        match classify_tun_packet(&buf[..n], dns_ip, true) {
            TunAction::Dns(q) => spawn_dns_udp(q, mtu, writer_tx.clone(), cancel.clone()),
            TunAction::IcmpReply(reply) => {
                let _ = writer_tx.send(reply);
            }
            TunAction::Stack(frame) => {
                let sent = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => false,
                    r = stack_sink.send(frame) => match r {
                        Ok(()) => true,
                        Err(e) => {
                            diag::error("tun", &format!("send to full-tunnel stack failed: {e}; closing reader"));
                            false
                        }
                    },
                };
                if !sent {
                    break;
                }
            }
            TunAction::Drop => {}
        }
    }
}

/// Drains packets generated by the userspace stack toward the TUN.
async fn stack_egress_loop(
    mut stream: SplitStream<Stack>,
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
    mut cancel: Cancel,
) {
    loop {
        let item = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            item = stream.next() => item,
        };
        match item {
            Some(Ok(pkt)) => {
                if writer_tx.send(pkt).is_err() {
                    diag::error("tunnel", "TUN writer channel closed (stack egress); stopping egress");
                    break;
                }
            }
            Some(Err(e)) => {
                diag::error("tunnel", &format!("stack egress error: {e}"));
                break;
            }
            None => {
                diag::error("tunnel", "stack egress stream ended; stopping egress");
                break;
            }
        }
    }
}

async fn tcp_accept_loop(mut listener: TcpListener, mut cancel: Cancel, dns_ip: Ipv4Addr) {
    let sem = Arc::new(Semaphore::new(MAX_TCP_CONNS));
    loop {
        let item = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            item = listener.next() => match item {
                Some(x) => x,
                None => break,
            },
        };
        // netstack-smoltcp yields (stream, local = app source, remote = the
        // original destination the app wanted to reach).
        let (stream, _local, remote) = item;
        if remote.ip() == IpAddr::V4(dns_ip) && remote.port() == 53 {
            tokio::spawn(handle_tcp_dns(stream, cancel.clone()));
            continue;
        }
        if is_tunnel_addr(remote.ip()) {
            // Traffic to the local VPN interface is not forwarded.
            drop(stream);
            continue;
        }
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            static DROPPED: AtomicU64 = AtomicU64::new(0);
            let n = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
            if n <= 5 || n % 100 == 0 {
                diag::error(
                    "tunnel",
                    &format!("TCP connection limit {MAX_TCP_CONNS} reached; dropped {n} connections so far (last remote {remote})"),
                );
            }
            drop(stream);
            continue;
        };
        tokio::spawn(handle_tcp_conn(stream, remote, cancel.clone(), permit));
    }
}

async fn handle_tcp_conn(
    mut app: TcpStream,
    remote: SocketAddr,
    mut cancel: Cancel,
    _permit: OwnedSemaphorePermit,
) {
    let out = tokio::select! {
        biased;
        _ = cancel.cancelled() => return,
        r = tokio::time::timeout(TCP_CONNECT_TIMEOUT, tokio::net::TcpStream::connect(remote)) => match r {
            Ok(Ok(sock)) => sock,
            Ok(Err(e)) => {
                static FAILED: AtomicU64 = AtomicU64::new(0);
                let n = FAILED.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= 10 || n % 50 == 0 {
                    diag::error("relay", &format!("TCP connect to {remote} failed: {e} (total failed {n})"));
                }
                return;
            }
            Err(_) => {
                static TIMED_OUT: AtomicU64 = AtomicU64::new(0);
                let n = TIMED_OUT.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= 10 || n % 50 == 0 {
                    diag::error("relay", &format!("TCP connect to {remote} timed out after {TCP_CONNECT_TIMEOUT:?} (total timed out {n})"));
                }
                return;
            }
        },
    };
    let _ = out.set_nodelay(true);
    let mut out = out;
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = tokio::io::copy_bidirectional(&mut app, &mut out) => {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    local: SocketAddr,
    remote: SocketAddr,
}

struct FlowHandle {
    tx: mpsc::Sender<Vec<u8>>,
    id: u64,
}

async fn make_udp_socket(remote: SocketAddr) -> Option<tokio::net::UdpSocket> {
    let bind = match remote {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let sock = tokio::net::UdpSocket::bind(bind).await.ok()?;
    sock.connect(remote).await.ok()?;
    Some(sock)
}

async fn udp_dispatch_loop(
    mut udp_read: ReadHalf,
    udp_write: Arc<AsyncMutex<WriteHalf>>,
    mut cancel: Cancel,
    dns_ip: Ipv4Addr,
    mtu: usize,
) {
    let flows: Arc<StdMutex<HashMap<FlowKey, FlowHandle>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    loop {
        let msg = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            m = udp_read.next() => match m {
                Some(m) => m,
                None => {
                    diag::error("tunnel", "UDP dispatch stream ended; stopping UDP forwarding");
                    break;
                }
            },
        };
        let (payload, local, remote) = msg;
        if remote.ip() == IpAddr::V4(dns_ip) && remote.port() == 53 {
            // DNS over UDP normally goes through the raw TUN fast path; this
            // branch is a safety net if a DNS datagram reaches the stack.
            tokio::spawn(handle_dns_netstack(
                payload,
                local,
                remote,
                mtu,
                udp_write.clone(),
                cancel.clone(),
            ));
            continue;
        }
        if is_tunnel_addr(remote.ip()) {
            continue;
        }
        let key = FlowKey { local, remote };
        let existing = {
            let map = flows.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&key).map(|h| h.tx.clone())
        };
        if let Some(tx) = existing {
            let _ = tx.try_send(payload);
            continue;
        }
        {
            let map = flows.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_UDP_FLOWS {
                static DROPPED_UDP: AtomicU64 = AtomicU64::new(0);
                let n = DROPPED_UDP.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= 5 || n % 100 == 0 {
                    diag::error(
                        "tunnel",
                        &format!("UDP flow limit {MAX_UDP_FLOWS} reached; dropped {n} datagrams so far (last remote {remote})"),
                    );
                }
                continue;
            }
        }
        let Some(sock) = make_udp_socket(remote).await else {
            static UDP_SOCK_FAIL: AtomicU64 = AtomicU64::new(0);
            let n = UDP_SOCK_FAIL.fetch_add(1, Ordering::Relaxed) + 1;
            if n <= 10 || n % 50 == 0 {
                diag::error("relay", &format!("UDP socket for {remote} failed (total failed {n})"));
            }
            continue;
        };
        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
        let _ = tx.try_send(payload);
        let flow_id = NEXT_FLOW_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = flows.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_UDP_FLOWS && !map.contains_key(&key) {
                continue;
            }
            // A single dispatcher creates flows, so no concurrent insert can
            // race here; insert_or_reuse keeps the map consistent regardless.
            map.entry(key).or_insert(FlowHandle { tx, id: flow_id });
        }
        tokio::spawn(udp_flow_task(
            key,
            sock,
            rx,
            flow_id,
            flows.clone(),
            udp_write.clone(),
            mtu,
            cancel.clone(),
        ));
    }
}

enum FlowAct {
    Send(Vec<u8>),
    Recv(usize),
    Continue,
    Exit,
}

#[allow(clippy::too_many_arguments)]
async fn udp_flow_task(
    key: FlowKey,
    socket: tokio::net::UdpSocket,
    mut rx: mpsc::Receiver<Vec<u8>>,
    flow_id: u64,
    flows: Arc<StdMutex<HashMap<FlowKey, FlowHandle>>>,
    udp_write: Arc<AsyncMutex<WriteHalf>>,
    mtu: usize,
    mut cancel: Cancel,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        let act = tokio::select! {
            biased;
            _ = cancel.cancelled() => FlowAct::Exit,
            maybe = rx.recv() => match maybe {
                Some(p) => FlowAct::Send(p),
                None => FlowAct::Exit,
            },
            res = tokio::time::timeout(UDP_FLOW_IDLE, socket.recv(&mut buf)) => match res {
                Ok(Ok(n)) if n > 0 => FlowAct::Recv(n),
                Ok(Ok(_)) => FlowAct::Continue,
                Ok(Err(_)) => FlowAct::Exit,
                Err(_) => FlowAct::Exit,
            },
        };
        match act {
            FlowAct::Send(payload) => {
                if socket.send(&payload).await.is_err() {
                    break;
                }
            }
            FlowAct::Recv(n) => {
                if !udp_reply_fits(key.local, key.remote, n, mtu) {
                    continue;
                }
                let data = buf[..n].to_vec();
                let ok = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => false,
                    r = send_udp_via_stack(&udp_write, data, key.remote, key.local) => r,
                };
                if !ok {
                    break;
                }
            }
            FlowAct::Continue => {}
            FlowAct::Exit => break,
        }
    }
    {
        let mut map = flows.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&key).map(|h| h.id) == Some(flow_id) {
            map.remove(&key);
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    use std::net::Ipv6Addr;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixDatagram;

    const DNS_IP: &str = "10.111.222.2";
    const VPN_ADDR6: &str = "fd10:1111:2222::2";
    const FLAG_SYN: u8 = 0x02;
    const FLAG_PSH: u8 = 0x08;
    const FLAG_ACK: u8 = 0x10;

    fn test_guard() -> std::sync::MutexGuard<'static, ()> {
        let guard = crate::test_support::lock();
        stop();
        crate::rules::set_rules("blocked.tunnel.test", "");
        guard
    }

    fn test_cleanup() {
        stop();
        crate::rules::set_rules("", "");
    }

    // --- fake TUN (Unix datagram socketpair) ---------------------------------

    struct FakeTun {
        peer: UnixDatagram,
    }

    impl FakeTun {
        fn new() -> (i32, FakeTun) {
            let (a, b) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
            a.set_nonblocking(true).expect("set nonblocking a");
            b.set_nonblocking(true).expect("set nonblocking b");
            let fd = std::os::fd::IntoRawFd::into_raw_fd(a);
            let peer = UnixDatagram::from_std(b).expect("tokio unix datagram");
            (fd, FakeTun { peer })
        }

        async fn send(&self, pkt: &[u8]) {
            self.peer.send(pkt).await.expect("send packet to tunnel");
        }

        async fn recv(&self, timeout: Duration) -> Option<Vec<u8>> {
            let mut buf = vec![0u8; 65535];
            match tokio::time::timeout(timeout, self.peer.recv(&mut buf)).await {
                Ok(Ok(n)) => Some(buf[..n].to_vec()),
                _ => None,
            }
        }

        async fn recv_matching<F: Fn(&[u8]) -> bool>(
            &self,
            timeout: Duration,
            pred: F,
        ) -> Option<Vec<u8>> {
            let deadline = Instant::now() + timeout;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return None;
                }
                let pkt = self.recv(left).await?;
                if pred(&pkt) {
                    return Some(pkt);
                }
            }
        }
    }

    // --- DNS helpers ---------------------------------------------------------

    fn dns_query(name: &str, id: u16) -> Vec<u8> {
        let mut m = Message::new(id, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.queries.push(Query::query(
            Name::from_ascii(format!("{name}.")).expect("dns name"),
            RecordType::A,
        ));
        m.to_vec().expect("dns query wire")
    }

    fn dns_response(wire: &[u8]) -> Option<Message> {
        Message::from_vec(wire).ok()
    }

    // --- packet builders / parsers ------------------------------------------

    fn udp4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
        let mut sum = 0u32;
        sum = sum_bytes(sum, &src.octets());
        sum = sum_bytes(sum, &dst.octets());
        sum += 17;
        sum += udp.len() as u32;
        sum = sum_bytes(sum, udp);
        let c = finish_checksum(sum);
        if c == 0 {
            0xffff
        } else {
            c
        }
    }

    fn udp6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp: &[u8]) -> u16 {
        let mut sum = 0u32;
        sum = sum_bytes(sum, &src.octets());
        sum = sum_bytes(sum, &dst.octets());
        sum = sum_bytes(sum, &(udp.len() as u32).to_be_bytes());
        sum += 17;
        sum = sum_bytes(sum, udp);
        let c = finish_checksum(sum);
        if c == 0 {
            0xffff
        } else {
            c
        }
    }

    fn build_udp4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let ck = udp4_checksum(src, dst, &pkt[20..]);
        pkt[26..28].copy_from_slice(&ck.to_be_bytes());
        let ip_ck = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        pkt
    }

    fn build_udp6(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut pkt = vec![0u8; 40 + udp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[48..].copy_from_slice(payload);
        let ck = udp6_checksum(src, dst, &pkt[40..]);
        pkt[46..48].copy_from_slice(&ck.to_be_bytes());
        pkt
    }

    type Udp4Parts = (Ipv4Addr, Ipv4Addr, u16, u16, Vec<u8>);
    type Udp6Parts = (Ipv6Addr, Ipv6Addr, u16, u16, Vec<u8>);

    fn parse_udp4(pkt: &[u8]) -> Option<Udp4Parts> {
        if pkt.len() < 28 || pkt[0] >> 4 != 4 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
            return None;
        }
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total < ihl + 8 || total > pkt.len() {
            return None;
        }
        if ipv4_header_checksum(&pkt[..ihl]) != 0 {
            return None;
        }
        let udp = &pkt[ihl..total];
        let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if ulen < 8 || ulen > udp.len() {
            return None;
        }
        if udp[6] != 0 || udp[7] != 0 {
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            if finish_checksum(sum_bytes({
                let mut s = 0u32;
                s = sum_bytes(s, &src.octets());
                s = sum_bytes(s, &dst.octets());
                s + 17 + (ulen as u32)
            }, udp)) != 0
            {
                return None;
            }
        }
        Some((
            Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
            Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
            u16::from_be_bytes([udp[0], udp[1]]),
            u16::from_be_bytes([udp[2], udp[3]]),
            udp[8..ulen].to_vec(),
        ))
    }

    fn parse_udp6(pkt: &[u8]) -> Option<Udp6Parts> {
        if pkt.len() < 48 || pkt[0] >> 4 != 6 || pkt[6] != 17 {
            return None;
        }
        let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        if plen < 8 || 40 + plen > pkt.len() {
            return None;
        }
        let mut src_o = [0u8; 16];
        let mut dst_o = [0u8; 16];
        src_o.copy_from_slice(&pkt[8..24]);
        dst_o.copy_from_slice(&pkt[24..40]);
        let src = Ipv6Addr::from(src_o);
        let dst = Ipv6Addr::from(dst_o);
        let udp = &pkt[40..40 + plen];
        let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if ulen < 8 || ulen > udp.len() {
            return None;
        }
        if finish_checksum(sum_bytes({
            let mut s = 0u32;
            s = sum_bytes(s, &src.octets());
            s = sum_bytes(s, &dst.octets());
            s = sum_bytes(s, &(ulen as u32).to_be_bytes());
            s + 17
        }, udp)) != 0
        {
            return None;
        }
        Some((
            src,
            dst,
            u16::from_be_bytes([udp[0], udp[1]]),
            u16::from_be_bytes([udp[2], udp[3]]),
            udp[8..ulen].to_vec(),
        ))
    }

    fn tcp4_checksum(src: Ipv4Addr, dst: Ipv4Addr, seg: &[u8]) -> u16 {
        let mut sum = 0u32;
        sum = sum_bytes(sum, &src.octets());
        sum = sum_bytes(sum, &dst.octets());
        sum += 6;
        sum += seg.len() as u32;
        sum = sum_bytes(sum, seg);
        finish_checksum(sum)
    }

    fn ipv6_pseudo_sum(src: &[u8], dst: &[u8], next_header: u8, len: usize) -> u32 {
        let mut sum = 0u32;
        sum = sum_bytes(sum, src);
        sum = sum_bytes(sum, dst);
        sum = sum_bytes(sum, &(len as u32).to_be_bytes());
        sum = sum_bytes(sum, &[0, 0, 0, next_header]);
        sum
    }

    fn build_tcp4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut seg = vec![0u8; 20 + payload.len()];
        seg[0..2].copy_from_slice(&sport.to_be_bytes());
        seg[2..4].copy_from_slice(&dport.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = 0x50; // data offset 5 words
        seg[13] = flags;
        seg[14..16].copy_from_slice(&65535u16.to_be_bytes());
        seg[20..].copy_from_slice(payload);
        let ck = tcp4_checksum(src, dst, &seg);
        seg[16..18].copy_from_slice(&ck.to_be_bytes());

        let total = 20 + seg.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..].copy_from_slice(&seg);
        let ip_ck = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        pkt
    }

    struct TcpSeg {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: Vec<u8>,
    }

    fn parse_tcp4(pkt: &[u8]) -> Option<TcpSeg> {
        if pkt.len() < 40 || pkt[0] >> 4 != 4 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 || pkt[9] != 6 {
            return None;
        }
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total < ihl + 20 || total > pkt.len() {
            return None;
        }
        let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let seg = &pkt[ihl..total];
        if tcp4_checksum(src, dst, seg) != 0 {
            return None;
        }
        let hlen = ((seg[12] >> 4) as usize) * 4;
        if hlen < 20 || hlen > seg.len() {
            return None;
        }
        Some(TcpSeg {
            src,
            dst,
            sport: u16::from_be_bytes([seg[0], seg[1]]),
            dport: u16::from_be_bytes([seg[2], seg[3]]),
            seq: u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]),
            ack: u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]),
            flags: seg[13],
            payload: seg[hlen..].to_vec(),
        })
    }

    fn build_icmp4_echo(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        id: u16,
        seq: u16,
        data: &[u8],
    ) -> Vec<u8> {
        let mut icmp = vec![0u8; 8 + data.len()];
        icmp[0] = 8; // echo request
        icmp[4..6].copy_from_slice(&id.to_be_bytes());
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        icmp[8..].copy_from_slice(data);
        let ck = finish_checksum(sum_bytes(0, &icmp));
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());

        let total = 20 + icmp.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_ck = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        pkt[20..].copy_from_slice(&icmp);
        pkt
    }

    fn parse_icmp4(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, Vec<u8>)> {
        if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 1 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 8 {
            return None;
        }
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total < ihl + 8 || total > pkt.len() {
            return None;
        }
        if ipv4_header_checksum(&pkt[..ihl]) != 0 {
            return None;
        }
        let icmp = pkt[ihl..total].to_vec();
        if finish_checksum(sum_bytes(0, &icmp)) != 0 {
            return None;
        }
        Some((
            Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
            Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
            icmp,
        ))
    }

    fn build_icmp6_echo(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        id: u16,
        seq: u16,
        data: &[u8],
    ) -> Vec<u8> {
        let mut icmp = vec![0u8; 8 + data.len()];
        icmp[0] = 128; // echo request
        icmp[4..6].copy_from_slice(&id.to_be_bytes());
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        icmp[8..].copy_from_slice(data);
        let mut sum = ipv6_pseudo_sum(&src.octets(), &dst.octets(), 58, icmp.len());
        sum = sum_bytes(sum, &icmp);
        let ck = finish_checksum(sum);
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());

        let mut pkt = vec![0u8; 40 + icmp.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
        pkt[6] = 58;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..].copy_from_slice(&icmp);
        pkt
    }

    fn parse_icmp6(pkt: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr, Vec<u8>)> {
        if pkt.len() < 48 || pkt[0] >> 4 != 6 || pkt[6] != 58 {
            return None;
        }
        let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        if plen < 8 || 40 + plen > pkt.len() {
            return None;
        }
        let mut src_o = [0u8; 16];
        let mut dst_o = [0u8; 16];
        src_o.copy_from_slice(&pkt[8..24]);
        dst_o.copy_from_slice(&pkt[24..40]);
        let src = Ipv6Addr::from(src_o);
        let dst = Ipv6Addr::from(dst_o);
        let icmp = pkt[40..40 + plen].to_vec();
        let mut sum = ipv6_pseudo_sum(&src.octets(), &dst.octets(), 58, icmp.len());
        sum = sum_bytes(sum, &icmp);
        if finish_checksum(sum) != 0 {
            return None;
        }
        Some((src, dst, icmp))
    }

    // --- minimal TCP client over the fake TUN --------------------------------

    struct Tcp4Client {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        pending: Vec<u8>,
    }

    impl Tcp4Client {
        fn new(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Self {
            Self {
                src,
                dst,
                sport,
                dport,
                seq: 1000,
                ack: 0,
                pending: Vec::new(),
            }
        }

        fn matches_server(&self, seg: &TcpSeg) -> bool {
            seg.src == self.dst
                && seg.dst == self.src
                && seg.sport == self.dport
                && seg.dport == self.sport
        }

        async fn send_raw(&self, tun: &FakeTun, seq: u32, ack: u32, flags: u8, data: &[u8]) {
            let pkt = build_tcp4(
                self.src, self.dst, self.sport, self.dport, seq, ack, flags, data,
            );
            tun.send(&pkt).await;
        }

        async fn connect(&mut self, tun: &FakeTun, timeout: Duration) -> bool {
            self.send_raw(tun, self.seq, 0, FLAG_SYN, &[]).await;
            let deadline = Instant::now() + timeout;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return false;
                }
                let Some(pkt) = tun.recv(left).await else {
                    return false;
                };
                let Some(seg) = parse_tcp4(&pkt) else {
                    continue;
                };
                if !self.matches_server(&seg) {
                    continue;
                }
                if seg.flags & FLAG_SYN != 0 && seg.flags & FLAG_ACK != 0 {
                    self.seq = self.seq.wrapping_add(1);
                    self.ack = seg.seq.wrapping_add(1);
                    self.send_raw(tun, self.seq, self.ack, FLAG_ACK, &[]).await;
                    return true;
                }
                if seg.flags & 0x04 != 0 {
                    // RST
                    return false;
                }
            }
        }

        async fn send_data(&mut self, tun: &FakeTun, data: &[u8]) {
            self.send_raw(tun, self.seq, self.ack, FLAG_PSH | FLAG_ACK, data)
                .await;
            self.seq = self.seq.wrapping_add(data.len() as u32);
        }

        async fn recv_exact(
            &mut self,
            tun: &FakeTun,
            want: usize,
            timeout: Duration,
        ) -> Option<Vec<u8>> {
            let deadline = Instant::now() + timeout;
            loop {
                if self.pending.len() >= want {
                    return Some(self.pending.drain(..want).collect());
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return None;
                }
                let Some(pkt) = tun.recv(left).await else {
                    return None;
                };
                let Some(seg) = parse_tcp4(&pkt) else {
                    continue;
                };
                if !self.matches_server(&seg) {
                    continue;
                }
                if !seg.payload.is_empty() {
                    if seg.seq == self.ack {
                        self.ack = self.ack.wrapping_add(seg.payload.len() as u32);
                        self.pending.extend_from_slice(&seg.payload);
                        self.send_raw(tun, self.seq, self.ack, FLAG_ACK, &[]).await;
                    } else if seg.seq.wrapping_add(seg.payload.len() as u32) > self.ack {
                        // Overlapping or out-of-order data; ACK what we have so
                        // the server can retransmit cleanly.
                        self.send_raw(tun, self.seq, self.ack, FLAG_ACK, &[]).await;
                    }
                }
                if seg.flags & 0x01 != 0
                    && seg.seq.wrapping_add(seg.payload.len() as u32) == self.ack
                {
                    // FIN consumes one sequence number.
                    self.ack = self.ack.wrapping_add(1);
                    self.send_raw(tun, self.seq, self.ack, FLAG_ACK, &[]).await;
                }
            }
        }
    }

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().expect("ipv4")
    }

    fn v6(s: &str) -> Ipv6Addr {
        s.parse().expect("ipv6")
    }

    // --- tests ----------------------------------------------------------------

    #[test]
    fn start_validates_arguments() {
        let _guard = test_guard();
        assert!(start(-1, 1500, DNS_IP.to_string(), false).is_err());
        assert!(start(0, 1500, "::1".to_string(), false).is_err());
        assert!(start(0, 1500, "not-an-ip".to_string(), false).is_err());
        assert!(!running());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_only_answers_udp_dns_and_drops_other_traffic() {
        let _guard = test_guard();
        let (fd, tun) = FakeTun::new();
        start(fd, 1500, DNS_IP.to_string(), false).expect("start dns-only");
        assert!(running());

        let dns4 = v4(DNS_IP);
        let q = dns_query("blocked.tunnel.test", 0x1234);
        tun.send(&build_udp4(dns4, dns4, 40000, 53, &q)).await;
        let reply = tun.recv(Duration::from_secs(10)).await.expect("dns reply");
        let (src, dst, sport, dport, payload) = parse_udp4(&reply).expect("valid udp4 reply");
        assert_eq!(src, dns4);
        assert_eq!(dst, dns4);
        assert_eq!(sport, 53);
        assert_eq!(dport, 40000);
        let resp = dns_response(&payload).expect("valid dns response");
        assert_eq!(resp.metadata.id, 0x1234);
        assert_eq!(resp.metadata.message_type, MessageType::Response);
        assert_eq!(resp.answers.len(), 1);
        assert!(matches!(&resp.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));

        // Non-DNS traffic is dropped in DNS-only mode.
        let other = build_udp4(dns4, v4("8.8.8.8"), 40001, 53, &q);
        tun.send(&other).await;
        assert!(tun.recv(Duration::from_millis(250)).await.is_none());
        // Non-DNS UDP to the local DNS address is dropped too.
        tun.send(&build_udp4(dns4, dns4, 40002, 5353, b"hello"))
            .await;
        assert!(tun.recv(Duration::from_millis(250)).await.is_none());
        // A fragmented DNS query is dropped (MF flag set).
        let mut frag = build_udp4(dns4, dns4, 40003, 53, &q);
        frag[6] = 0x20;
        tun.send(&frag).await;
        assert!(tun.recv(Duration::from_millis(250)).await.is_none());

        test_cleanup();
        assert!(!running());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_tunnel_answers_icmp_echo_v4_and_v6() {
        let _guard = test_guard();
        let (fd, tun) = FakeTun::new();
        start(fd, 1500, DNS_IP.to_string(), true).expect("start full");
        assert!(running());

        // IPv4 echo request to an arbitrary internet address.
        let src4 = v4(DNS_IP);
        let dst4 = v4("1.1.1.1");
        tun.send(&build_icmp4_echo(src4, dst4, 0x1122, 7, b"ping4"))
            .await;
        let reply = tun.recv(Duration::from_secs(2)).await.expect("icmp4 reply");
        let (r_src, r_dst, icmp) = parse_icmp4(&reply).expect("valid icmp4 reply");
        assert_eq!(r_src, dst4);
        assert_eq!(r_dst, src4);
        assert_eq!(icmp[0], 0); // echo reply
        assert_eq!(icmp[1], 0);
        assert_eq!(u16::from_be_bytes([icmp[4], icmp[5]]), 0x1122);
        assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), 7);
        assert_eq!(&icmp[8..], b"ping4");

        // IPv6 echo request.
        let src6 = v6(VPN_ADDR6);
        let dst6 = v6("2606:4700:4700::1111");
        tun.send(&build_icmp6_echo(src6, dst6, 0x3344, 9, b"ping6"))
            .await;
        let reply6 = tun.recv(Duration::from_secs(2)).await.expect("icmp6 reply");
        let (r_src6, r_dst6, icmp6) = parse_icmp6(&reply6).expect("valid icmp6 reply");
        assert_eq!(r_src6, dst6);
        assert_eq!(r_dst6, src6);
        assert_eq!(icmp6[0], 129); // echo reply
        assert_eq!(icmp6[1], 0);
        assert_eq!(u16::from_be_bytes([icmp6[4], icmp6[5]]), 0x3344);
        assert_eq!(u16::from_be_bytes([icmp6[6], icmp6[7]]), 9);
        assert_eq!(&icmp6[8..], b"ping6");

        test_cleanup();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_tunnel_answers_udp_dns() {
        let _guard = test_guard();
        let (fd, tun) = FakeTun::new();
        start(fd, 1500, DNS_IP.to_string(), true).expect("start full");
        let dns4 = v4(DNS_IP);
        let q = dns_query("blocked.tunnel.test", 0x4321);
        tun.send(&build_udp4(dns4, dns4, 40500, 53, &q)).await;
        let reply = tun.recv(Duration::from_secs(10)).await.expect("dns reply");
        let (src, dst, sport, dport, payload) = parse_udp4(&reply).expect("udp4 reply");
        assert_eq!(src, dns4);
        assert_eq!(dst, dns4);
        assert_eq!(sport, 53);
        assert_eq!(dport, 40500);
        let resp = dns_response(&payload).expect("dns response");
        assert_eq!(resp.metadata.id, 0x4321);
        assert_eq!(resp.answers.len(), 1);
        test_cleanup();
    }

    async fn spawn_tcp_echo() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp echo");
        let addr = listener.local_addr().expect("echo addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_tunnel_forwards_tcp_to_local_echo_server() {
        let _guard = test_guard();
        let echo = spawn_tcp_echo().await;
        let echo_ip = match echo {
            SocketAddr::V4(a) => *a.ip(),
            _ => panic!("expected ipv4 echo address"),
        };
        let (fd, tun) = FakeTun::new();
        start(fd, 1500, DNS_IP.to_string(), true).expect("start full");
        let mut client = Tcp4Client::new(v4(DNS_IP), echo_ip, 41000, echo.port());
        assert!(
            client.connect(&tun, Duration::from_secs(5)).await,
            "TCP handshake through the tunnel"
        );
        client.send_data(&tun, b"ping-tcp").await;
        let echoed = client
            .recv_exact(&tun, 8, Duration::from_secs(5))
            .await
            .expect("echoed payload");
        assert_eq!(echoed, b"ping-tcp");
        test_cleanup();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_tunnel_answers_dns_over_tcp() {
        let _guard = test_guard();
        let (fd, tun) = FakeTun::new();
        start(fd, 1500, DNS_IP.to_string(), true).expect("start full");
        let dns4 = v4(DNS_IP);
        let mut client = Tcp4Client::new(dns4, dns4, 41001, 53);
        assert!(
            client.connect(&tun, Duration::from_secs(5)).await,
            "TCP handshake to DNS address"
        );
        for id in [0x2233u16, 0x2234u16] {
            let q = dns_query("blocked.tunnel.test", id);
            let mut framed = Vec::with_capacity(2 + q.len());
            framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
            framed.extend_from_slice(&q);
            client.send_data(&tun, &framed).await;
            let hdr = client
                .recv_exact(&tun, 2, Duration::from_secs(10))
                .await
                .expect("DNS over TCP length prefix");
            let resp_len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            assert!(resp_len > 12);
            let resp = client
                .recv_exact(&tun, resp_len, Duration::from_secs(10))
                .await
                .expect("DNS over TCP payload");
            let msg = dns_response(&resp).expect("valid DNS response over TCP");
            assert_eq!(msg.metadata.id, id);
            assert_eq!(msg.metadata.message_type, MessageType::Response);
            assert_eq!(msg.answers.len(), 1);
        }
        test_cleanup();
    }

    async fn spawn_udp_echo_v4() -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp echo");
        let addr = sock.local_addr().expect("udp echo addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_tunnel_udp_nat_v4() {
        let _guard = test_guard();
        let echo = spawn_udp_echo_v4().await;
        let echo_ip = match echo {
            SocketAddr::V4(a) => *a.ip(),
            _ => panic!("expected ipv4 echo address"),
        };
        let (fd, tun) = FakeTun::new();
        start(fd, 1500, DNS_IP.to_string(), true).expect("start full");
        let src = v4(DNS_IP);
        let payload = b"hello-udp-nat";
        tun.send(&build_udp4(src, echo_ip, 42000, echo.port(), payload))
            .await;
        let reply = tun
            .recv_matching(Duration::from_secs(5), |p| {
                parse_udp4(p).map(|(_, _, _, dport, _)| dport == 42000).unwrap_or(false)
            })
            .await
            .expect("UDP NAT reply");
        let (r_src, r_dst, r_sport, r_dport, r_payload) =
            parse_udp4(&reply).expect("valid udp4 reply");
        assert_eq!(r_src, echo_ip);
        assert_eq!(r_dst, src);
        assert_eq!(r_sport, echo.port());
        assert_eq!(r_dport, 42000);
        assert_eq!(&r_payload, payload);

        // Second datagram on the same flow also works.
        tun.send(&build_udp4(src, echo_ip, 42000, echo.port(), b"again"))
            .await;
        let reply = tun
            .recv_matching(Duration::from_secs(5), |p| {
                parse_udp4(p).map(|(_, _, _, dport, _)| dport == 42000).unwrap_or(false)
            })
            .await
            .expect("second UDP NAT reply");
        assert_eq!(parse_udp4(&reply).unwrap().4, b"again");
        test_cleanup();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_tunnel_udp_nat_v6() {
        let _guard = test_guard();
        let sock = match tokio::net::UdpSocket::bind("[::1]:0").await {
            Ok(s) => s,
            Err(_) => {
                // No IPv6 loopback on this host; nothing to test.
                eprintln!("skipping IPv6 UDP NAT test: IPv6 loopback unavailable");
                test_cleanup();
                return;
            }
        };
        let echo = sock.local_addr().expect("udp6 echo addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        let echo_ip = match echo {
            SocketAddr::V6(a) => *a.ip(),
            _ => panic!("expected ipv6 echo address"),
        };
        let (fd, tun) = FakeTun::new();
        start(fd, 1500, DNS_IP.to_string(), true).expect("start full");
        let src = v6(VPN_ADDR6);
        let payload = b"hello-v6-udp";
        tun.send(&build_udp6(src, echo_ip, 42001, echo.port(), payload))
            .await;
        let reply = tun
            .recv_matching(Duration::from_secs(5), |p| {
                parse_udp6(p).map(|(_, _, _, dport, _)| dport == 42001).unwrap_or(false)
            })
            .await
            .expect("IPv6 UDP NAT reply");
        let (r_src, r_dst, r_sport, r_dport, r_payload) =
            parse_udp6(&reply).expect("valid udp6 reply");
        assert_eq!(r_src, echo_ip);
        assert_eq!(r_dst, src);
        assert_eq!(r_sport, echo.port());
        assert_eq!(r_dport, 42001);
        assert_eq!(&r_payload, payload);
        test_cleanup();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_tunnel_drops_udp_replies_over_mtu() {
        let _guard = test_guard();
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp server");
        let srv_addr = srv.local_addr().expect("udp server addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = srv.recv_from(&mut buf).await else {
                    break;
                };
                if &buf[..n] == b"big" {
                    let _ = srv.send_to(&vec![7u8; 600], from).await;
                } else {
                    let _ = srv.send_to(&buf[..n], from).await;
                }
            }
        });
        let srv_ip = match srv_addr {
            SocketAddr::V4(a) => *a.ip(),
            _ => panic!("expected ipv4 server address"),
        };
        let (fd, tun) = FakeTun::new();
        start(fd, 600, DNS_IP.to_string(), true).expect("start full with mtu 600");
        let src = v4(DNS_IP);
        tun.send(&build_udp4(src, srv_ip, 42002, srv_addr.port(), b"big"))
            .await;
        // Reply would be 20 + 8 + 600 = 628 bytes > 600 MTU: dropped.
        assert!(
            tun.recv_matching(Duration::from_millis(500), |p| {
                parse_udp4(p)
                    .map(|(_, _, _, dport, _)| dport == 42002)
                    .unwrap_or(false)
            })
            .await
            .is_none(),
            "oversize UDP reply must be dropped"
        );
        // A small reply still passes through the same flow.
        tun.send(&build_udp4(src, srv_ip, 42002, srv_addr.port(), b"small"))
            .await;
        let reply = tun
            .recv_matching(Duration::from_secs(3), |p| {
                parse_udp4(p)
                    .map(|(_, _, _, dport, _)| dport == 42002)
                    .unwrap_or(false)
            })
            .await
            .expect("small UDP reply");
        assert_eq!(parse_udp4(&reply).unwrap().4, b"small");
        test_cleanup();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restart_and_replace_sessions() {
        let _guard = test_guard();

        // First session: DNS-only.
        let (fd1, _tun1) = FakeTun::new();
        start(fd1, 1500, DNS_IP.to_string(), false).expect("start session 1");
        assert!(running());

        // Starting a second session replaces the first.
        let (fd2, tun2) = FakeTun::new();
        start(fd2, 1500, DNS_IP.to_string(), true).expect("start session 2");
        assert!(running());
        let src4 = v4(DNS_IP);
        tun2.send(&build_icmp4_echo(src4, v4("1.1.1.1"), 7, 1, b"x"))
            .await;
        assert!(tun2.recv(Duration::from_secs(2)).await.is_some());

        // stop() ends the session and running() reports false.
        stop();
        assert!(!running());
        // Idempotent stop.
        stop();
        assert!(!running());

        // Start again after stop.
        let (fd3, tun3) = FakeTun::new();
        start(fd3, 1500, DNS_IP.to_string(), false).expect("start session 3");
        assert!(running());
        let q = dns_query("blocked.tunnel.test", 0x4455);
        tun3.send(&build_udp4(src4, src4, 43000, 53, &q)).await;
        let reply = tun3
            .recv(Duration::from_secs(10))
            .await
            .expect("dns reply after restart");
        let (_, _, sport, dport, payload) = parse_udp4(&reply).expect("udp4 reply");
        assert_eq!(sport, 53);
        assert_eq!(dport, 43000);
        assert_eq!(dns_response(&payload).unwrap().metadata.id, 0x4455);

        test_cleanup();
        assert!(!running());
    }
}
