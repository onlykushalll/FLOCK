use crate::shield::app_guard::{run_cmd_timeout, system_dir, system_exe_path, wide};
use crate::shield::domain_hash::{
    expand_hosts_sinkhole_domains, extract_host_from_proxy_target, normalize_host, DomainRuleSet,
    SiteRuleDisplay,
};
use crate::shield::wfp_guard::PUBLIC_DOH_RESOLVER_IPS;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::windows::io::AsRawSocket;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{GlobalFree, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_READONLY, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut core::ffi::c_void,
        dw_option: u32,
        lp_buffer: *const core::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[link(name = "ws2_32")]
extern "system" {
    fn WSAPoll(fd_array: *mut WsaPollFd, fds: u32, timeout_ms: i32) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WsaPollFd {
    fd: usize,
    events: i16,
    revents: i16,
}

const POLL_RDNORM: i16 = 0x0100;
const POLL_WRNORM: i16 = 0x0010;
const POLL_ERR: i16 = 0x0001;
const POLL_HUP: i16 = 0x0002;
const POLL_NVAL: i16 = 0x0004;

const DNS_CACHE_MAX: usize = 64;
const DNS_POS_TTL: Duration = Duration::from_secs(60);
const DNS_NEG_TTL: Duration = Duration::from_secs(10);
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_millis(1500);
const DNS_MAX_INFLIGHT: usize = 8;

struct DnsCacheEntry {
    addrs: Option<Vec<SocketAddr>>,
    expires_at: Instant,
}

#[derive(Default)]
struct DnsCache {
    map: HashMap<(String, u16), DnsCacheEntry>,
    waiters: HashMap<(String, u16), Vec<mpsc::SyncSender<Option<Vec<SocketAddr>>>>>,
}

impl DnsCache {
    fn get(&mut self, key: &(String, u16), now: Instant) -> Option<Option<Vec<SocketAddr>>> {
        if let Some(ent) = self.map.get(key) {
            if ent.expires_at > now {
                return Some(ent.addrs.clone());
            }
            self.map.remove(key);
        }
        None
    }

    fn insert(&mut self, key: (String, u16), addrs: Option<Vec<SocketAddr>>, now: Instant) {
        let ttl = if addrs.is_some() { DNS_POS_TTL } else { DNS_NEG_TTL };
        if self.map.len() >= DNS_CACHE_MAX && !self.map.contains_key(&key) {
            self.map.retain(|_, v| v.expires_at > now);
            while self.map.len() >= DNS_CACHE_MAX {
                let oldest = self
                    .map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.map.remove(&k);
                } else {
                    break;
                }
            }
        }
        self.map.insert(
            key,
            DnsCacheEntry {
                addrs,
                expires_at: now + ttl,
            },
        );
    }
}

static DNS_CACHE: OnceLock<Mutex<DnsCache>> = OnceLock::new();
static DNS_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

struct DnsSlotGuard;
impl Drop for DnsSlotGuard {
    fn drop(&mut self) {
        DNS_INFLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

fn select_ordered_addrs(raw: Vec<SocketAddr>, self_port: u16) -> Vec<SocketAddr> {
    let mut v4_addrs: Vec<SocketAddr> = Vec::with_capacity(2);
    let mut v6_addrs: Vec<SocketAddr> = Vec::with_capacity(2);
    for addr in raw {
        if addr.port() == self_port && is_loopback_or_mapped(addr.ip()) {
            return Vec::new();
        }
        if addr.is_ipv4() && v4_addrs.len() < 2 {
            v4_addrs.push(addr);
        } else if addr.is_ipv6() && v6_addrs.len() < 2 {
            v6_addrs.push(addr);
        }
    }
    v4_addrs.into_iter().chain(v6_addrs).collect()
}

/// Bounded-timeout DNS resolution with per-host single-flight coalescing, 64-entry TTL cache
/// (`60s` positive / `10s` negative), and max `8` concurrent resolver threads.
/// Late resolver answers still populate the cache instead of poisoning it on caller timeout.
fn resolve_host_cached_bounded(host: &str, port: u16, self_port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return select_ordered_addrs(vec![SocketAddr::new(ip, port)], self_port);
    }
    let key = (host.to_ascii_lowercase(), port);
    let cache = DNS_CACHE.get_or_init(|| Mutex::new(DnsCache::default()));
    let now = Instant::now();
    let (tx, rx) = mpsc::sync_channel::<Option<Vec<SocketAddr>>>(1);
    let need_spawn = {
        let Ok(mut g) = cache.lock() else {
            return Vec::new();
        };
        if let Some(hit) = g.get(&key, now) {
            return hit.map(|v| select_ordered_addrs(v, self_port)).unwrap_or_default();
        }
        if let Some(ws) = g.waiters.get_mut(&key) {
            if ws.len() < 32 {
                ws.push(tx);
                false
            } else {
                return Vec::new();
            }
        } else {
            let prev = DNS_INFLIGHT.fetch_add(1, Ordering::AcqRel);
            if prev >= DNS_MAX_INFLIGHT {
                DNS_INFLIGHT.fetch_sub(1, Ordering::AcqRel);
                return Vec::new();
            }
            g.waiters.insert(key.clone(), vec![tx]);
            true
        }
    };
    if need_spawn {
        let key_bg = key.clone();
        let cache_bg = cache;
        let spawned = thread::Builder::new()
            .name("flock-dns".into())
            .spawn(move || {
                let _slot = DnsSlotGuard;
                let resolved = (key_bg.0.as_str(), port)
                    .to_socket_addrs()
                    .ok()
                    .map(|it| it.take(8).collect::<Vec<_>>())
                    .filter(|v| !v.is_empty());
                let waiters = if let Ok(mut g) = cache_bg.lock() {
                    g.insert(key_bg.clone(), resolved.clone(), Instant::now());
                    g.waiters.remove(&key_bg).unwrap_or_default()
                } else {
                    Vec::new()
                };
                for w in waiters {
                    let _ = w.try_send(resolved.clone());
                }
            });
        if spawned.is_err() {
            DNS_INFLIGHT.fetch_sub(1, Ordering::AcqRel);
            if let Ok(mut g) = cache.lock() {
                g.waiters.remove(&key);
            }
            return Vec::new();
        }
    }
    match rx.recv_timeout(DNS_RESOLVE_TIMEOUT) {
        Ok(Some(v)) if !v.is_empty() => select_ordered_addrs(v, self_port),
        _ => Vec::new(),
    }
}

/// Multi-threaded loopback HTTP + HTTPS `CONNECT` sinkhole filter.
/// - Blocked domains are matched via salted SHA-256 digests (`0` plaintext domains stored here)
///   and dropped immediately via socket reset/close with zero HTTP error bodies or FLOCK branding.
/// - Non-blocked requests relay upstream cleanly when `relay_allowed` is enabled.
pub struct LoopbackFilterProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    rules: Arc<RwLock<DomainRuleSet>>,
    rules_gen: Arc<AtomicU64>,
    tunnel_epoch: Arc<AtomicU64>,
    relay_allowed: bool,
    blocked_count: Arc<AtomicU64>,
    allowed_count: Arc<AtomicU64>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LoopbackFilterProxy {
    pub fn start(
        bind_port: u16,
        rules: DomainRuleSet,
        relay_allowed: bool,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", bind_port))
            .map_err(|e| format!("bind loopback proxy: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking listener: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let rules_arc = Arc::new(RwLock::new(rules));
        let rules_gen = Arc::new(AtomicU64::new(0));
        let tunnel_epoch = Arc::new(AtomicU64::new(0));
        let blocked_count = Arc::new(AtomicU64::new(0));
        let allowed_count = Arc::new(AtomicU64::new(0));

        let max_conns: usize = 256;
        let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s_flag = stop.clone();
        let r_arc = rules_arc.clone();
        let rg_arc = rules_gen.clone();
        let te_arc = tunnel_epoch.clone();
        let b_cnt = blocked_count.clone();
        let a_cnt = allowed_count.clone();
        let ac_cnt = active_conns.clone();
        let self_port = addr.port();

        let accept_thread = thread::spawn(move || {
            while !s_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let prev = ac_cnt.fetch_add(1, Ordering::Relaxed);
                        if prev >= max_conns {
                            ac_cnt.fetch_sub(1, Ordering::Relaxed);
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let rr = r_arc.clone();
                        let rg = rg_arc.clone();
                        let te = te_arc.clone();
                        let bc = b_cnt.clone();
                        let ac = a_cnt.clone();
                        let cg = ac_cnt.clone();
                        let sf = s_flag.clone();
                        thread::spawn(move || {
                            struct ConnGuard(Arc<std::sync::atomic::AtomicUsize>);
                            impl Drop for ConnGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::Relaxed);
                                }
                            }
                            let _guard = ConnGuard(cg);
                            handle_proxy_client(stream, rr, rg, te, sf, relay_allowed, self_port, bc, ac);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            rules: rules_arc,
            rules_gen,
            tunnel_epoch,
            relay_allowed,
            blocked_count,
            allowed_count,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn update_rules(&self, new_rules: DomainRuleSet) {
        if let Ok(mut g) = self.rules.write() {
            *g = new_rules;
        }
        self.rules_gen.fetch_add(1, Ordering::Release);
    }

    pub fn close_all_tunnels(&self) {
        self.tunnel_epoch.fetch_add(1, Ordering::Release);
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.blocked_count.load(Ordering::Relaxed),
            self.allowed_count.load(Ordering::Relaxed),
        )
    }

    pub fn is_relay_enabled(&self) -> bool {
        self.relay_allowed
    }
}

impl Drop for LoopbackFilterProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(120));
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

fn is_loopback_or_mapped(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn collect_header_hosts(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("host") {
                let h = parse_host_port(v.trim(), 80).0;
                if !h.is_empty() {
                    return Some(h);
                }
            }
            None
        })
        .collect()
}

fn request_target_blocked(rules: &DomainRuleSet, target_host: &str, header_hosts: &[String]) -> bool {
    if rules.matches_host(target_host) {
        return true;
    }
    header_hosts.iter().any(|hh| rules.matches_host(hh))
}

fn handle_proxy_client(
    mut client: TcpStream,
    rules: Arc<RwLock<DomainRuleSet>>,
    rules_gen: Arc<AtomicU64>,
    tunnel_epoch: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    relay_allowed: bool,
    self_port: u16,
    blocked_count: Arc<AtomicU64>,
    allowed_count: Arc<AtomicU64>,
) {
    let start_gen = rules_gen.load(Ordering::Acquire);
    let start_epoch = tunnel_epoch.load(Ordering::Acquire);
    // Accepted WinSock sockets inherit non-blocking state from listener on Windows; force blocking
    // so read timeouts work deterministically for header & TLS ClientHello SNI inspection.
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

    let mut head_buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    loop {
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                head_buf.extend_from_slice(&chunk[..n]);
                if find_header_end(&head_buf).is_some() || head_buf.len() >= 16384 {
                    break;
                }
            }
        }
    }

    let Some(h_end) = find_header_end(&head_buf) else {
        // Reject HTTP headers lacking `\r\n\r\n` within the 16 KiB limit (closes header-pad bypass).
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    let head_str = String::from_utf8_lossy(&head_buf[..h_end]);
    let all_lines: Vec<&str> = head_str.lines().collect();
    let Some(&req_line) = all_lines.first() else {
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    let method = parts[0];
    let target = parts[1];
    let header_hosts = collect_header_hosts(&all_lines[1..]);
    let (host, port, is_connect) = if method.eq_ignore_ascii_case("CONNECT") {
        let (h, p) = parse_host_port(target, 443);
        (h, p, true)
    } else if let Some(h_raw) =
        extract_host_from_proxy_target(target).or_else(|| header_hosts.first().cloned())
    {
        let (h, p) = parse_host_port(&h_raw, 80);
        (h, p, false)
    } else {
        let _ = client.shutdown(Shutdown::Both);
        return;
    };

    if port == 0 || host.trim().is_empty() {
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    // Check BOTH request target host and ALL HTTP `Host:` headers to close Host-smuggling bypasses.
    // Fail closed (`true`) if the rules RwLock is ever poisoned.
    let blocked = rules
        .read()
        .map(|g| request_target_blocked(&g, &host, &header_hosts))
        .unwrap_or(true);

    if blocked {
        blocked_count.fetch_add(1, Ordering::Relaxed);
        // Zero-branding stealth drop: immediate TCP close without any custom error page.
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    if !relay_allowed {
        allowed_count.fetch_add(1, Ordering::Relaxed);
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    // Prefer IPv4 before IPv6 with short connect timeouts + bounded TTL DNS cache so NAT VMs /
    // dual-stack hosts where AAAA or DNS is blackholed do not stall browsing or leak threads.
    // Also refuse connecting back into our own loopback proxy listener (anti-recursion DoS).
    let ordered_addrs = resolve_host_cached_bounded(&host, port, self_port);
    if ordered_addrs.is_empty() {
        let _ = client.shutdown(Shutdown::Both);
        return;
    }
    let connect_timeout = std::time::Duration::from_millis(1500);
    let mut upstream_opt = None;
    for addr in ordered_addrs {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, connect_timeout) {
            upstream_opt = Some(stream);
            break;
        }
    }
    let Some(mut upstream) = upstream_opt else {
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    // Apply a 60s idle read/write timeout on relayed sockets so half-open peers cannot
    // permanently exhaust the connection pool.
    let idle_timeout = Some(Duration::from_secs(60));
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let _ = client.set_read_timeout(idle_timeout);
    let _ = client.set_write_timeout(idle_timeout);
    let _ = upstream.set_read_timeout(idle_timeout);
    let _ = upstream.set_write_timeout(idle_timeout);

    let mut buf = Vec::with_capacity(4096);
    let mut matched_sni: Option<String> = None;
    if is_connect {
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        // Inspect initial TLS ClientHello SNI (including fragmented multi-chunk / multi-record
        // `0x16` handshakes up to 16 KiB) before sending a byte upstream.
        let mut pkt = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut tls_probe = TlsProbe::NeedMore;
        let _ = client.set_read_timeout(Some(Duration::from_millis(800)));
        loop {
            let now = Instant::now();
            if now >= deadline || buf.len() >= 16384 {
                break;
            }
            let rem = deadline.saturating_duration_since(now).min(Duration::from_millis(600));
            let _ = client.set_read_timeout(Some(rem));
            match client.read(&mut pkt) {
                Ok(0) => {
                    if buf.is_empty() {
                        return;
                    }
                    break;
                }
                Ok(n) => {
                    let keep = n.min(16384usize.saturating_sub(buf.len()));
                    buf.extend_from_slice(&pkt[..keep]);
                    tls_probe = parse_tls_handshake_payload(&buf);
                    match tls_probe {
                        TlsProbe::NeedMore => continue,
                        TlsProbe::NotTls | TlsProbe::Complete(_) | TlsProbe::TooLargeOrInvalid => {
                            break;
                        }
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    break;
                }
                Err(_) => return,
            }
        }
        let _ = client.set_read_timeout(idle_timeout);
        if buf.first() == Some(&0x16) {
            match tls_probe {
                TlsProbe::Complete(ref hs) => {
                    if let Some(sni) = extract_tls_sni_from_handshake(hs) {
                        if rules.read().map(|g| g.matches_host(&sni)).unwrap_or(true) {
                            blocked_count.fetch_add(1, Ordering::Relaxed);
                            let _ = upstream.shutdown(Shutdown::Both);
                            let _ = client.shutdown(Shutdown::Both);
                            return;
                        }
                        matched_sni = Some(sni);
                    }
                }
                TlsProbe::NeedMore | TlsProbe::TooLargeOrInvalid => {
                    // Fail closed on incomplete/oversized/stalled TLS ClientHello fragmentation.
                    blocked_count.fetch_add(1, Ordering::Relaxed);
                    let _ = upstream.shutdown(Shutdown::Both);
                    let _ = client.shutdown(Shutdown::Both);
                    return;
                }
                TlsProbe::NotTls => {}
            }
        } else if !buf.is_empty() && port == 443 && host.parse::<IpAddr>().is_ok() {
            // Fail closed on non-TLS payloads tunnelled via CONNECT <ip-literal>:443.
            blocked_count.fetch_add(1, Ordering::Relaxed);
            let _ = upstream.shutdown(Shutdown::Both);
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
    }

    allowed_count.fetch_add(1, Ordering::Relaxed);
    if is_connect {
        if !buf.is_empty() && upstream.write_all(&buf).is_err() {
            return;
        }
    } else {
        let rewritten = rewrite_http_connection_close(&head_buf);
        if upstream.write_all(&rewritten).is_err() {
            return;
        }
    }

    let mut seen_gen = start_gen;
    let check_revoked = |cur_gen: &mut u64| -> bool {
        let g_now = rules_gen.load(Ordering::Acquire);
        if g_now != *cur_gen {
            *cur_gen = g_now;
            let now_blk = rules
                .read()
                .map(|g| {
                    request_target_blocked(&g, &host, &header_hosts)
                        || matched_sni.as_deref().is_some_and(|s| g.matches_host(s))
                })
                .unwrap_or(true);
            if now_blk {
                blocked_count.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    };
    let _ = relay_bidirectional_wsapoll(
        &mut client,
        &mut upstream,
        &stop,
        &tunnel_epoch,
        start_epoch,
        60_000,
        || check_revoked(&mut seen_gen),
    );
}

/// One-thread-per-tunnel non-blocking bidirectional TCP relay powered by Win32 `WSAPoll`.
/// Halves OS thread count vs the old 2-thread relay (1 thread instead of 2), avoids the Windows
/// `WSAPoll` zero-events `POLLHUP` busy-spin bug by only polling sockets with nonzero `events`,
/// preserves half-close EOF delivery, checks idle expiry on every iteration, and kills tunnels
/// within <=250 ms on `stop`, `tunnel_epoch` bump, or live rule revocation.
fn relay_bidirectional_wsapoll<F>(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    stop: &AtomicBool,
    tunnel_epoch: &AtomicU64,
    start_epoch: u64,
    idle_limit_ms: u64,
    mut check_revoked: F,
) -> usize
where
    F: FnMut() -> bool,
{
    const MAX_BUF: usize = 16_384;
    let _ = client.set_nonblocking(true);
    let _ = upstream.set_nonblocking(true);

    let c_fd = client.as_raw_socket() as usize;
    let u_fd = upstream.as_raw_socket() as usize;
    let mut c_to_u: Vec<u8> = Vec::with_capacity(4096);
    let mut u_to_c: Vec<u8> = Vec::with_capacity(4096);
    let mut c_eof = false;
    let mut u_eof = false;
    let mut c_shut_wr = false;
    let mut u_shut_wr = false;
    let mut tmp = [0u8; 8192];
    let tunnel_start = Instant::now();
    let last_io_ms = AtomicU64::new(0);
    let mut iters = 0usize;

    let touch = || {
        last_io_ms.store(tunnel_start.elapsed().as_millis() as u64, Ordering::Relaxed);
    };

    while !stop.load(Ordering::Relaxed)
        && tunnel_epoch.load(Ordering::Acquire) == start_epoch
        && !(c_eof && c_to_u.is_empty() && u_eof && u_to_c.is_empty())
    {
        iters += 1;
        if check_revoked() || is_idle_expired(tunnel_start, &last_io_ms, idle_limit_ms) {
            break;
        }
        let mut c_ev = 0i16;
        if !c_eof && c_to_u.len() < MAX_BUF {
            c_ev |= POLL_RDNORM;
        }
        if !u_to_c.is_empty() {
            c_ev |= POLL_WRNORM;
        }
        let mut u_ev = 0i16;
        if !u_eof && u_to_c.len() < MAX_BUF {
            u_ev |= POLL_RDNORM;
        }
        if !c_to_u.is_empty() {
            u_ev |= POLL_WRNORM;
        }
        // Only register sockets with nonzero `events`; passing events==0 causes Windows WSAPoll
        // to return POLLHUP immediately in a 100% CPU busy-spin after peer FIN.
        let mut fds = [
            WsaPollFd { fd: 0, events: 0, revents: 0 },
            WsaPollFd { fd: 0, events: 0, revents: 0 },
        ];
        let mut n_fds = 0usize;
        let idx_c = if c_ev != 0 {
            let i = n_fds;
            fds[i] = WsaPollFd { fd: c_fd, events: c_ev, revents: 0 };
            n_fds += 1;
            Some(i)
        } else {
            None
        };
        let idx_u = if u_ev != 0 {
            let i = n_fds;
            fds[i] = WsaPollFd { fd: u_fd, events: u_ev, revents: 0 };
            n_fds += 1;
            Some(i)
        } else {
            None
        };
        if n_fds == 0 {
            break;
        }
        let poll_ms = {
            let elapsed_idle = (tunnel_start.elapsed().as_millis() as u64)
                .saturating_sub(last_io_ms.load(Ordering::Relaxed));
            let rem = idle_limit_ms.saturating_sub(elapsed_idle).clamp(1, 250);
            rem as i32
        };
        let rc = unsafe { WSAPoll(fds.as_mut_ptr(), n_fds as u32, poll_ms) };
        if rc < 0 {
            break;
        }
        if stop.load(Ordering::Relaxed)
            || tunnel_epoch.load(Ordering::Acquire) != start_epoch
            || check_revoked()
        {
            break;
        }
        if rc == 0 {
            continue;
        }
        let c_rev = idx_c.map(|i| fds[i].revents).unwrap_or(0);
        let u_rev = idx_u.map(|i| fds[i].revents).unwrap_or(0);
        if (c_rev & POLL_NVAL) != 0 || (u_rev & POLL_NVAL) != 0 {
            break;
        }

        // Read client -> c_to_u (drain even on POLLHUP/POLLERR so final bytes are never lost).
        if !c_eof
            && c_to_u.len() < MAX_BUF
            && (c_rev & (POLL_RDNORM | POLL_HUP | POLL_ERR)) != 0
        {
            let want = (MAX_BUF - c_to_u.len()).min(tmp.len());
            match client.read(&mut tmp[..want]) {
                Ok(0) => c_eof = true,
                Ok(n) => {
                    c_to_u.extend_from_slice(&tmp[..n]);
                    touch();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        // Read upstream -> u_to_c.
        if !u_eof
            && u_to_c.len() < MAX_BUF
            && (u_rev & (POLL_RDNORM | POLL_HUP | POLL_ERR)) != 0
        {
            let want = (MAX_BUF - u_to_c.len()).min(tmp.len());
            match upstream.read(&mut tmp[..want]) {
                Ok(0) => u_eof = true,
                Ok(n) => {
                    u_to_c.extend_from_slice(&tmp[..n]);
                    touch();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        // Write c_to_u -> upstream (attempt immediately after reading for lowest latency).
        if !c_to_u.is_empty() {
            match upstream.write(&c_to_u) {
                Ok(0) => break,
                Ok(n) => {
                    c_to_u.drain(..n);
                    touch();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        // Write u_to_c -> client.
        if !u_to_c.is_empty() {
            match client.write(&u_to_c) {
                Ok(0) => break,
                Ok(n) => {
                    u_to_c.drain(..n);
                    touch();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        // Propagate half-close cleanly once buffered bytes drain.
        if c_eof && c_to_u.is_empty() && !u_shut_wr {
            let _ = upstream.shutdown(Shutdown::Write);
            u_shut_wr = true;
        }
        if u_eof && u_to_c.is_empty() && !c_shut_wr {
            let _ = client.shutdown(Shutdown::Write);
            c_shut_wr = true;
        }
    }
    let _ = client.shutdown(Shutdown::Both);
    let _ = upstream.shutdown(Shutdown::Both);
    iters
}

fn is_idle_expired(start: Instant, last_io_ms: &AtomicU64, limit_ms: u64) -> bool {
    let now_ms = start.elapsed().as_millis() as u64;
    let prev_ms = last_io_ms.load(Ordering::Relaxed);
    now_ms.saturating_sub(prev_ms) >= limit_ms
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

#[derive(Debug, PartialEq, Eq)]
enum TlsProbe {
    NeedMore,
    NotTls,
    Complete(Vec<u8>),
    TooLargeOrInvalid,
}

fn parse_tls_handshake_payload(buf: &[u8]) -> TlsProbe {
    if buf.is_empty() {
        return TlsProbe::NeedMore;
    }
    if buf[0] != 0x16 {
        return TlsProbe::NotTls;
    }
    let mut pos = 0usize;
    let mut hs: Vec<u8> = Vec::new();
    while pos < buf.len() {
        if buf.len() - pos < 5 {
            return TlsProbe::NeedMore;
        }
        if buf[pos] != 0x16 {
            return if hs.is_empty() {
                TlsProbe::NotTls
            } else {
                TlsProbe::TooLargeOrInvalid
            };
        }
        let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if rec_len == 0 || rec_len > 16384 {
            return TlsProbe::TooLargeOrInvalid;
        }
        let Some(rec_end) = pos.checked_add(5).and_then(|v| v.checked_add(rec_len)) else {
            return TlsProbe::TooLargeOrInvalid;
        };
        if rec_end > buf.len() {
            return TlsProbe::NeedMore;
        }
        if hs.len().saturating_add(rec_len) > 16384 {
            return TlsProbe::TooLargeOrInvalid;
        }
        hs.extend_from_slice(&buf[pos + 5..rec_end]);
        pos = rec_end;
        if hs.len() >= 4 {
            if hs[0] != 0x01 {
                return TlsProbe::NotTls;
            }
            let msg_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
            if msg_len > 16384 {
                return TlsProbe::TooLargeOrInvalid;
            }
            if hs.len() >= 4 + msg_len {
                hs.truncate(4 + msg_len);
                return TlsProbe::Complete(hs);
            }
        }
    }
    TlsProbe::NeedMore
}

fn extract_tls_sni_from_handshake(hs: &[u8]) -> Option<String> {
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let end = hs.len();
    // ClientHello starts at 4 (handshake hdr) + 2 (version) + 32 (random) = 38
    let mut p = 4usize.checked_add(34)?;
    if p >= end {
        return None;
    }
    let sid_len = hs[p] as usize;
    p = p.checked_add(1 + sid_len)?;
    if p + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p = p.checked_add(2 + cs_len)?;
    if p >= end {
        return None;
    }
    let comp_len = hs[p] as usize;
    p = p.checked_add(1 + comp_len)?;
    if p + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2;
    let ext_end = end.min(p.saturating_add(ext_total));
    while p + 4 <= ext_end {
        let ext_ty = u16::from_be_bytes([hs[p], hs[p + 1]]);
        let ext_len = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
        p += 4;
        let next = p.checked_add(ext_len)?;
        if next > ext_end {
            break;
        }
        if ext_ty == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
            let mut sp = p + 2;
            let send = next.min(sp + list_len);
            while sp + 3 <= send {
                let name_ty = hs[sp];
                let name_len = u16::from_be_bytes([hs[sp + 1], hs[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > send {
                    break;
                }
                if name_ty == 0x00 {
                    let s = std::str::from_utf8(&hs[sp..sp + name_len]).ok()?;
                    return normalize_host(s);
                }
                sp += name_len;
            }
        }
        p = next;
    }
    None
}

const CLOUDFLARE_V4_CIDRS: &[([u8; 4], u8)] = &[
    ([173, 245, 48, 0], 20),
    ([103, 21, 244, 0], 22),
    ([103, 22, 200, 0], 22),
    ([103, 31, 4, 0], 22),
    ([141, 101, 64, 0], 18),
    ([108, 162, 192, 0], 18),
    ([190, 93, 240, 0], 20),
    ([188, 114, 96, 0], 20),
    ([197, 234, 240, 0], 22),
    ([198, 41, 128, 0], 17),
    ([162, 158, 0, 0], 15),
    ([104, 16, 0, 0], 13),
    ([104, 24, 0, 0], 14),
    ([172, 64, 0, 0], 13),
    ([131, 0, 72, 0], 22),
];

const CLOUDFLARE_V6_CIDRS: &[([u16; 8], u8)] = &[
    ([0x2400, 0xcb00, 0, 0, 0, 0, 0, 0], 32),
    ([0x2606, 0x4700, 0, 0, 0, 0, 0, 0], 32),
    ([0x2803, 0xf800, 0, 0, 0, 0, 0, 0], 32),
    ([0x2405, 0xb500, 0, 0, 0, 0, 0, 0], 32),
    ([0x2405, 0x8100, 0, 0, 0, 0, 0, 0], 32),
    ([0x2a06, 0x98c0, 0, 0, 0, 0, 0, 0], 29),
    ([0x2c0f, 0xf248, 0, 0, 0, 0, 0, 0], 32),
];

const FASTLY_V4_CIDRS: &[([u8; 4], u8)] = &[
    ([23, 235, 32, 0], 20),
    ([43, 249, 72, 0], 22),
    ([103, 244, 50, 0], 24),
    ([103, 245, 222, 0], 23),
    ([103, 245, 224, 0], 24),
    ([104, 156, 80, 0], 20),
    ([140, 248, 64, 0], 18),
    ([140, 248, 128, 0], 17),
    ([146, 75, 0, 0], 17),
    ([151, 101, 0, 0], 16),
    ([157, 52, 64, 0], 18),
    ([167, 82, 0, 0], 17),
    ([167, 82, 128, 0], 20),
    ([167, 82, 160, 0], 20),
    ([167, 82, 224, 0], 20),
    ([172, 111, 64, 0], 18),
    ([185, 31, 16, 0], 22),
    ([199, 27, 72, 0], 21),
    ([199, 232, 0, 0], 16),
];

const FASTLY_V6_CIDRS: &[([u16; 8], u8)] = &[
    ([0x2a04, 0x4e40, 0, 0, 0, 0, 0, 0], 32),
    ([0x2a04, 0x4e42, 0, 0, 0, 0, 0, 0], 32),
];

fn v4_in_cidr(ip: [u8; 4], net: [u8; 4], prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from_be_bytes(ip) & mask) == (u32::from_be_bytes(net) & mask)
}

fn v6_in_cidr(ip: [u16; 8], net: [u16; 8], prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let ip_u = u128::from_be_bytes(std::net::Ipv6Addr::from(ip).octets());
    let net_u = u128::from_be_bytes(std::net::Ipv6Addr::from(net).octets());
    let mask = if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    };
    (ip_u & mask) == (net_u & mask)
}

/// Returns `true` when `ip` falls inside an official shared multi-tenant CDN prefix
/// (Cloudflare or Fastly), where firewall-level IP blocking would cause collateral outages.
pub fn is_shared_cdn_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            CLOUDFLARE_V4_CIDRS.iter().any(|&(n, p)| v4_in_cidr(oct, n, p))
                || FASTLY_V4_CIDRS.iter().any(|&(n, p)| v4_in_cidr(oct, n, p))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_shared_cdn_ip(&IpAddr::V4(v4));
            }
            let segs = v6.segments();
            CLOUDFLARE_V6_CIDRS.iter().any(|&(n, p)| v6_in_cidr(segs, n, p))
                || FASTLY_V6_CIDRS.iter().any(|&(n, p)| v6_in_cidr(segs, n, p))
        }
    }
}

/// Filters out non-public and shared-CDN IPs, returning `(kept_dedicated_ips, skipped_cdn_count)`.
pub fn filter_dedicated_sinkhole_ips(ips: &[IpAddr]) -> (Vec<IpAddr>, usize) {
    let mut kept = Vec::new();
    let mut skipped_cdn = 0usize;
    for ip in ips {
        if !is_routable_public_ip(ip) {
            continue;
        }
        if is_shared_cdn_ip(ip) {
            skipped_cdn += 1;
            continue;
        }
        if !kept.contains(ip) {
            kept.push(*ip);
        }
    }
    (kept, skipped_cdn)
}

/// Rewrites a plain HTTP/1.x request head to strip `Connection` and `Proxy-Connection` headers
/// and inject `Connection: close` before `\r\n\r\n`, preventing keep-alive multi-host smuggling.
pub fn rewrite_http_connection_close(raw: &[u8]) -> Vec<u8> {
    let Some(h_end) = find_header_end(raw) else {
        return raw.to_vec();
    };
    let head = String::from_utf8_lossy(&raw[..h_end - 4]);
    let body = &raw[h_end..];
    let mut out = Vec::with_capacity(raw.len() + 24);
    for (idx, line) in head.split("\r\n").enumerate() {
        if idx > 0 {
            if let Some((k, _)) = line.split_once(':') {
                let kl = k.trim();
                if kl.eq_ignore_ascii_case("connection")
                    || kl.eq_ignore_ascii_case("proxy-connection")
                {
                    continue;
                }
            }
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    out
}

/// Parses an unencrypted TLS ClientHello record (`0x16`, handshake type `0x01`), including
/// fragmented multi-record handshakes, to extract the SNI `host_name` extension without MITM.
pub fn extract_tls_sni_host(buf: &[u8]) -> Option<String> {
    match parse_tls_handshake_payload(buf) {
        TlsProbe::Complete(hs) => extract_tls_sni_from_handshake(&hs),
        _ => None,
    }
}

pub fn parse_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let h = &rest[..end];
            let p = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|x| x.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (h.to_string(), p);
        }
    }
    if let Some(colon) = s.rfind(':') {
        if let Ok(p) = s[colon + 1..].parse::<u16>() {
            return (s[..colon].to_string(), p);
        }
    }
    (s.to_string(), default_port)
}

/// Captures Windows user proxy state before temporary test/lock activation so cleanup or service shutdown
/// never leaves browsers stuck on a dead loopback proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxySnapshot {
    pub proxy_enable: u32,
    pub proxy_server: String,
    pub proxy_override: String,
    pub auto_config_url: String,
    pub auto_detect: Option<u32>,
}

impl ProxySnapshot {
    pub fn neutral_unlocked() -> Self {
        Self {
            proxy_enable: 0,
            proxy_server: String::new(),
            proxy_override: "<local>".into(),
            auto_config_url: String::new(),
            auto_detect: None,
        }
    }

    pub fn locked_loopback_config(&self, port: u16) -> Self {
        Self {
            proxy_enable: 1,
            proxy_server: format!("127.0.0.1:{port}"),
            proxy_override: "<local>;localhost;127.0.0.1".into(),
            auto_config_url: String::new(),
            auto_detect: Some(0),
        }
    }

    pub fn has_dead_or_self_loopback(&self, self_port: u16) -> bool {
        self.proxy_enable == 1 && is_dead_or_self_loopback_server(&self.proxy_server, self_port)
    }
}

pub fn extract_loopback_proxy_ports(server: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for raw_tok in server.split(|c: char| c == ';' || c == ',' || c.is_whitespace()) {
        let mut tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((_, rhs)) = tok.split_once('=') {
            tok = rhs.trim();
        }
        let low = tok.to_ascii_lowercase();
        let after_scheme = low
            .strip_prefix("http://")
            .or_else(|| low.strip_prefix("https://"))
            .or_else(|| low.strip_prefix("socks5://"))
            .or_else(|| low.strip_prefix("socks4://"))
            .unwrap_or(&low);
        if let Some(rest) = after_scheme.strip_prefix("127.0.0.1:") {
            let port_part = rest.split('/').next().unwrap_or("");
            if let Ok(p) = port_part.parse::<u16>() {
                if p > 0 && !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    ports
}

pub fn is_dead_or_self_loopback_server(server: &str, self_port: u16) -> bool {
    let ports = extract_loopback_proxy_ports(server);
    for p in ports {
        if self_port > 0 && p == self_port {
            return true;
        }
        let sa = SocketAddr::from(([127, 0, 0, 1], p));
        if TcpStream::connect_timeout(&sa, Duration::from_millis(80)).is_err() {
            return true;
        }
    }
    false
}

pub fn has_dead_wininet_loopback_proxy() -> bool {
    read_wininet_proxy().has_dead_or_self_loopback(0)
}

/// Emits a zero-plaintext Firefox policy aligning Firefox with system proxy and locking
/// DoH, QUIC/HTTP3, and Encrypted ClientHello (ECH) off (leaks ZERO blocked domain names).
pub fn build_firefox_neutral_proxy_policy_json() -> String {
    "{\n  \"policies\": {\n    \"DisableEncryptedClientHello\": true,\n    \"Proxy\": {\n      \"Mode\": \"system\",\n      \"Locked\": true\n    },\n    \"DNSOverHTTPS\": {\n      \"Enabled\": false,\n      \"Locked\": true\n    },\n    \"Preferences\": {\n      \"network.dns.echconfig.enabled\": {\n        \"Value\": false,\n        \"Status\": \"locked\"\n      },\n      \"network.dns.http3_echconfig.enabled\": {\n        \"Value\": false,\n        \"Status\": \"locked\"\n      },\n      \"network.dns.use_https_rr_as_altsvc\": {\n        \"Value\": false,\n        \"Status\": \"locked\"\n      },\n      \"network.trr.mode\": {\n        \"Value\": 5,\n        \"Status\": \"locked\"\n      },\n      \"network.http.http3.enabled\": {\n        \"Value\": false,\n        \"Status\": \"locked\"\n      },\n      \"media.peerconnection.ice.proxy_only\": {\n        \"Value\": true,\n        \"Status\": \"locked\"\n      }\n    }\n  }\n}\n".into()
}

/// Emits a locked-session Firefox policy that preserves system proxy / DoH / QUIC / ECH locks
/// and also blocks browser notifications for active blocked origins. Removed cleanly on unlock.
pub fn build_firefox_locked_policy_json(sites: &[SiteRuleDisplay], proxy_port: u16) -> String {
    let mut seen = std::collections::BTreeSet::new();
    let mut ordered = Vec::new();
    let mut push_host = |host: &str| {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if crate::shield::domain_hash::is_valid_hosts_sinkhole_domain(&h)
            && seen.insert(h.clone())
        {
            ordered.push(h);
        }
    };
    let enabled: Vec<SiteRuleDisplay> = sites.iter().filter(|s| s.enabled).cloned().collect();
    for s in &enabled {
        push_host(&s.domain);
        if !s.domain.to_ascii_lowercase().starts_with("www.") {
            push_host(&format!("www.{}", s.domain));
        }
    }
    for host in expand_hosts_sinkhole_domains(&enabled) {
        push_host(&host);
    }
    let blocked_json = ordered
        .iter()
        .take(256)
        .map(|h| format!("          \"https://{h}\""))
        .collect::<Vec<_>>()
        .join(",\n");
    let filter_patterns: Vec<String> = ordered
        .iter()
        .take(1000)
        .map(|h| format!("        \"*://*.{h}/*\""))
        .collect();
    let filter_json = filter_patterns.join(",\n");
    format!(
        "{{\n  \"policies\": {{\n    \"DisableEncryptedClientHello\": true,\n    \"Proxy\": {{\n      \"Mode\": \"manual\",\n      \"HTTPProxy\": \"127.0.0.1:{proxy_port}\",\n      \"UseHTTPProxyForAllProtocols\": true,\n      \"Passthrough\": \"<local>\",\n      \"Locked\": true\n    }},\n    \"DNSOverHTTPS\": {{\n      \"Enabled\": false,\n      \"Locked\": true\n    }},\n    \"WebsiteFilter\": {{\n      \"Block\": [\n{filter_json}\n      ]\n    }},\n    \"Permissions\": {{\n      \"Notifications\": {{\n        \"Block\": [\n{blocked_json}\n        ],\n        \"Locked\": true\n      }}\n    }},\n    \"Preferences\": {{\n      \"network.dns.echconfig.enabled\": {{\n        \"Value\": false,\n        \"Status\": \"locked\"\n      }},\n      \"network.dns.http3_echconfig.enabled\": {{\n        \"Value\": false,\n        \"Status\": \"locked\"\n      }},\n      \"network.dns.use_https_rr_as_altsvc\": {{\n        \"Value\": false,\n        \"Status\": \"locked\"\n      }},\n      \"network.trr.mode\": {{\n        \"Value\": 5,\n        \"Status\": \"locked\"\n      }},\n      \"network.http.http3.enabled\": {{\n        \"Value\": false,\n        \"Status\": \"locked\"\n      }},\n      \"media.peerconnection.ice.proxy_only\": {{\n        \"Value\": true,\n        \"Status\": \"locked\"\n      }}\n    }}\n  }}\n}}\n"
    )
}

/// Emits netsh / WFP UDP-443 QUIC block specification for Chrome/Edge/Firefox during locked mode.
pub fn build_quic_block_rule_spec(rule_name: &str) -> Vec<String> {
    vec![
        format!("name={rule_name}"),
        "dir=out".into(),
        "action=block".into(),
        "protocol=UDP".into(),
        "remoteport=443".into(),
        "enable=yes".into(),
    ]
}

const WININET_REG_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
pub(crate) const DNSCACHE_REG_PATH: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";
pub const DNSCLIENT_POLICY_REG_PATH: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
pub const WINHTTP_POLICY_REG_PATH: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp";
pub const CHROMIUM_ROOT_POLICIES: [&str; 5] = [
    r"SOFTWARE\Policies\Google\Chrome",
    r"SOFTWARE\Policies\Microsoft\Edge",
    r"SOFTWARE\Policies\BraveSoftware\Brave",
    r"SOFTWARE\Policies\Vivaldi",
    r"SOFTWARE\Policies\Opera Software",
];
pub const QUIC_FW_RULE_NAME: &str = "FlockShieldProto_BlockQUIC";
pub const DOT_FW_RULE_NAME_TCP: &str = "FlockShieldProto_BlockDoT_TCP";
pub const DOT_FW_RULE_NAME_UDP: &str = "FlockShieldProto_BlockDoT_UDP";
pub const DOH_FW_RULE_NAME_TCP: &str = "FlockShieldProto_BlockDoH443_TCP";
pub const DOH_FW_RULE_NAME_UDP: &str = "FlockShieldProto_BlockDoH443_UDP";
pub const SITE_IP_FW_RULE_NAME: &str = "FlockShieldProto_BlockSiteIPs";
const HOSTS_START_MARK: &str = "# >>> FLOCK_SHIELD_PROTO_START";
const HOSTS_END_MARK: &str = "# <<< FLOCK_SHIELD_PROTO_END";

pub fn notify_wininet_proxy_changed() {
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    unsafe {
        InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, ptr::null(), 0);
        InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
    }
}

pub fn read_wininet_proxy() -> ProxySnapshot {
    let mut snap = ProxySnapshot::neutral_unlocked();
    let sub_w = wide(WININET_REG_PATH);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return snap;
        }
        snap.proxy_enable = query_reg_dword(hk, "ProxyEnable").unwrap_or(0);
        snap.proxy_server = query_reg_sz(hk, "ProxyServer").unwrap_or_default();
        snap.proxy_override = query_reg_sz(hk, "ProxyOverride").unwrap_or_default();
        snap.auto_config_url = query_reg_sz(hk, "AutoConfigURL").unwrap_or_default();
        snap.auto_detect = query_reg_dword(hk, "AutoDetect");
        RegCloseKey(hk);
    }
    snap
}

pub fn apply_wininet_proxy(snap: &ProxySnapshot) -> Result<(), String> {
    let sub_w = wide(WININET_REG_PATH);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        let rc = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub_w.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_WRITE,
            ptr::null(),
            &mut hk,
            ptr::null_mut(),
        );
        if rc != 0 {
            return Err(format!("open WinINET key err {rc}"));
        }
        let mut first_err: Option<String> = None;
        let mut note_err = |op: &str, r: Result<(), u32>| {
            if let Err(rc) = r {
                if first_err.is_none() {
                    first_err = Some(format!("WinINET {op} err {rc}"));
                }
            }
        };
        if snap.proxy_enable == 0 {
            note_err("ProxyEnable", set_reg_dword(hk, "ProxyEnable", 0));
        }
        if snap.proxy_server.is_empty() {
            let vw = wide("ProxyServer");
            let _ = RegDeleteValueW(hk, vw.as_ptr());
        } else {
            note_err("ProxyServer", set_reg_sz(hk, "ProxyServer", &snap.proxy_server));
        }
        if snap.proxy_override.is_empty() {
            let vw = wide("ProxyOverride");
            let _ = RegDeleteValueW(hk, vw.as_ptr());
        } else {
            note_err(
                "ProxyOverride",
                set_reg_sz(hk, "ProxyOverride", &snap.proxy_override),
            );
        }
        if snap.auto_config_url.is_empty() {
            let vw = wide("AutoConfigURL");
            let _ = RegDeleteValueW(hk, vw.as_ptr());
        } else {
            note_err(
                "AutoConfigURL",
                set_reg_sz(hk, "AutoConfigURL", &snap.auto_config_url),
            );
        }
        match snap.auto_detect {
            Some(v) => {
                note_err("AutoDetect", set_reg_dword(hk, "AutoDetect", v));
            }
            None => {
                let vw = wide("AutoDetect");
                let _ = RegDeleteValueW(hk, vw.as_ptr());
            }
        }
        drop(note_err);
        if snap.proxy_enable != 0 && first_err.is_none() {
            if let Err(rc) = set_reg_dword(hk, "ProxyEnable", snap.proxy_enable) {
                first_err = Some(format!("WinINET ProxyEnable err {rc}"));
            }
        }
        RegCloseKey(hk);
        if let Some(err) = first_err {
            return Err(err);
        }
    }
    notify_wininet_proxy_changed();
    Ok(())
}

pub fn is_routable_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_routable_public_ip(&IpAddr::V4(v4));
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_ll = (segs[0] & 0xffc0) == 0xfe80;
            !v6.is_loopback() && !v6.is_multicast() && !v6.is_unspecified() && !is_ula && !is_ll
        }
    }
}

/// Resolves expanded domain hosts into unique, strictly public non-shared-CDN IPv4/IPv6
/// addresses BEFORE applying the local `hosts` sinkhole, returning `(kept_ips, skipped_cdn)`.
pub fn resolve_safe_sinkhole_ips(domains: &[String], cap: usize) -> (Vec<IpAddr>, usize) {
    let mut raw: Vec<IpAddr> = Vec::new();
    for host in domains {
        if raw.len() >= cap.saturating_mul(2).max(cap) {
            break;
        }
        if let Ok(iter) = (host.as_str(), 443u16).to_socket_addrs() {
            for sa in iter {
                let ip = sa.ip();
                if is_routable_public_ip(&ip) && !raw.contains(&ip) {
                    raw.push(ip);
                }
            }
        }
    }
    let (mut kept, skipped_cdn) = filter_dedicated_sinkhole_ips(&raw);
    kept.truncate(cap);
    (kept, skipped_cdn)
}

pub fn set_quic_firewall_block(enable: bool) -> Result<(), String> {
    let netsh = system_exe_path("netsh.exe");
    std::thread::scope(|s| {
        for name in [
            QUIC_FW_RULE_NAME,
            DOT_FW_RULE_NAME_TCP,
            DOT_FW_RULE_NAME_UDP,
            DOH_FW_RULE_NAME_TCP,
            DOH_FW_RULE_NAME_UDP,
        ] {
            let nsh = &netsh;
            s.spawn(move || {
                let mut cmd = Command::new(nsh);
                cmd.creation_flags(CREATE_NO_WINDOW).args([
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    &format!("name={name}"),
                ]);
                let _ = run_cmd_timeout(cmd, 3000);
            });
        }
    });
    if !enable {
        return Ok(());
    }
    let mut errs = Vec::new();
    let mut args = vec!["advfirewall".to_string(), "firewall".into(), "add".into(), "rule".into()];
    args.extend(build_quic_block_rule_spec(QUIC_FW_RULE_NAME));
    let mut cmd = Command::new(&netsh);
    cmd.creation_flags(CREATE_NO_WINDOW).args(&args);
    let out = run_cmd_timeout(cmd, 3500).map_err(|e| format!("netsh add rule: {e}"))?;
    if !out.status.success() {
        errs.push(format!(
            "netsh QUIC rule failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // Also block DNS-over-TLS (port 853 TCP/UDP) so custom clients cannot sidestep hosts DNS.
    for (rule_name, proto) in [(DOT_FW_RULE_NAME_TCP, "TCP"), (DOT_FW_RULE_NAME_UDP, "UDP")] {
        let mut c = Command::new(&netsh);
        c.creation_flags(CREATE_NO_WINDOW).args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            &format!("protocol={proto}"),
            "remoteport=853",
            "enable=yes",
        ]);
        match run_cmd_timeout(c, 3500) {
            Ok(o) if !o.status.success() => errs.push(format!(
                "netsh {rule_name} failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => errs.push(format!("netsh {rule_name} spawn/timeout failed: {e}")),
            _ => {}
        }
    }
    // Block well-known public DoH resolver IPs strictly on port 443 (TCP+UDP), leaving UDP/53 open.
    let doh_remote = format!("remoteip={}", PUBLIC_DOH_RESOLVER_IPS.join(","));
    for (rule_name, proto) in [(DOH_FW_RULE_NAME_TCP, "TCP"), (DOH_FW_RULE_NAME_UDP, "UDP")] {
        let mut c = Command::new(&netsh);
        c.creation_flags(CREATE_NO_WINDOW).args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            &format!("protocol={proto}"),
            "remoteport=443",
            &doh_remote,
            "enable=yes",
        ]);
        match run_cmd_timeout(c, 3500) {
            Ok(o) if !o.status.success() => errs.push(format!(
                "netsh {rule_name} failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => errs.push(format!("netsh {rule_name} spawn/timeout failed: {e}")),
            _ => {}
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" | "))
    }
}

pub fn set_site_ip_firewall_block(ips: &[IpAddr]) -> Result<(), String> {
    let netsh = system_exe_path("netsh.exe");
    let mut del_cmd = Command::new(&netsh);
    del_cmd.creation_flags(CREATE_NO_WINDOW).args([
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &format!("name={SITE_IP_FW_RULE_NAME}"),
    ]);
    let _ = run_cmd_timeout(del_cmd, 3000);
    let (safe_ips_v, _skipped_cdn) = filter_dedicated_sinkhole_ips(ips);
    let safe_ips: Vec<String> = safe_ips_v.into_iter().map(|ip| ip.to_string()).collect();
    if safe_ips.is_empty() {
        return Ok(());
    }
    let remote = format!("remoteip={}", safe_ips.join(","));
    let mut add_cmd = Command::new(&netsh);
    add_cmd.creation_flags(CREATE_NO_WINDOW).args([
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={SITE_IP_FW_RULE_NAME}"),
        "dir=out",
        "action=block",
        "protocol=ANY",
        &remote,
        "enable=yes",
    ]);
    let out = run_cmd_timeout(add_cmd, 3500).map_err(|e| format!("netsh add IP rule: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "netsh IP block failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Allowlisted snapshot of a single HKLM DWORD/SZ policy value so unlock restores prior
/// corporate/enterprise settings verbatim instead of wiping them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegValSnap {
    Missing,
    Dword(u32),
    Sz(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyValueSnapshot {
    pub subkey: String,
    pub name: String,
    pub prior: RegValSnap,
}

impl PolicyValueSnapshot {
    pub fn serialize_line(&self) -> String {
        let sk_h = crate::shield::domain_hash::to_hex(self.subkey.as_bytes());
        let nm_h = crate::shield::domain_hash::to_hex(self.name.as_bytes());
        match &self.prior {
            RegValSnap::Missing => format!("POL_VAL={sk_h}|{nm_h}|M|"),
            RegValSnap::Dword(v) => format!("POL_VAL={sk_h}|{nm_h}|D|{v}"),
            RegValSnap::Sz(s) => format!(
                "POL_VAL={sk_h}|{nm_h}|S|{}",
                crate::shield::domain_hash::to_hex(s.as_bytes())
            ),
        }
    }

    pub fn parse_line(rest: &str) -> Option<Self> {
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 4 {
            return None;
        }
        let subkey = String::from_utf8(crate::shield::live_guard::decode_hex(parts[0].trim())?).ok()?;
        let name = String::from_utf8(crate::shield::live_guard::decode_hex(parts[1].trim())?).ok()?;
        if !is_allowed_policy_value(&subkey, &name) {
            return None;
        }
        let prior = match parts[2].trim() {
            "M" => RegValSnap::Missing,
            "D" => RegValSnap::Dword(parts[3].trim().parse().ok()?),
            "S" => {
                let s = String::from_utf8(crate::shield::live_guard::decode_hex(parts[3].trim())?).ok()?;
                if s.len() > 1024 || s.chars().any(|c| c.is_control()) {
                    return None;
                }
                RegValSnap::Sz(s)
            }
            _ => return None,
        };
        Some(Self { subkey, name, prior })
    }
}

pub fn is_allowed_policy_value(subkey: &str, name: &str) -> bool {
    if CHROMIUM_ROOT_POLICIES.iter().any(|r| r.eq_ignore_ascii_case(subkey)) {
        if matches!(
            name,
            "QuicAllowed"
                | "BuiltInDnsClientEnabled"
                | "EncryptedClientHelloEnabled"
                | "DnsOverHttpsMode"
                | "ProxySettings"
                | "ProxyMode"
                | "ProxyServer"
                | "ProxyBypassList"
                | "WebRtcIPHandling"
        ) {
            return true;
        }
        if subkey.eq_ignore_ascii_case(r"SOFTWARE\Policies\BraveSoftware\Brave")
            && matches!(name, "TorDisabled" | "BraveVPNDisabled" | "BraveWalletDisabled")
        {
            return true;
        }
        return false;
    }
    if subkey.eq_ignore_ascii_case(DNSCLIENT_POLICY_REG_PATH) {
        return matches!(name, "DoHPolicy" | "DisableSmartNameResolution");
    }
    if subkey.eq_ignore_ascii_case(DNSCACHE_REG_PATH) {
        return matches!(name, "DisableParallelAandAAAA" | "EnableAutoDoh");
    }
    if subkey.eq_ignore_ascii_case(WINHTTP_POLICY_REG_PATH) {
        return name == "DisableWpad";
    }
    false
}

fn read_hklm_val_snap(subkey: &str, name: &str) -> RegValSnap {
    let sub_w = wide(subkey);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return RegValSnap::Missing;
        }
        let res = if let Some(d) = query_reg_dword(hk, name) {
            RegValSnap::Dword(d)
        } else if let Some(s) = query_reg_sz(hk, name) {
            RegValSnap::Sz(s)
        } else {
            RegValSnap::Missing
        };
        RegCloseKey(hk);
        res
    }
}

pub fn snapshot_os_and_browser_policies() -> Vec<PolicyValueSnapshot> {
    let mut snaps = Vec::new();
    for sub in CHROMIUM_ROOT_POLICIES {
        let mut names = vec![
            "QuicAllowed",
            "BuiltInDnsClientEnabled",
            "EncryptedClientHelloEnabled",
            "DnsOverHttpsMode",
            "ProxySettings",
            "ProxyMode",
            "ProxyServer",
            "ProxyBypassList",
            "WebRtcIPHandling",
        ];
        if sub.contains("Brave") {
            names.extend(["TorDisabled", "BraveVPNDisabled", "BraveWalletDisabled"]);
        }
        for name in names {
            let raw_prior = read_hklm_val_snap(sub, name);
            // Never snapshot FLOCK's own lock values (left behind by a crash without recovery) as
            // the user's original enterprise policy, otherwise every unlock re-applies them forever.
            let is_flock_proxy_srv = name == "ProxyServer"
                && matches!(&raw_prior, RegValSnap::Sz(s) if s.contains("127.0.0.1:"));
            let prior = if is_flock_set_policy_value(sub, name, &raw_prior) || is_flock_proxy_srv {
                RegValSnap::Missing
            } else {
                raw_prior
            };
            snaps.push(PolicyValueSnapshot {
                subkey: sub.into(),
                name: name.into(),
                prior,
            });
        }
    }
    for (sub, name) in [
        (DNSCLIENT_POLICY_REG_PATH, "DoHPolicy"),
        (DNSCLIENT_POLICY_REG_PATH, "DisableSmartNameResolution"),
        (DNSCACHE_REG_PATH, "DisableParallelAandAAAA"),
        (WINHTTP_POLICY_REG_PATH, "DisableWpad"),
    ] {
        let raw_prior = read_hklm_val_snap(sub, name);
        let prior = if is_flock_set_policy_value(sub, name, &raw_prior) {
            RegValSnap::Missing
        } else {
            raw_prior
        };
        snaps.push(PolicyValueSnapshot {
            subkey: sub.into(),
            name: name.into(),
            prior,
        });
    }
    snaps
}

pub fn restore_os_and_browser_policies(snaps: &[PolicyValueSnapshot]) -> Result<(), String> {
    let mut errs = Vec::new();
    for snap in snaps {
        if !is_allowed_policy_value(&snap.subkey, &snap.name) {
            errs.push(format!("rejected non-allowlisted policy {}\\{}", snap.subkey, snap.name));
            continue;
        }
        let sub_w = wide(&snap.subkey);
        unsafe {
            let mut hk: HKEY = ptr::null_mut();
            let rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_WRITE, &mut hk);
            if rc == 2 {
                if !matches!(snap.prior, RegValSnap::Missing) {
                    let crc = RegCreateKeyExW(
                        HKEY_LOCAL_MACHINE,
                        sub_w.as_ptr(),
                        0,
                        ptr::null(),
                        0,
                        KEY_WRITE,
                        ptr::null(),
                        &mut hk,
                        ptr::null_mut(),
                    );
                    if crc != 0 {
                        errs.push(format!("recreate {} err {crc}", snap.subkey));
                        continue;
                    }
                } else {
                    continue;
                }
            } else if rc != 0 {
                errs.push(format!("open {} err {rc}", snap.subkey));
                continue;
            }
            let res = match &snap.prior {
                RegValSnap::Missing => {
                    let vw = wide(&snap.name);
                    let drc = RegDeleteValueW(hk, vw.as_ptr());
                    if drc == 0 || drc == 2 { Ok(()) } else { Err(drc) }
                }
                RegValSnap::Dword(v) => set_reg_dword(hk, &snap.name, *v),
                RegValSnap::Sz(s) => set_reg_sz(hk, &snap.name, s),
            };
            RegCloseKey(hk);
            if let Err(e) = res {
                errs.push(format!("restore {}\\{} err {e}", snap.subkey, snap.name));
            }
        }
    }
    if errs.is_empty() {
        cleanup_empty_policy_roots();
        Ok(())
    } else {
        cleanup_empty_policy_roots();
        Err(errs.join(" | "))
    }
}

fn is_flock_set_policy_value(subkey: &str, name: &str, val: &RegValSnap) -> bool {
    match (name, val) {
        ("QuicAllowed", RegValSnap::Dword(0))
        | ("BuiltInDnsClientEnabled", RegValSnap::Dword(0))
        | ("EncryptedClientHelloEnabled", RegValSnap::Dword(0))
        | ("DoHPolicy", RegValSnap::Dword(1))
        | ("DisableSmartNameResolution", RegValSnap::Dword(1))
        | ("DisableParallelAandAAAA", RegValSnap::Dword(1))
        | ("DisableWpad", RegValSnap::Dword(1)) => true,
        ("DnsOverHttpsMode", RegValSnap::Sz(s)) if s.eq_ignore_ascii_case("off") => true,
        ("WebRtcIPHandling", RegValSnap::Sz(s))
            if s.eq_ignore_ascii_case("disable_non_proxied_udp") =>
        {
            true
        }
        ("ProxySettings", RegValSnap::Sz(s)) if s.contains("127.0.0.1:") => true,
        ("TorDisabled", RegValSnap::Dword(1))
        | ("BraveVPNDisabled", RegValSnap::Dword(1))
        | ("BraveWalletDisabled", RegValSnap::Dword(1))
            if subkey.contains("Brave") =>
        {
            true
        }
        _ => false,
    }
}

/// Clears any FLOCK-managed HKLM policy value missing from `skip` ONLY when its live value
/// matches the exact value FLOCK writes (so unrelated enterprise policies stay untouched).
pub fn clear_flock_only_policy_values(skip: &[PolicyValueSnapshot]) -> Result<(), String> {
    let is_skipped = |sub: &str, name: &str| {
        skip.iter()
            .any(|s| s.subkey.eq_ignore_ascii_case(sub) && s.name.eq_ignore_ascii_case(name))
    };
    let mut errs = Vec::new();
    let delete_val = |sub: &str, name: &str, errs: &mut Vec<String>| unsafe {
        let sub_w = wide(sub);
        let mut hk: HKEY = ptr::null_mut();
        let rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_WRITE, &mut hk);
        if rc == 2 {
            return;
        }
        if rc != 0 {
            errs.push(format!("open policy {sub} err {rc}"));
            return;
        }
        let vw = wide(name);
        let drc = RegDeleteValueW(hk, vw.as_ptr());
        RegCloseKey(hk);
        if drc != 0 && drc != 2 {
            errs.push(format!("delete {sub}\\{name} err {drc}"));
        }
    };
    for sub in CHROMIUM_ROOT_POLICIES {
        let mut names = vec![
            "QuicAllowed",
            "BuiltInDnsClientEnabled",
            "EncryptedClientHelloEnabled",
            "DnsOverHttpsMode",
            "ProxySettings",
            "WebRtcIPHandling",
        ];
        if sub.contains("Brave") {
            names.extend(["TorDisabled", "BraveVPNDisabled", "BraveWalletDisabled"]);
        }
        for name in names {
            if is_skipped(sub, name) {
                continue;
            }
            let cur = read_hklm_val_snap(sub, name);
            if is_flock_set_policy_value(sub, name, &cur) {
                delete_val(sub, name, &mut errs);
            }
        }
        if !is_skipped(sub, "ProxyServer") {
            if let RegValSnap::Sz(ref srv) = read_hklm_val_snap(sub, "ProxyServer") {
                if srv.contains("127.0.0.1:") {
                    for dep in ["ProxyMode", "ProxyServer", "ProxyBypassList"] {
                        if !is_skipped(sub, dep) {
                            delete_val(sub, dep, &mut errs);
                        }
                    }
                }
            }
        }
    }
    for (sub, name) in [
        (DNSCLIENT_POLICY_REG_PATH, "DoHPolicy"),
        (DNSCLIENT_POLICY_REG_PATH, "DisableSmartNameResolution"),
        (DNSCACHE_REG_PATH, "DisableParallelAandAAAA"),
        (WINHTTP_POLICY_REG_PATH, "DisableWpad"),
    ] {
        if is_skipped(sub, name) {
            continue;
        }
        let cur = read_hklm_val_snap(sub, name);
        if is_flock_set_policy_value(sub, name, &cur) {
            delete_val(sub, name, &mut errs);
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" | "))
    }
}

pub fn delete_hklm_policy_key_if_empty(subkey: &str) {
    let allowed = CHROMIUM_ROOT_POLICIES
        .iter()
        .any(|r| r.eq_ignore_ascii_case(subkey))
        || subkey.eq_ignore_ascii_case(DNSCLIENT_POLICY_REG_PATH);
    if !allowed {
        return;
    }
    let sub_w = wide(subkey);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return;
        }
        let mut nbuf = [0u16; 256];
        let mut nlen = nbuf.len() as u32;
        let has_values = RegEnumValueW(
            hk,
            0,
            nbuf.as_mut_ptr(),
            &mut nlen,
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != ERROR_NO_MORE_ITEMS;
        let mut kbuf = [0u16; 256];
        let mut klen = kbuf.len() as u32;
        let has_subkeys = RegEnumKeyExW(
            hk,
            0,
            kbuf.as_mut_ptr(),
            &mut klen,
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != ERROR_NO_MORE_ITEMS;
        RegCloseKey(hk);
        if !has_values && !has_subkeys {
            let _ = RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub_w.as_ptr());
        }
    }
}

pub fn cleanup_empty_policy_roots() {
    for sub in CHROMIUM_ROOT_POLICIES {
        delete_hklm_policy_key_if_empty(sub);
    }
    delete_hklm_policy_key_if_empty(DNSCLIENT_POLICY_REG_PATH);
}

pub fn broadcast_policy_changed() {
    let pol = wide("Policy");
    unsafe {
        let mut res: usize = 0;
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            pol.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            600,
            &mut res,
        );
    }
}

pub fn hosts_has_flock_markers() -> bool {
    std::fs::read_to_string(hosts_file_path())
        .map(|s| s.contains(HOSTS_START_MARK))
        .unwrap_or(false)
}

pub fn has_stale_policy_leftovers() -> bool {
    unsafe {
        for sub in CHROMIUM_ROOT_POLICIES {
            let mut names = vec![
                "QuicAllowed",
                "BuiltInDnsClientEnabled",
                "EncryptedClientHelloEnabled",
                "DnsOverHttpsMode",
                "ProxySettings",
                "WebRtcIPHandling",
            ];
            if sub.contains("Brave") {
                names.extend(["TorDisabled", "BraveVPNDisabled", "BraveWalletDisabled"]);
            }
            for name in names {
                let cur = read_hklm_val_snap(sub, name);
                if is_flock_set_policy_value(sub, name, &cur) {
                    return true;
                }
            }
            if let RegValSnap::Sz(ref srv) = read_hklm_val_snap(sub, "ProxyServer") {
                if srv.contains("127.0.0.1:") {
                    return true;
                }
            }
            for child in ["URLBlocklist", "NotificationsBlockedForUrls"] {
                let full = format!(r"{sub}\{child}");
                let mut chk: HKEY = ptr::null_mut();
                if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&full).as_ptr(), 0, KEY_READ, &mut chk) == 0
                {
                    let mut nbuf = [0u16; 64];
                    let mut nlen = nbuf.len() as u32;
                    let non_empty = RegEnumValueW(
                        chk,
                        0,
                        nbuf.as_mut_ptr(),
                        &mut nlen,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    ) != ERROR_NO_MORE_ITEMS;
                    RegCloseKey(chk);
                    if non_empty {
                        return true;
                    }
                }
            }
        }
        if read_windows_autodoh() == Some(0) {
            return true;
        }
        for (sub, name) in [
            (DNSCLIENT_POLICY_REG_PATH, "DoHPolicy"),
            (DNSCLIENT_POLICY_REG_PATH, "DisableSmartNameResolution"),
            (DNSCACHE_REG_PATH, "DisableParallelAandAAAA"),
            (WINHTTP_POLICY_REG_PATH, "DisableWpad"),
        ] {
            let cur = read_hklm_val_snap(sub, name);
            if is_flock_set_policy_value(sub, name, &cur) {
                return true;
            }
        }
    }
    false
}

pub fn set_os_dns_and_wpad_policies(enable: bool) -> Result<(), String> {
    let entries: [(&str, &str, u32); 4] = [
        (DNSCLIENT_POLICY_REG_PATH, "DoHPolicy", 1),
        (DNSCLIENT_POLICY_REG_PATH, "DisableSmartNameResolution", 1),
        (DNSCACHE_REG_PATH, "DisableParallelAandAAAA", 1),
        (WINHTTP_POLICY_REG_PATH, "DisableWpad", 1),
    ];
    let mut errs = Vec::new();
    for (sub, name, val) in entries {
        let sub_w = wide(sub);
        unsafe {
            if enable {
                let mut hk: HKEY = ptr::null_mut();
                let rc = RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    sub_w.as_ptr(),
                    0,
                    ptr::null(),
                    0,
                    KEY_WRITE,
                    ptr::null(),
                    &mut hk,
                    ptr::null_mut(),
                );
                if rc != 0 {
                    errs.push(format!("open policy {sub} err {rc}"));
                    continue;
                }
                let r = set_reg_dword(hk, name, val);
                RegCloseKey(hk);
                if let Err(e) = r {
                    errs.push(format!("set {sub}\\{name} err {e}"));
                }
            } else {
                let mut hk: HKEY = ptr::null_mut();
                let rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_WRITE, &mut hk);
                if rc == 0 {
                    let vw = wide(name);
                    let drc = RegDeleteValueW(hk, vw.as_ptr());
                    RegCloseKey(hk);
                    if drc != 0 && drc != 2 {
                        errs.push(format!("delete {sub}\\{name} err {drc}"));
                    }
                } else if rc != 2 {
                    errs.push(format!("open policy {sub} err {rc}"));
                }
            }
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" | "))
    }
}

pub fn set_browser_doh_quic_policies(enable: bool, proxy_port: Option<u16>) -> Result<(), String> {
    let mut errs = Vec::new();
    for sub in CHROMIUM_ROOT_POLICIES {
        let sub_w = wide(sub);
        unsafe {
            if enable {
                let mut hk: HKEY = ptr::null_mut();
                let rc = RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    sub_w.as_ptr(),
                    0,
                    ptr::null(),
                    0,
                    KEY_WRITE,
                    ptr::null(),
                    &mut hk,
                    ptr::null_mut(),
                );
                if rc != 0 {
                    errs.push(format!("open policy {sub} err {rc}"));
                    continue;
                }
                let mut note_err = |op: &str, r: Result<(), u32>| {
                    if let Err(rc) = r {
                        errs.push(format!("policy {sub}\\{op} err {rc}"));
                    }
                };
                note_err("QuicAllowed", set_reg_dword(hk, "QuicAllowed", 0));
                note_err(
                    "BuiltInDnsClientEnabled",
                    set_reg_dword(hk, "BuiltInDnsClientEnabled", 0),
                );
                note_err(
                    "EncryptedClientHelloEnabled",
                    set_reg_dword(hk, "EncryptedClientHelloEnabled", 0),
                );
                note_err("DnsOverHttpsMode", set_reg_sz(hk, "DnsOverHttpsMode", "off"));
                note_err(
                    "WebRtcIPHandling",
                    set_reg_sz(hk, "WebRtcIPHandling", "disable_non_proxied_udp"),
                );
                if let Some(port) = proxy_port {
                    let json = format!(
                        "{{\"ProxyMode\":\"fixed_servers\",\"ProxyServer\":\"127.0.0.1:{port}\",\"ProxyBypassList\":\"<local>;localhost;127.0.0.1\"}}"
                    );
                    note_err("ProxySettings", set_reg_sz(hk, "ProxySettings", &json));
                    for dep in ["ProxyMode", "ProxyServer", "ProxyBypassList"] {
                        let vw = wide(dep);
                        let _ = RegDeleteValueW(hk, vw.as_ptr());
                    }
                }
                if sub.contains("Brave") {
                    note_err("TorDisabled", set_reg_dword(hk, "TorDisabled", 1));
                    note_err("BraveVPNDisabled", set_reg_dword(hk, "BraveVPNDisabled", 1));
                    note_err(
                        "BraveWalletDisabled",
                        set_reg_dword(hk, "BraveWalletDisabled", 1),
                    );
                }
                RegCloseKey(hk);
            } else {
                let mut hk: HKEY = ptr::null_mut();
                let rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_WRITE, &mut hk);
                if rc == 0 {
                    for val_name in [
                        "QuicAllowed",
                        "BuiltInDnsClientEnabled",
                        "EncryptedClientHelloEnabled",
                        "DnsOverHttpsMode",
                        "ProxySettings",
                        "ProxyMode",
                        "ProxyServer",
                        "ProxyBypassList",
                        "WebRtcIPHandling",
                        "TorDisabled",
                        "BraveVPNDisabled",
                        "BraveWalletDisabled",
                    ] {
                        let vw = wide(val_name);
                        let drc = RegDeleteValueW(hk, vw.as_ptr());
                        if drc != 0 && drc != 2 {
                            errs.push(format!("delete {sub}\\{val_name} err {drc}"));
                        }
                    }
                    RegCloseKey(hk);
                } else if rc != 2 {
                    errs.push(format!("open policy {sub} err {rc}"));
                }
                delete_hklm_policy_key_if_empty(sub);
            }
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" | "))
    }
}

/// Reads current Windows 11 DNS Client Auto-DoH policy (`None` if unset in HKLM).
pub fn read_windows_autodoh() -> Option<u32> {
    let sub_w = wide(DNSCACHE_REG_PATH);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
            return None;
        }
        let val = query_reg_dword(hk, "EnableAutoDoh");
        RegCloseKey(hk);
        val
    }
}

pub fn set_windows_autodoh(val: Option<u32>) -> Result<(), String> {
    let sub_w = wide(DNSCACHE_REG_PATH);
    unsafe {
        let mut hk: HKEY = ptr::null_mut();
        let rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_WRITE,
            ptr::null(),
            &mut hk,
            ptr::null_mut(),
        );
        if rc != 0 {
            return Err(format!("open Dnscache policy err {rc}"));
        }
        let write_err = match val {
            Some(v) => set_reg_dword(hk, "EnableAutoDoh", v)
                .err()
                .map(|rc| format!("set EnableAutoDoh err {rc}")),
            None => {
                let vw = wide("EnableAutoDoh");
                let _ = RegDeleteValueW(hk, vw.as_ptr());
                None
            }
        };
        RegCloseKey(hk);
        if let Some(err) = write_err {
            return Err(err);
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinHttpSnapshot {
    pub direct: bool,
    pub proxy_server: String,
    pub bypass_list: String,
}

impl WinHttpSnapshot {
    pub fn has_dead_or_self_loopback(&self, self_port: u16) -> bool {
        !self.direct && is_dead_or_self_loopback_server(&self.proxy_server, self_port)
    }
}

impl Default for WinHttpSnapshot {
    fn default() -> Self {
        Self {
            direct: true,
            proxy_server: String::new(),
            bypass_list: String::new(),
        }
    }
}

pub fn parse_winhttp_show_output(raw: &str) -> WinHttpSnapshot {
    if raw.to_ascii_lowercase().contains("direct access (no proxy server)") {
        return WinHttpSnapshot::default();
    }
    let mut server = String::new();
    let mut bypass = String::new();
    for line in raw.lines() {
        let tr = line.trim();
        if let Some((_, rhs)) = tr.split_once("Proxy Server(s)") {
            if let Some((_, val)) = rhs.split_once(':') {
                server = val.trim().to_string();
            }
        } else if let Some((_, rhs)) = tr.split_once("Bypass List") {
            if let Some((_, val)) = rhs.split_once(':') {
                let cleaned = val.trim();
                if !cleaned.eq_ignore_ascii_case("(none)") {
                    bypass = cleaned.to_string();
                }
            }
        }
    }
    if server.is_empty() {
        WinHttpSnapshot::default()
    } else {
        WinHttpSnapshot {
            direct: false,
            proxy_server: server,
            bypass_list: bypass,
        }
    }
}

pub fn is_safe_winhttp_server(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_' | b';' | b'[' | b']'))
}

pub fn is_safe_winhttp_bypass(s: &str) -> bool {
    s.len() <= 1024
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_' | b'*' | b';' | b'<' | b'>'))
}

#[repr(C)]
struct WinHttpProxyInfoRaw {
    dw_access_type: u32,
    lpsz_proxy: *mut u16,
    lpsz_proxy_bypass: *mut u16,
}

#[link(name = "winhttp")]
extern "system" {
    fn WinHttpGetDefaultProxyConfiguration(p_proxy_info: *mut WinHttpProxyInfoRaw) -> i32;
    fn WinHttpSetDefaultProxyConfiguration(p_proxy_info: *const WinHttpProxyInfoRaw) -> i32;
}

const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_ACCESS_TYPE_NAMED_PROXY: u32 = 3;

unsafe fn read_pwstr_and_global_free(p: *mut u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 && len < 4096 {
        len += 1;
    }
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
    let _ = GlobalFree(p as _);
    s
}

pub fn read_winhttp_proxy() -> WinHttpSnapshot {
    let mut info = WinHttpProxyInfoRaw {
        dw_access_type: 0,
        lpsz_proxy: ptr::null_mut(),
        lpsz_proxy_bypass: ptr::null_mut(),
    };
    let ok = unsafe { WinHttpGetDefaultProxyConfiguration(&mut info) };
    if ok == 0 {
        return WinHttpSnapshot::default();
    }
    let server = unsafe { read_pwstr_and_global_free(info.lpsz_proxy) };
    let bypass = unsafe { read_pwstr_and_global_free(info.lpsz_proxy_bypass) };
    if info.dw_access_type != WINHTTP_ACCESS_TYPE_NAMED_PROXY || server.is_empty() {
        WinHttpSnapshot::default()
    } else {
        WinHttpSnapshot {
            direct: false,
            proxy_server: server,
            bypass_list: bypass,
        }
    }
}

pub fn apply_winhttp_loopback_proxy(port: u16) -> Result<(), String> {
    let mut srv_w = wide(&format!("127.0.0.1:{port}"));
    let mut byp_w = wide("<local>;localhost;127.0.0.1");
    let info = WinHttpProxyInfoRaw {
        dw_access_type: WINHTTP_ACCESS_TYPE_NAMED_PROXY,
        lpsz_proxy: srv_w.as_mut_ptr(),
        lpsz_proxy_bypass: byp_w.as_mut_ptr(),
    };
    let ok = unsafe { WinHttpSetDefaultProxyConfiguration(&info) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("WinHttpSetDefaultProxyConfiguration(set) failed: {err}"));
    }
    Ok(())
}

pub fn restore_winhttp_proxy(snap: &WinHttpSnapshot) -> Result<(), String> {
    if snap.direct || snap.proxy_server.is_empty() {
        let info = WinHttpProxyInfoRaw {
            dw_access_type: WINHTTP_ACCESS_TYPE_NO_PROXY,
            lpsz_proxy: ptr::null_mut(),
            lpsz_proxy_bypass: ptr::null_mut(),
        };
        let ok = unsafe { WinHttpSetDefaultProxyConfiguration(&info) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("WinHttpSetDefaultProxyConfiguration(reset) failed: {err}"));
        }
        return Ok(());
    }
    if !is_safe_winhttp_server(&snap.proxy_server) || !is_safe_winhttp_bypass(&snap.bypass_list) {
        return Err("Rejected unsafe characters in WinHTTP proxy snapshot".into());
    }
    let mut srv_w = wide(&snap.proxy_server);
    let mut byp_w = wide(if snap.bypass_list.is_empty() {
        "<local>"
    } else {
        snap.bypass_list.as_str()
    });
    let info = WinHttpProxyInfoRaw {
        dw_access_type: WINHTTP_ACCESS_TYPE_NAMED_PROXY,
        lpsz_proxy: srv_w.as_mut_ptr(),
        lpsz_proxy_bypass: byp_w.as_mut_ptr(),
    };
    let ok = unsafe { WinHttpSetDefaultProxyConfiguration(&info) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("WinHttpSetDefaultProxyConfiguration(restore) failed: {err}"));
    }
    Ok(())
}

pub fn hosts_file_path() -> std::path::PathBuf {
    system_dir().join("drivers").join("etc").join("hosts")
}

pub fn build_hosts_sinkhole_block(sites: &[SiteRuleDisplay]) -> String {
    let domains = expand_hosts_sinkhole_domains(sites);
    if domains.is_empty() {
        return String::new();
    }
    let mut block = String::from(HOSTS_START_MARK);
    block.push_str("\r\n");
    for d in domains {
        block.push_str(&format!("0.0.0.0 {d}\r\n:: {d}\r\n"));
    }
    block.push_str(HOSTS_END_MARK);
    block.push_str("\r\n");
    block
}

pub fn strip_hosts_markers(existing: &str) -> String {
    let mut out = String::with_capacity(existing.len());
    let mut inside = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == HOSTS_START_MARK {
            inside = true;
            continue;
        }
        if trimmed == HOSTS_END_MARK {
            inside = false;
            continue;
        }
        if !inside {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    if inside {
        // Start marker lacked a matching end marker — abort stripping to avoid dropping entries.
        return existing.to_string();
    }
    out
}

pub fn set_hosts_readonly(hosts_p: &Path, readonly: bool) {
    let wp: Vec<u16> = hosts_p
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let attrs = GetFileAttributesW(wp.as_ptr());
        if attrs != INVALID_FILE_ATTRIBUTES {
            let next = if readonly {
                attrs | FILE_ATTRIBUTE_READONLY
            } else {
                attrs & !FILE_ATTRIBUTE_READONLY
            };
            let _ = SetFileAttributesW(wp.as_ptr(), next);
        }
    }
}

fn write_hosts_atomic(hosts_p: &Path, content: &[u8]) -> Result<(), String> {
    let parent = hosts_p.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!("hosts.flock.{}.tmp", std::process::id()));
    set_hosts_readonly(&tmp, false);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("create hosts temp: {e}"))?;
        if let Err(e) = f.write_all(content).and_then(|_| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("write hosts temp: {e}"));
        }
    }
    set_hosts_readonly(hosts_p, false);
    let mut last_err = None;
    for attempt in 0..6 {
        match std::fs::rename(&tmp, hosts_p) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 5 {
                    set_hosts_readonly(hosts_p, false);
                    std::thread::sleep(Duration::from_millis(60));
                }
            }
        }
    }
    let rename_err = last_err.unwrap();
    if matches!(rename_err.raw_os_error(), Some(5) | Some(32)) {
        let mut last_fb_err = None;
        for attempt in 0..6 {
            set_hosts_readonly(hosts_p, false);
            let res = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(hosts_p)
                .and_then(|mut f| f.write_all(content).and_then(|_| f.sync_all()));
            match res {
                Ok(()) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Ok(());
                }
                Err(e) => {
                    let retryable = matches!(e.raw_os_error(), Some(5) | Some(32));
                    last_fb_err = Some(e);
                    if retryable && attempt < 5 {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    break;
                }
            }
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "atomic replace hosts ({rename_err}) and in-place fallback: {}",
            last_fb_err.unwrap()
        ));
    }
    let _ = std::fs::remove_file(&tmp);
    Err(format!("atomic replace hosts: {rename_err}"))
}

pub fn apply_hosts_sinkhole_to_path(hosts_p: &Path, sites: &[SiteRuleDisplay]) -> Result<(), String> {
    set_hosts_readonly(hosts_p, false);
    let cur = std::fs::read_to_string(hosts_p).map_err(|e| format!("read hosts: {e}"))?;
    if cur.contains(HOSTS_START_MARK) && !cur.contains(HOSTS_END_MARK) {
        return Err("hosts file contains unterminated FLOCK marker block".into());
    }
    let mut clean = strip_hosts_markers(&cur);
    let block = build_hosts_sinkhole_block(sites);
    if !block.is_empty() {
        if !clean.is_empty() && !clean.ends_with('\n') {
            clean.push_str("\r\n");
        }
        clean.push_str(&block);
    }
    write_hosts_atomic(hosts_p, clean.as_bytes())
}

pub fn remove_hosts_sinkhole_from_path(hosts_p: &Path) -> Result<(), String> {
    set_hosts_readonly(hosts_p, false);
    let cur = match std::fs::read_to_string(hosts_p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read hosts for restore: {e}")),
    };
    if !cur.contains(HOSTS_START_MARK) {
        return Ok(());
    }
    if !cur.contains(HOSTS_END_MARK) {
        return Err("hosts file contains unterminated FLOCK marker block".into());
    }
    let clean = strip_hosts_markers(&cur);
    write_hosts_atomic(hosts_p, clean.as_bytes())
}

/// Flushes the Windows DNS resolver cache directly via `dnsapi.dll!DnsFlushResolverCache`
/// (in-process, <0.2ms, zero subprocess overhead); falls back to timed `ipconfig /flushdns`.
pub fn flush_dns_cache() {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    type DnsFlushFn = unsafe extern "system" fn() -> i32;
    static DNS_FLUSH_FN: OnceLock<Option<DnsFlushFn>> = OnceLock::new();
    let f_opt = *DNS_FLUSH_FN.get_or_init(|| unsafe {
        let dnsapi = system_exe_path("dnsapi.dll");
        let h = LoadLibraryW(wide(&dnsapi.to_string_lossy()).as_ptr());
        if h.is_null() {
            return None;
        }
        GetProcAddress(h, b"DnsFlushResolverCache\0".as_ptr()).map(|p| std::mem::transmute(p))
    });
    let ok = f_opt.map(|f| unsafe { f() != 0 }).unwrap_or(false);
    if !ok {
        let mut cmd = Command::new(system_exe_path("ipconfig.exe"));
        cmd.creation_flags(CREATE_NO_WINDOW).arg("/flushdns");
        let _ = run_cmd_timeout(cmd, 2500);
    }
}

pub(crate) unsafe fn query_reg_dword(hk: HKEY, name: &str) -> Option<u32> {
    let nw = wide(name);
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut sz = 4u32;
    if RegQueryValueExW(hk, nw.as_ptr(), ptr::null(), &mut ty, &mut val as *mut u32 as *mut u8, &mut sz) == 0
        && ty == REG_DWORD
    {
        Some(val)
    } else {
        None
    }
}

pub(crate) unsafe fn query_reg_sz(hk: HKEY, name: &str) -> Option<String> {
    let nw = wide(name);
    let mut ty = 0u32;
    let mut bytes = 0u32;
    if RegQueryValueExW(hk, nw.as_ptr(), ptr::null(), &mut ty, ptr::null_mut(), &mut bytes) != 0
        || ty != REG_SZ
        || bytes < 2
        || bytes > 16384
        || bytes % 2 != 0
    {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize + 1) / 2];
    let mut cap = (buf.len() * 2) as u32;
    if RegQueryValueExW(hk, nw.as_ptr(), ptr::null(), &mut ty, buf.as_mut_ptr() as *mut u8, &mut cap) != 0
        || ty != REG_SZ
        || cap % 2 != 0
    {
        return None;
    }
    let units = (cap as usize / 2).min(buf.len());
    let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
    Some(String::from_utf16_lossy(&buf[..end]))
}

pub(crate) unsafe fn set_reg_dword(hk: HKEY, name: &str, val: u32) -> Result<(), u32> {
    let nw = wide(name);
    let rc = RegSetValueExW(hk, nw.as_ptr(), 0, REG_DWORD, &val as *const u32 as *const u8, 4);
    if rc == 0 { Ok(()) } else { Err(rc) }
}

pub(crate) unsafe fn set_reg_sz(hk: HKEY, name: &str, val: &str) -> Result<(), u32> {
    let nw = wide(name);
    let vw = wide(val);
    let rc = RegSetValueExW(hk, nw.as_ptr(), 0, REG_SZ, vw.as_ptr() as *const u8, (vw.len() * 2) as u32);
    if rc == 0 { Ok(()) } else { Err(rc) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shield::domain_hash::sample_preset_sites;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn proxy_security_guards_block_smuggling_recursion_and_utf8_headers() {
        assert!(is_loopback_or_mapped(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_loopback_or_mapped(IpAddr::V4(Ipv4Addr::new(127, 9, 8, 7))));
        assert!(is_loopback_or_mapped(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        assert!(is_loopback_or_mapped(IpAddr::V6(mapped)));
        assert!(!is_loopback_or_mapped(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        // Multi-byte UTF-8 header must never panic on slice boundaries (panic=abort safety!)
        let weird_lines = ["éé: 1", "Host: example.com", "host: m.instagram.com."];
        let hosts = collect_header_hosts(&weird_lines);
        assert_eq!(hosts, vec!["example.com", "m.instagram.com."]);

        let rules = DomainRuleSet::from_rules([0x11u8; 32], &sample_preset_sites());
        assert!(request_target_blocked(&rules, "example.com", &hosts));
        assert!(request_target_blocked(&rules, "instagram.com.", &[]));
        assert!(!request_target_blocked(&rules, "example.com", &["docs.rs".into()]));

        // Live LoopbackFilterProxy must refuse Host-smuggling HTTP request and loopback recursion.
        let px = LoopbackFilterProxy::start(0, rules, true).unwrap();
        let port = px.addr().port();

        let mut c1 = TcpStream::connect(px.addr()).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c1.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nHost: instagram.com\r\n\r\n").unwrap();
        let mut out = [0u8; 64];
        let n = c1.read(&mut out).unwrap_or(0);
        assert_eq!(n, 0, "Host-smuggled request must be dropped silently");

        let mut c2 = TcpStream::connect(px.addr()).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c2.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).unwrap();
        let n2 = c2.read(&mut out).unwrap_or(0);
        assert_eq!(n2, 0, "Self-loopback recursion must be dropped immediately");

        // Oversized / unterminated HTTP header (>16 KiB without \r\n\r\n) must be rejected.
        let mut c3 = TcpStream::connect(px.addr()).unwrap();
        c3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let pad = format!("GET http://example.com/ HTTP/1.1\r\nX-Pad: {}", "A".repeat(16500));
        let _ = c3.write_all(pad.as_bytes());
        let n3 = c3.read(&mut out).unwrap_or(0);
        assert_eq!(n3, 0, "Header lacking CRLFCRLF within 16 KiB must be rejected");
        assert!(px.stats().0 >= 1);
    }

    #[test]
    fn hosts_protection_ip_filters_and_fragmented_tls_sni() {
        // Unterminated start marker must not drop remainder of hosts file.
        let corrupt = "127.0.0.1 localhost\r\n# >>> FLOCK_SHIELD_PROTO_START\r\n0.0.0.0 instagram.com\r\n10.0.0.5 keep.internal\r\n";
        assert_eq!(strip_hosts_markers(corrupt), corrupt);

        // apply_hosts_sinkhole_to_path must fail instead of wiping hosts when missing/unreadable.
        let missing = std::env::temp_dir().join(format!("flock-missing-hosts-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        assert!(apply_hosts_sinkhole_to_path(&missing, &sample_preset_sites()).is_err());

        // CGNAT (100.64.0.0/10) and IPv4-mapped IPv6 private/loopback must be rejected as non-public.
        assert!(!is_routable_public_ip(&IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_routable_public_ip(&IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254))));
        assert!(is_routable_public_ip(&IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
        assert!(!is_routable_public_ip(&IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped())));
        assert!(!is_routable_public_ip(&IpAddr::V6(Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped())));
        assert!(is_routable_public_ip(&IpAddr::V6(Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped())));

        // Multi-record fragmented TLS ClientHello SNI extraction.
        let sni = b"instagram.com";
        let mut sni_ext = Vec::new();
        let entry_len = 1 + 2 + sni.len();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        ch_body.extend_from_slice(&[0xAA; 32]); // random
        ch_body.push(0); // session id len
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        ch_body.extend_from_slice(&[0x13, 0x01]);
        ch_body.push(1); // compression len
        ch_body.push(0);
        ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let ml = ch_body.len();
        hs.push(((ml >> 16) & 0xff) as u8);
        hs.push(((ml >> 8) & 0xff) as u8);
        hs.push((ml & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mid = hs.len() / 2;
        let mut frag_rec = Vec::new();
        for part in [&hs[..mid], &hs[mid..]] {
            frag_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
            frag_rec.extend_from_slice(&(part.len() as u16).to_be_bytes());
            frag_rec.extend_from_slice(part);
        }
        assert_eq!(extract_tls_sni_host(&frag_rec), Some("instagram.com".into()));
        // Strict WinHTTP validators reject whitespace, quotes, '=' and control chars.
        assert!(is_safe_winhttp_server("proxy.corp:8080"));
        assert!(!is_safe_winhttp_server("http=evil:80"));
        assert!(!is_safe_winhttp_server("proxy:80 --flag"));
        assert!(!is_safe_winhttp_server("\"proxy:80\""));
        assert!(is_safe_winhttp_bypass("<local>;*.internal"));
        assert!(!is_safe_winhttp_bypass("*.internal \"bad\""));
    }

    #[test]
    fn shared_cdn_filter_keepalive_rewrite_and_firefox_policy() {
        // Cloudflare & Fastly shared prefixes must be skipped; dedicated public IPs kept.
        assert!(is_shared_cdn_ip(&IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))));
        assert!(is_shared_cdn_ip(&IpAddr::V4(Ipv4Addr::new(172, 64, 10, 5))));
        assert!(is_shared_cdn_ip(&IpAddr::V4(Ipv4Addr::new(151, 101, 1, 69))));
        assert!(is_shared_cdn_ip(&IpAddr::V6("2606:4700::1111".parse().unwrap())));
        assert!(is_shared_cdn_ip(&IpAddr::V6("2a04:4e42::200".parse().unwrap())));
        assert!(!is_shared_cdn_ip(&IpAddr::V4(Ipv4Addr::new(157, 240, 1, 35))));
        assert!(!is_shared_cdn_ip(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

        let (kept, skipped) = filter_dedicated_sinkhole_ips(&[
            IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(151, 101, 1, 69)),
            IpAddr::V4(Ipv4Addr::new(157, 240, 1, 35)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        ]);
        assert_eq!(kept, vec![IpAddr::V4(Ipv4Addr::new(157, 240, 1, 35))]);
        assert_eq!(skipped, 2);

        // Plain HTTP rewrite strips Connection / Proxy-Connection and enforces Connection: close.
        let req = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive, TE\r\nX-Test: 1\r\n\r\nBODY";
        let rw = rewrite_http_connection_close(req);
        let rw_s = String::from_utf8(rw).unwrap();
        assert!(!rw_s.to_ascii_lowercase().contains("proxy-connection:"));
        assert!(!rw_s.to_ascii_lowercase().contains("keep-alive"));
        assert!(rw_s.contains("\r\nConnection: close\r\n\r\nBODY"));
        assert!(rw_s.contains("X-Test: 1\r\n"));

        // Firefox locked policy sets manual loopback proxy, ECH off, WebsiteFilter, and locked prefs.
        let ff = build_firefox_locked_policy_json(&sample_preset_sites(), 43210);
        assert!(ff.contains("\"DisableEncryptedClientHello\": true"));
        assert!(ff.contains("\"HTTPProxy\": \"127.0.0.1:43210\""));
        assert!(ff.contains("\"UseHTTPProxyForAllProtocols\": true"));
        assert!(ff.contains("\"WebsiteFilter\""));
        assert!(ff.contains("*://*.instagram.com/*"));
        assert!(ff.contains("\"network.http.http3.enabled\""));
        assert!(ff.contains("\"network.dns.use_https_rr_as_altsvc\""));
        assert!(ff.contains("\"network.dns.http3_echconfig.enabled\""));
        assert!(ff.contains("\"media.peerconnection.ice.proxy_only\""));

        // PolicyValueSnapshot allowlist blocks arbitrary HKLM keys.
        let evil_snap = PolicyValueSnapshot {
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            name: "Evil".into(),
            prior: RegValSnap::Sz(r"C:\evil.exe".into()),
        };
        assert!(PolicyValueSnapshot::parse_line(
            evil_snap.serialize_line().strip_prefix("POL_VAL=").unwrap()
        )
        .is_none());
        let ok_snap = PolicyValueSnapshot {
            subkey: r"SOFTWARE\Policies\Google\Chrome".into(),
            name: "ProxySettings".into(),
            prior: RegValSnap::Sz(r#"{"ProxyMode":"direct"}"#.into()),
        };
        assert_eq!(
            PolicyValueSnapshot::parse_line(
                ok_snap.serialize_line().strip_prefix("POL_VAL=").unwrap()
            ),
            Some(ok_snap)
        );
    }

    #[test]
    fn write_hosts_atomic_overwrites_readonly_and_stale_tmp() {
        let dir = std::env::temp_dir().join(format!("flock-hosts-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("hosts");
        let tmp = dir.join(format!("hosts.flock.{}.tmp", std::process::id()));

        std::fs::write(&target, b"old content\r\n").unwrap();
        set_hosts_readonly(&target, true);
        std::fs::write(&tmp, b"stale temp\r\n").unwrap();
        set_hosts_readonly(&tmp, true);

        write_hosts_atomic(&target, b"new content\r\n").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new content\r\n");
        assert!(!tmp.exists(), "temp file must be removed after atomic swap");

        set_hosts_readonly(&target, false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_port_detection_policy_matcher_and_shared_idle() {
        assert_eq!(extract_loopback_proxy_ports("127.0.0.1:54321"), vec![54321]);
        assert_eq!(
            extract_loopback_proxy_ports("http=127.0.0.1:54321;https=http://127.0.0.1:54322;ftp=proxy.corp:8080"),
            vec![54321, 54322]
        );
        assert!(extract_loopback_proxy_ports("proxy.corp:8080").is_empty());
        assert!(extract_loopback_proxy_ports("127.0.0.1:99999").is_empty());

        let live = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = live.local_addr().unwrap().port();
        // Active listener belonging to another app (self_port != live_port) is preserved.
        assert!(!is_dead_or_self_loopback_server(&format!("127.0.0.1:{live_port}"), 0));
        // Our own listener port is always treated as stale/self and cleared.
        assert!(is_dead_or_self_loopback_server(&format!("127.0.0.1:{live_port}"), live_port));
        // Drop listener so port is dead; dead loopback proxy must be detected and cleared.
        drop(live);
        assert!(is_dead_or_self_loopback_server(&format!("127.0.0.1:{live_port}"), 0));

        // FLOCK policy matcher leaves unrelated enterprise values alone.
        assert!(is_flock_set_policy_value(
            r"SOFTWARE\Policies\Google\Chrome",
            "QuicAllowed",
            &RegValSnap::Dword(0)
        ));
        assert!(!is_flock_set_policy_value(
            r"SOFTWARE\Policies\Google\Chrome",
            "QuicAllowed",
            &RegValSnap::Dword(1)
        ));
        assert!(is_flock_set_policy_value(
            r"SOFTWARE\Policies\Google\Chrome",
            "DnsOverHttpsMode",
            &RegValSnap::Sz("off".into())
        ));
        assert!(!is_flock_set_policy_value(
            r"SOFTWARE\Policies\Google\Chrome",
            "DnsOverHttpsMode",
            &RegValSnap::Sz("automatic".into())
        ));
        assert!(is_flock_set_policy_value(
            r"SOFTWARE\Policies\Google\Chrome",
            "ProxySettings",
            &RegValSnap::Sz(r#"{"ProxyServer":"127.0.0.1:41234"}"#.into())
        ));
        assert!(!is_flock_set_policy_value(
            r"SOFTWARE\Policies\Google\Chrome",
            "ProxySettings",
            &RegValSnap::Sz(r#"{"ProxyServer":"proxy.corp:8080"}"#.into())
        ));

        // Shared bidirectional idle timer only expires after full window with zero traffic in either half.
        let t0 = Instant::now();
        let last = AtomicU64::new(0);
        assert!(!is_idle_expired(t0, &last, 60_000));
        last.store(60_000, Ordering::Relaxed);
        assert!(!is_idle_expired(t0, &last, 60_000));
        assert!(is_idle_expired(t0 - Duration::from_millis(61_000), &AtomicU64::new(0), 60_000));
    }

    #[test]
    fn dns_cache_hits_expires_and_caps_entries() {
        let mut cache = DnsCache::default();
        let t0 = Instant::now();
        let addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        cache.insert(("example.com".into(), 443), Some(vec![addr]), t0);
        assert_eq!(cache.get(&("example.com".into(), 443), t0 + Duration::from_secs(30)), Some(Some(vec![addr])));
        assert_eq!(cache.get(&("example.com".into(), 443), t0 + Duration::from_secs(61)), None);

        cache.insert(("bad.invalid".into(), 443), None, t0);
        assert_eq!(cache.get(&("bad.invalid".into(), 443), t0 + Duration::from_secs(5)), Some(None));
        assert_eq!(cache.get(&("bad.invalid".into(), 443), t0 + Duration::from_secs(11)), None);

        for i in 0..80u32 {
            cache.insert((format!("h{i}.example"), 443), Some(vec![addr]), t0 + Duration::from_millis(i as u64));
        }
        assert!(cache.map.len() <= DNS_CACHE_MAX);
        // Self-loopback anti-recursion filter works.
        let loop_addr: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        assert!(select_ordered_addrs(vec![loop_addr], 54321).is_empty());
        assert_eq!(select_ordered_addrs(vec![loop_addr], 54322), vec![loop_addr]);
    }

    #[test]
    fn wsapoll_single_thread_relay_half_close_and_epoch_kill() {
        // 1. Half-close echo: client sends payload + Shutdown::Write, server reads to EOF and replies.
        let srv_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv_l.local_addr().unwrap();
        let srv_t = thread::spawn(move || {
            let (mut s, _) = srv_l.accept().unwrap();
            let mut body = Vec::new();
            s.read_to_end(&mut body).unwrap();
            s.write_all(b"ECHO:").unwrap();
            s.write_all(&body).unwrap();
            let _ = s.shutdown(Shutdown::Write);
        });
        let px_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let px_addr = px_l.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let epoch = Arc::new(AtomicU64::new(0));
        let stop_r = stop.clone();
        let ep_r = epoch.clone();
        let relay_t = thread::spawn(move || {
            let (mut c, _) = px_l.accept().unwrap();
            let mut u = TcpStream::connect(srv_addr).unwrap();
            relay_bidirectional_wsapoll(&mut c, &mut u, &stop_r, &ep_r, 0, 5000, || false);
        });
        let mut cli = TcpStream::connect(px_addr).unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        cli.write_all(b"hello-wsapoll").unwrap();
        cli.shutdown(Shutdown::Write).unwrap();
        let mut resp = Vec::new();
        cli.read_to_end(&mut resp).unwrap();
        assert_eq!(resp, b"ECHO:hello-wsapoll");
        srv_t.join().unwrap();
        relay_t.join().unwrap();

        // 2. Epoch bump kills idle relay promptly (<= 600 ms).
        let srv_l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr2 = srv_l2.local_addr().unwrap();
        let px_l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let px_addr2 = px_l2.local_addr().unwrap();
        let ep2 = Arc::new(AtomicU64::new(1));
        let ep2_r = ep2.clone();
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop2_r = stop2.clone();
        let t0 = Instant::now();
        let srv_hold = thread::spawn(move || {
            let (_s, _) = srv_l2.accept().unwrap();
            thread::sleep(Duration::from_millis(800));
        });
        let relay2 = thread::spawn(move || {
            let (mut c, _) = px_l2.accept().unwrap();
            let mut u = TcpStream::connect(srv_addr2).unwrap();
            relay_bidirectional_wsapoll(&mut c, &mut u, &stop2_r, &ep2_r, 1, 60_000, || false);
        });
        let _cli2 = TcpStream::connect(px_addr2).unwrap();
        thread::sleep(Duration::from_millis(80));
        ep2.fetch_add(1, Ordering::Release);
        relay2.join().unwrap();
        assert!(t0.elapsed() < Duration::from_millis(750), "epoch kill too slow: {:?}", t0.elapsed());
        let _ = srv_hold.join();

        // 3. Half-close with silent peer must NOT busy-spin on Windows WSAPoll POLLHUP,
        //    and must cleanly expire on idle_limit_ms.
        let srv_l3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr3 = srv_l3.local_addr().unwrap();
        let srv_silent = thread::spawn(move || {
            let (mut s, _) = srv_l3.accept().unwrap();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf);
            thread::sleep(Duration::from_millis(450));
        });
        let px_l3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let px_addr3 = px_l3.local_addr().unwrap();
        let stop3 = Arc::new(AtomicBool::new(false));
        let ep3 = Arc::new(AtomicU64::new(0));
        let stop3_r = stop3.clone();
        let ep3_r = ep3.clone();
        let t_idle = Instant::now();
        let relay3 = thread::spawn(move || {
            let (mut c, _) = px_l3.accept().unwrap();
            let mut u = TcpStream::connect(srv_addr3).unwrap();
            relay_bidirectional_wsapoll(&mut c, &mut u, &stop3_r, &ep3_r, 0, 220, || false)
        });
        let mut cli3 = TcpStream::connect(px_addr3).unwrap();
        cli3.write_all(b"half").unwrap();
        cli3.shutdown(Shutdown::Write).unwrap();
        let iters = relay3.join().unwrap();
        let elapsed = t_idle.elapsed();
        assert!(elapsed >= Duration::from_millis(180) && elapsed < Duration::from_millis(800), "idle timeout off: {:?}", elapsed);
        assert!(iters < 20, "WSAPoll busy-spun after client FIN: iters={iters}");
        let _ = srv_silent.join();
    }
}
