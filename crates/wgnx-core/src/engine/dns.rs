//! Names from `# Host = name` lines (no address), looked up through the
//! config's `DNS =` servers over the tunnel.
//!
//! Homebrew resolves names through the console's resolver (sfdnsres), which
//! sends its queries itself and never through the tunnel, so a name only a
//! server behind the tunnel knows can't be found that way. The engine asks
//! that server itself, from the overlay netstack, and the answers join the
//! hosts file with the other names (the driver rewrites it on
//! [`super::Event::HostsChanged`]). Only listed names: there's no hook for
//! the rest.
//!
//! One A query per name at a time, to the servers in order: a server that
//! doesn't answer within [`QUERY_TIMEOUT`], or answers without an address,
//! hands over to the next. An answer is kept for its TTL (clamped to
//! [`TTL_MIN`]..=[`TTL_MAX`]) and asked for again after three quarters of
//! it, so a refresh that fails leaves the last good address until it
//! expires. A round where no server gave an address is tried again after
//! [`RETRY_MIN`], doubling up to [`RETRY_MAX`], and sooner when the tunnel
//! comes back (a handshake, or the network returning). Each name logs a
//! failure once until it next succeeds.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;

use crate::netstack::{Netstack, SockId};
use crate::time::Instant;

/// How long one server gets to answer one query.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounds on how long an answer is kept: dnsmasq gives local names a TTL of
/// 0 by default, and a long TTL would hide a move for hours.
pub const TTL_MIN: Duration = Duration::from_secs(60);
pub const TTL_MAX: Duration = Duration::from_secs(3600);
/// Wait after a round with no address, doubling up to RETRY_MAX.
pub const RETRY_MIN: Duration = Duration::from_secs(5);
pub const RETRY_MAX: Duration = Duration::from_secs(300);
/// Names looked up at most (the hosts block and the stand-ins are shared
/// with the peers' names).
pub const MAX_LOOKUPS: usize = 16;

const DNS_PORT: u16 = 53;

struct Lookup {
    name: String,
    /// The last good address, and when it stops being used.
    answer: Option<(Ipv4Addr, Instant)>,
    /// When the next round starts; None while one is under way.
    due: Option<Instant>,
    query: Option<Query>,
    /// Wait after the next failed round.
    retry: Duration,
    /// A failure was logged since the last success.
    failure_logged: bool,
}

struct Query {
    id: u16,
    /// Index into the servers.
    server: usize,
    sent: Instant,
    /// What the first server said, for the log if none gives an address.
    first_failure: Option<String>,
}

/// What a reply to one of our queries says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reply {
    /// An address, and the shortest TTL on the way to it (CNAMEs too).
    Address(Ipv4Addr, u32),
    /// No address: why, for the log.
    Failure(String),
}

pub struct Resolver {
    servers: Vec<Ipv4Addr>,
    names: Vec<Lookup>,
    sock: Option<SockId>,
    next_id: u16,
    changed: bool,
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Resolver {
    pub fn new() -> Self {
        let seed = crate::rng::bytes32().map_or(0x5a5a, |b| u16::from_le_bytes([b[0], b[1]]));
        Self { servers: Vec::new(), names: Vec::new(), sock: None, next_id: seed, changed: false }
    }

    /// Replaces the names and servers (from a reload). Names kept keep their
    /// answers; new ones are asked for at once. Opens the overlay socket the
    /// queries use, or closes it when there's nothing to ask.
    pub fn configure(&mut self, names: Vec<String>, servers: Vec<Ipv4Addr>, net: &mut Netstack, now: Instant) {
        let mut old = core::mem::take(&mut self.names);
        for name in names.into_iter().take(MAX_LOOKUPS) {
            let kept = old.iter().position(|l| l.name == name).map(|i| old.swap_remove(i));
            let mut l = kept.unwrap_or(Lookup { name, answer: None, due: None, query: None, retry: RETRY_MIN, failure_logged: false });
            // Servers may have changed: start over (the answer stays).
            l.query = None;
            l.due = Some(now);
            l.retry = RETRY_MIN;
            self.names.push(l);
        }
        if old.iter().any(|l| l.answer.is_some()) {
            self.changed = true;
        }
        self.servers = servers;
        let active = !self.names.is_empty() && !self.servers.is_empty();
        match (active, self.sock) {
            (true, None) => match net.udp_bind(0) {
                Ok(id) => self.sock = Some(id),
                Err(e) => log::warn!("DNS: no overlay socket for Host lookups ({e:?})"),
            },
            (false, Some(id)) => {
                net.close(id);
                self.sock = None;
            }
            _ => {}
        }
    }

    /// Whether there's anything to look up.
    pub fn active(&self) -> bool {
        self.sock.is_some()
    }

    /// The names that have an address now.
    pub fn answers(&self, now: Instant) -> impl Iterator<Item = (Ipv4Addr, &str)> + '_ {
        self.names.iter().filter_map(move |l| match l.answer {
            Some((ip, until)) if now < until => Some((ip, l.name.as_str())),
            _ => None,
        })
    }

    /// Whether the set of answers changed since the last call.
    pub fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        if !self.active() {
            return None;
        }
        let mut t: Option<Instant> = None;
        let mut at = |x: Instant| t = Some(t.map_or(x, |t| t.min(x)));
        for l in &self.names {
            if let Some(q) = &l.query {
                at(q.sent + QUERY_TIMEOUT);
            } else if let Some(d) = l.due {
                at(d);
            }
            if let Some((_, until)) = l.answer {
                at(until);
            }
        }
        t
    }

    /// The tunnel is back (a handshake completed): names with no address
    /// are asked for now rather than at the end of their back-off.
    pub fn retry_unanswered(&mut self, now: Instant) {
        for l in &mut self.names {
            if l.answer.is_none() && l.query.is_none() {
                l.due = Some(now);
            }
        }
    }

    /// The network came back or changed: ask for every name again now.
    pub fn network_up(&mut self, now: Instant) {
        for l in &mut self.names {
            if l.query.is_none() {
                l.due = Some(now);
                l.retry = RETRY_MIN;
            }
        }
    }

    /// Reads the replies that have arrived. Returns whether it sent
    /// anything (a query handed over to the next server), so the caller
    /// runs the stack again.
    pub fn on_input(&mut self, net: &mut Netstack, now: Instant, routed: &dyn Fn(Ipv4Addr) -> bool) -> bool {
        let Some(sock) = self.sock else { return false };
        if !net.readiness(sock).readable {
            return false;
        }
        let mut sent = false;
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = net.udp_recv_from(sock, &mut buf) {
            sent |= self.handle_reply(net, now, from, &buf[..n], routed);
        }
        sent
    }

    /// Timeouts, expiries and rounds that are due. Returns whether it sent
    /// anything.
    pub fn on_timer(&mut self, net: &mut Netstack, now: Instant) -> bool {
        let Some(sock) = self.sock else { return false };
        let mut sent = false;
        for i in 0..self.names.len() {
            let l = &mut self.names[i];
            if let Some((ip, until)) = l.answer {
                if now >= until {
                    l.answer = None;
                    self.changed = true;
                    log::warn!("Host {}: {ip} expired with no fresh answer; left out until one comes", l.name);
                }
            }
            let timed_out = l.query.as_ref().is_some_and(|q| now >= q.sent + QUERY_TIMEOUT);
            if timed_out {
                let server = l.query.as_ref().map_or(0, |q| q.server);
                let why = format!("{} didn't answer", self.servers[server]);
                sent |= self.next_server(i, net, sock, now, why);
            } else if self.names[i].query.is_none() && self.names[i].due.is_some_and(|d| now >= d) {
                sent |= self.send(i, 0, net, sock, now, None);
            }
        }
        sent
    }

    /// Sends name i's query to server `server` (or ends the round if there
    /// are no more). Returns whether a query went out.
    fn send(&mut self, i: usize, server: usize, net: &mut Netstack, sock: SockId, now: Instant, first_failure: Option<String>) -> bool {
        let mut server = server;
        let mut first_failure = first_failure;
        while server < self.servers.len() {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(0x9e37);  // ids spread out, never 0 twice in a row
            let dst = SocketAddr::new(IpAddr::V4(self.servers[server]), DNS_PORT);
            let l = &mut self.names[i];
            match net.udp_send_to(sock, &query(id, &l.name), dst) {
                Ok(()) => {
                    l.due = None;
                    l.query = Some(Query { id, server, sent: now, first_failure });
                    return true;
                }
                Err(e) => {
                    first_failure.get_or_insert_with(|| format!("couldn't send to {} ({e:?})", self.servers[server]));
                    server += 1;
                }
            }
        }
        self.fail_round(i, now, first_failure.unwrap_or_else(|| "no DNS server".into()));
        false
    }

    /// The current server gave no address: try the next, or end the round.
    fn next_server(&mut self, i: usize, net: &mut Netstack, sock: SockId, now: Instant, why: String) -> bool {
        let Some(q) = self.names[i].query.take() else { return false };
        let first = q.first_failure.or(Some(why));
        self.send(i, q.server + 1, net, sock, now, first)
    }

    fn fail_round(&mut self, i: usize, now: Instant, why: String) {
        let l = &mut self.names[i];
        l.query = None;
        l.due = Some(now + l.retry);
        if !l.failure_logged {
            l.failure_logged = true;
            let keeping = match l.answer {
                Some((ip, _)) => format!("; keeping {ip} for now"),
                None => String::new(),
            };
            log::warn!("Host {}: not found ({why}){keeping}; trying again in {} s", l.name, l.retry.as_secs());
        }
        l.retry = (l.retry * 2).min(RETRY_MAX);
    }

    fn handle_reply(&mut self, net: &mut Netstack, now: Instant, from: SocketAddr, msg: &[u8], routed: &dyn Fn(Ipv4Addr) -> bool) -> bool {
        let Some(id) = msg.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]])) else { return false };
        let Some(i) = self.names.iter().position(|l| {
            l.query.as_ref().is_some_and(|q| q.id == id && from == SocketAddr::new(IpAddr::V4(self.servers[q.server]), DNS_PORT))
        }) else {
            return false;  // late, or not ours
        };
        let server = self.servers[self.names[i].query.as_ref().map_or(0, |q| q.server)];
        let reply = match parse_reply(msg, id, &self.names[i].name) {
            None => return false,  // not an answer to this question: keep waiting
            Some(Reply::Address(ip, _)) if !routed(ip) => {
                Reply::Failure(format!("{server} answered {ip}, which isn't in any peer's AllowedIPs"))
            }
            Some(r) => r,
        };
        match reply {
            Reply::Address(ip, ttl) => {
                let keep = Duration::from_secs(ttl.into()).clamp(TTL_MIN, TTL_MAX);
                let l = &mut self.names[i];
                let was = l.answer.map(|(a, _)| a);
                l.answer = Some((ip, now + keep));
                l.query = None;
                l.due = Some(now + keep * 3 / 4);
                l.retry = RETRY_MIN;
                if was != Some(ip) || l.failure_logged {
                    log::info!("Host {}: {ip} (from {server})", l.name);
                }
                l.failure_logged = false;
                if was != Some(ip) {
                    self.changed = true;
                }
                false
            }
            Reply::Failure(why) => {
                let Some(sock) = self.sock else { return false };
                self.next_server(i, net, sock, now, why)
            }
        }
    }
}

/// An A query for `name`, recursion desired.
fn query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(18 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// Reads a (possibly compressed) name at `pos` into `out`, lowercase and
/// dot-separated. Returns where the name ends in the message (after its
/// first pointer, if any).
fn read_name(msg: &[u8], mut pos: usize, out: &mut String) -> Option<usize> {
    let mut end = None;
    for _ in 0..128 {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    return Some(end.unwrap_or(pos + 1));
                }
                let label = msg.get(pos + 1..pos + 1 + len)?;
                if !out.is_empty() {
                    out.push('.');
                }
                if out.len() + len > 255 {
                    return None;
                }
                out.extend(label.iter().map(|c| char::from(c.to_ascii_lowercase())));
                pos += 1 + len;
            }
            0xc0 => {
                let ptr = ((len & 0x3f) << 8) | usize::from(*msg.get(pos + 1)?);
                end.get_or_insert(pos + 2);
                if ptr >= msg.len() {
                    return None;
                }
                pos = ptr;
            }
            _ => return None,
        }
    }
    None  // a pointer loop
}

/// What a DNS message says in reply to our A query `id` for `name`; None if
/// it isn't a reply to that question at all.
pub(crate) fn parse_reply(msg: &[u8], id: u16, name: &str) -> Option<Reply> {
    if msg.len() < 12 || u16::from_be_bytes([msg[0], msg[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return None;  // a query, not a reply
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]);
    let an = u16::from_be_bytes([msg[6], msg[7]]);
    if qd != 1 {
        return None;
    }
    let mut qname = String::new();
    let mut pos = read_name(msg, 12, &mut qname)?;
    if qname != name || msg.get(pos..pos + 4)? != [0, 1, 0, 1] {
        return None;
    }
    pos += 4;
    match flags & 0x000f {
        0 => {}
        3 => return Some(Reply::Failure("no such name".into())),
        2 => return Some(Reply::Failure("server failure".into())),
        5 => return Some(Reply::Failure("refused".into())),
        rc => return Some(Reply::Failure(format!("error {rc}"))),
    }
    let mut ttl = u32::MAX;
    for _ in 0..an {
        let mut owner = String::new();
        pos = read_name(msg, pos, &mut owner)?;
        let rr = msg.get(pos..pos + 10)?;
        let (kind, class) = (u16::from_be_bytes([rr[0], rr[1]]), u16::from_be_bytes([rr[2], rr[3]]));
        let rr_ttl = u32::from_be_bytes([rr[4], rr[5], rr[6], rr[7]]);
        let len = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        let data = msg.get(pos + 10..pos + 10 + len)?;
        pos += 10 + len;
        if class != 1 {
            continue;
        }
        match kind {
            5 => ttl = ttl.min(rr_ttl),  // CNAME: its TTL bounds the chain's
            1 if len == 4 => return Some(Reply::Address(Ipv4Addr::new(data[0], data[1], data[2], data[3]), ttl.min(rr_ttl))),
            _ => {}
        }
    }
    let truncated = flags & 0x0200 != 0;
    Some(Reply::Failure(if truncated { "reply truncated".into() } else { "no IPv4 address for it".into() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::udp;

    const ME: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const NS1: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const NS2: Ipv4Addr = Ipv4Addr::new(192, 168, 20, 1);

    fn t(secs: u64) -> Instant {
        Instant::from_nanos(1_000_000_000 + secs * 1_000_000_000)
    }

    fn net() -> Netstack {
        let mut n = Netstack::new(t(0), 1420);
        n.set_addresses(&[IpAddr::V4(ME)]);
        n
    }

    /// The queries the stack sent: (server, id, name).
    fn sent(net: &mut Netstack, now: Instant) -> Vec<(Ipv4Addr, u16, String, SocketAddr)> {
        net.poll(now);
        net.take_outbound()
            .filter_map(|p| {
                let d = udp::parse(&p)?;
                let IpAddr::V4(dst) = d.dst.ip() else { return None };
                let data = &p[d.payload.clone()];
                let id = u16::from_be_bytes([data[0], data[1]]);
                let mut name = String::new();
                read_name(data, 12, &mut name)?;
                Some((dst, id, name, d.src))
            })
            .collect()
    }

    fn answer(id: u16, name: &str, rcode: u8, records: &[(u16, &[u8], u32)]) -> Vec<u8> {
        let mut m = query(id, name);
        m[2] = 0x81;
        m[3] = 0x80 | rcode;
        m[7] = records.len() as u8;
        for (kind, data, ttl) in records {
            m.extend_from_slice(&[0xc0, 12]);
            m.extend_from_slice(&kind.to_be_bytes());
            m.extend_from_slice(&[0, 1]);
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&(data.len() as u16).to_be_bytes());
            m.extend_from_slice(data);
        }
        m
    }

    fn reply(net: &mut Netstack, from: Ipv4Addr, to: SocketAddr, msg: &[u8], now: Instant) {
        let pkt = udp::build(SocketAddr::new(IpAddr::V4(from), DNS_PORT), to, msg, 1420).unwrap();
        net.inject(pkt);
        net.poll(now);
    }

    fn all(_: Ipv4Addr) -> bool {
        true
    }

    fn setup(servers: &[Ipv4Addr]) -> (Resolver, Netstack) {
        let mut n = net();
        let mut r = Resolver::new();
        r.configure(alloc::vec!["jellyfin.home.lan".into()], servers.to_vec(), &mut n, t(0));
        (r, n)
    }

    #[test]
    fn parses_names_answers_and_failures() {
        let a = answer(7, "jellyfin.home.lan", 0, &[(1, &[192, 168, 20, 5], 120)]);
        assert_eq!(parse_reply(&a, 7, "jellyfin.home.lan"), Some(Reply::Address(Ipv4Addr::new(192, 168, 20, 5), 120)));
        // Another id, another question, or a query: not a reply to ours.
        assert_eq!(parse_reply(&a, 8, "jellyfin.home.lan"), None);
        assert_eq!(parse_reply(&a, 7, "nas.home.lan"), None);
        assert_eq!(parse_reply(&query(7, "jellyfin.home.lan"), 7, "jellyfin.home.lan"), None);
        // A CNAME's shorter TTL bounds the A record's.
        let cname = answer(7, "jellyfin.home.lan", 0, &[(5, &[3, b'b', b'o', b'x', 0xc0, 22], 30), (1, &[10, 1, 2, 3], 600)]);
        assert_eq!(parse_reply(&cname, 7, "jellyfin.home.lan"), Some(Reply::Address(Ipv4Addr::new(10, 1, 2, 3), 30)));
        assert!(matches!(parse_reply(&answer(7, "jellyfin.home.lan", 3, &[]), 7, "jellyfin.home.lan"), Some(Reply::Failure(_))));
        assert!(matches!(parse_reply(&answer(7, "jellyfin.home.lan", 0, &[]), 7, "jellyfin.home.lan"), Some(Reply::Failure(_))));
        // Case doesn't matter; a truncated or looping message is ignored.
        let mut upper = a.clone();
        upper[13] = b'J';
        assert!(matches!(parse_reply(&upper, 7, "jellyfin.home.lan"), Some(Reply::Address(..))));
        assert_eq!(parse_reply(&a[..20], 7, "jellyfin.home.lan"), None);
        let mut looped = query(7, "x");
        looped[2] = 0x81;
        looped.truncate(12);
        looped.extend_from_slice(&[0xc0, 12]);
        assert_eq!(parse_reply(&looped, 7, "x"), None);
    }

    #[test]
    fn answer_is_kept_for_its_ttl_and_refreshed_early() {
        let (mut r, mut n) = setup(&[NS1]);
        assert_eq!(r.next_deadline(), Some(t(0)));
        assert!(r.on_timer(&mut n, t(0)));
        let q = sent(&mut n, t(0));
        assert_eq!(q.len(), 1);
        assert_eq!((q[0].0, q[0].2.as_str()), (NS1, "jellyfin.home.lan"));
        reply(&mut n, NS1, q[0].3, &answer(q[0].1, "jellyfin.home.lan", 0, &[(1, &[192, 168, 20, 5], 400)]), t(0));
        r.on_input(&mut n, t(0), &all);
        assert!(r.take_changed());
        assert_eq!(r.answers(t(0)).collect::<Vec<_>>(), [(Ipv4Addr::new(192, 168, 20, 5), "jellyfin.home.lan")]);
        // Asked again at 3/4 of the TTL (300 s); expiry is at 400 s.
        assert_eq!(r.next_deadline(), Some(t(300)));
        assert!(!r.on_timer(&mut n, t(299)));
        assert!(r.on_timer(&mut n, t(300)));
        // No answer to the refresh: the address stays until it expires.
        assert_eq!(sent(&mut n, t(300)).len(), 1);
        assert!(!r.on_timer(&mut n, t(302)));  // round failed (one server), retry in 5 s
        assert_eq!(r.answers(t(399)).count(), 1);
        assert!(!r.take_changed());
        r.on_timer(&mut n, t(400));
        assert_eq!(r.answers(t(400)).count(), 0);
        assert!(r.take_changed());
    }

    #[test]
    fn ttl_is_clamped() {
        let (mut r, mut n) = setup(&[NS1]);
        r.on_timer(&mut n, t(0));
        let q = sent(&mut n, t(0));
        reply(&mut n, NS1, q[0].3, &answer(q[0].1, "jellyfin.home.lan", 0, &[(1, &[192, 168, 20, 5], 0)]), t(0));
        r.on_input(&mut n, t(0), &all);
        assert_eq!(r.answers(t(59)).count(), 1);  // TTL 0 is kept 60 s
        assert_eq!(r.next_deadline(), Some(t(45)));
        let (mut r, mut n) = setup(&[NS1]);
        r.on_timer(&mut n, t(0));
        let q = sent(&mut n, t(0));
        reply(&mut n, NS1, q[0].3, &answer(q[0].1, "jellyfin.home.lan", 0, &[(1, &[192, 168, 20, 5], 86400)]), t(0));
        r.on_input(&mut n, t(0), &all);
        assert_eq!(r.next_deadline(), Some(t(2700)));  // a day's TTL: an hour
    }

    #[test]
    fn servers_are_tried_in_order() {
        let (mut r, mut n) = setup(&[NS1, NS2]);
        r.on_timer(&mut n, t(0));
        let q = sent(&mut n, t(0));
        assert_eq!(q[0].0, NS1);
        // NS1 doesn't know it: NS2 is asked at once.
        reply(&mut n, NS1, q[0].3, &answer(q[0].1, "jellyfin.home.lan", 3, &[]), t(0));
        assert!(r.on_input(&mut n, t(0), &all));
        let q = sent(&mut n, t(0));
        assert_eq!(q[0].0, NS2);
        // A reply from the wrong server is ignored.
        reply(&mut n, NS1, q[0].3, &answer(q[0].1, "jellyfin.home.lan", 0, &[(1, &[1, 2, 3, 4], 60)]), t(0));
        r.on_input(&mut n, t(0), &all);
        assert_eq!(r.answers(t(0)).count(), 0);
        reply(&mut n, NS2, q[0].3, &answer(q[0].1, "jellyfin.home.lan", 0, &[(1, &[192, 168, 20, 5], 60)]), t(1));
        r.on_input(&mut n, t(1), &all);
        assert_eq!(r.answers(t(1)).count(), 1);
    }

    #[test]
    fn silence_times_out_to_the_next_server_then_backs_off() {
        let (mut r, mut n) = setup(&[NS1, NS2]);
        r.on_timer(&mut n, t(0));
        assert_eq!(sent(&mut n, t(0))[0].0, NS1);
        assert_eq!(r.next_deadline(), Some(t(2)));
        assert!(r.on_timer(&mut n, t(2)));
        assert_eq!(sent(&mut n, t(2))[0].0, NS2);
        assert!(!r.on_timer(&mut n, t(4)));  // both silent: round over
        assert_eq!(r.next_deadline(), Some(t(9)));  // 5 s
        r.on_timer(&mut n, t(9));
        r.on_timer(&mut n, t(11));
        r.on_timer(&mut n, t(13));
        assert_eq!(r.next_deadline(), Some(t(23)));  // then 10 s
        // A handshake brings it forward.
        r.retry_unanswered(t(15));
        assert_eq!(r.next_deadline(), Some(t(15)));
    }

    #[test]
    fn an_address_outside_the_tunnel_is_not_used() {
        let (mut r, mut n) = setup(&[NS1]);
        r.on_timer(&mut n, t(0));
        let q = sent(&mut n, t(0));
        reply(&mut n, NS1, q[0].3, &answer(q[0].1, "jellyfin.home.lan", 0, &[(1, &[8, 8, 8, 8], 60)]), t(0));
        r.on_input(&mut n, t(0), &|ip| ip.octets()[0] == 192);
        assert_eq!(r.answers(t(0)).count(), 0);
        assert!(!r.take_changed());
    }

    #[test]
    fn reconfigure_keeps_answers_and_closes_the_socket_when_idle() {
        let (mut r, mut n) = setup(&[NS1]);
        r.on_timer(&mut n, t(0));
        let q = sent(&mut n, t(0));
        reply(&mut n, NS1, q[0].3, &answer(q[0].1, "jellyfin.home.lan", 0, &[(1, &[192, 168, 20, 5], 600)]), t(0));
        r.on_input(&mut n, t(0), &all);
        r.take_changed();
        r.configure(alloc::vec!["jellyfin.home.lan".into(), "nas.home.lan".into()], alloc::vec![NS1], &mut n, t(10));
        assert_eq!(r.answers(t(10)).count(), 1);
        assert!(!r.take_changed());
        assert_eq!(r.next_deadline(), Some(t(10)));
        r.configure(Vec::new(), alloc::vec![NS1], &mut n, t(20));
        assert!(!r.active());
        assert!(r.take_changed());  // jellyfin's address went
        assert_eq!(r.next_deadline(), None);
    }
}
