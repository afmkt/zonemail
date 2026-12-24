//! Authoritative DNS server.
//!
//! UDP + TCP on the configured port (RFC 1035 §4.2), optional DoT on 853
//! (`[dns_tls]`), and DoH via the API listener (`/dns-query`). Answers come
//! from the DB: `Zone` rows are the authoritative units (longest-suffix
//! match), `Record.name` is the owner FQDN, and `domain_id`/`zone_id` stay
//! the provisioning/zone apex. See `docs/DNS_ROADMAP.md` for the phase
//! history (Phase 0 correctness, Phase 1 zone model, Phase 2 transport,
//! Phase 3 DNSSEC, Phase 4 AXFR/metrics).
//!
//! Behaviour notes:
//! * Names are matched case-insensitively (stored normalized lowercase).
//! * Empty non-terminals answer NODATA, not NXDOMAIN (RFC 2308).
//! * CNAME chasing is exactly one hop; the target is only followed when it
//!   is inside the same zone.
//! * Wildcards `*.example.com` match exactly one label under the apex.
//! * Out-of-zone queries get REFUSED; DB errors get SERVFAIL (never a false
//!   NXDOMAIN/NODATA); multi-question packets get FORMERR.
//! * DNS UPDATE (RFC 2136) is NOTIMP: writes go through the HTTP API only.
//! * AXFR/IXFR are TCP-only, allowlisted (loopback by default) and, when
//!   `[dns].tsig` is configured, require a valid TSIG signature. IXFR
//!   without a newer serial falls back to a full transfer.

use crate::app::AppState;
use crate::config::DnsConfig;
use crate::db::{Domain, Record, RecordType, Zone, normalize_dns_name, record_owner_name};
use crate::dnssec::DnssecSigner;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::dnssec::rdata::DNSSECRData;
use hickory_proto::rr::{Name, RData, RecordType as HickoryRecordType};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tracing::{debug, info, trace, warn};

// ===========================================================================
// Metrics
// ===========================================================================

#[derive(Default)]
pub struct DnsMetrics {
    inner: std::sync::Mutex<MetricsInner>,
}

#[derive(Default)]
struct MetricsInner {
    by_rcode_qtype: HashMap<(String, String), u64>,
    truncated: u64,
    rate_limited: u64,
    negative: u64,
}

impl DnsMetrics {
    pub fn record(&self, qtype: &str, rcode: &str, truncated: bool, negative: bool) {
        let mut g = self.inner.lock().unwrap();
        *g.by_rcode_qtype
            .entry((rcode.to_string(), qtype.to_string()))
            .or_default() += 1;
        if truncated {
            g.truncated += 1;
        }
        if negative {
            g.negative += 1;
        }
    }

    pub fn rate_limited(&self) {
        self.inner.lock().unwrap().rate_limited += 1;
    }

    pub fn render(&self) -> String {
        let g = self.inner.lock().unwrap();
        let mut out = String::from(
            "# HELP zonemail_dns_queries_total DNS queries by qtype and rcode\n\
             # TYPE zonemail_dns_queries_total counter\n",
        );
        let mut keys: Vec<_> = g.by_rcode_qtype.iter().collect();
        keys.sort();
        for ((rcode, qtype), n) in keys {
            out.push_str(&format!(
                "zonemail_dns_queries_total{{rcode=\"{rcode}\",qtype=\"{qtype}\"}} {n}\n"
            ));
        }
        out.push_str(&format!(
            "# HELP zonemail_dns_truncated_total Responses truncated with the TC bit\n\
             # TYPE zonemail_dns_truncated_total counter\n\
             zonemail_dns_truncated_total {}\n\
             # HELP zonemail_dns_rate_limited_total Queries dropped by the per-source rate limiter\n\
             # TYPE zonemail_dns_rate_limited_total counter\n\
             zonemail_dns_rate_limited_total {}\n\
             # HELP zonemail_dns_negative_total Negative answers (NXDOMAIN or NODATA)\n\
             # TYPE zonemail_dns_negative_total counter\n\
             zonemail_dns_negative_total {}\n",
            g.truncated, g.rate_limited, g.negative
        ));
        out
    }
}

// ===========================================================================
// Options / transport
// ===========================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    Udp,
    Tcp,
    Dot,
    Doh,
}

#[derive(Clone, Default)]
pub struct DnsOptions {
    pub dns: DnsConfig,
    pub dot_identity: Option<native_tls::Identity>,
    pub dot_addr: Option<SocketAddr>,
    pub dnssec: Option<Arc<DnssecSigner>>,
}



/// Per-source-IP token bucket rate limiter (shared by all transports).
pub struct RateLimiter {
    buckets: std::sync::Mutex<HashMap<IpAddr, (f64, Instant)>>,
    per_sec: f64,
    burst: f64,
}

impl RateLimiter {
    fn new(cfg: &DnsConfig) -> Self {
        Self {
            buckets: std::sync::Mutex::new(HashMap::new()),
            per_sec: cfg.rate_limit_per_sec.max(1) as f64,
            burst: cfg.rate_limit_burst.max(1) as f64,
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut g = self.buckets.lock().unwrap();
        let entry = g.entry(ip).or_insert((self.burst, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * self.per_sec).min(self.burst);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

pub async fn run_dns_server(
    bind_addr: SocketAddr,
    app_state: Arc<AppState>,
) -> Result<(), Box<dyn std::error::Error>> {
    run_dns_server_with_options(bind_addr, app_state, DnsOptions::default()).await
}

pub async fn run_dns_server_with_options(
    bind_addr: SocketAddr,
    app_state: Arc<AppState>,
    options: DnsOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    info!("Starting DNS server (UDP+TCP) on {bind_addr}");
    let udp = Arc::new(UdpSocket::bind(bind_addr).await?);
    let tcp = TcpListener::bind(bind_addr).await?;
    let semaphore = Arc::new(Semaphore::new(options.dns.max_concurrent.max(1)));
    let limiter = Arc::new(RateLimiter::new(&options.dns));
    let udp_state = app_state.clone();
    let udp_options = options.clone();
    let udp_sem = semaphore.clone();
    let udp_lim = limiter.clone();
    let udp_task = tokio::spawn(async move {
        run_udp_loop(udp, udp_state, udp_options, udp_sem, udp_lim).await;
    });
    let tcp_state = app_state.clone();
    let tcp_options = options.clone();
    let tcp_sem = semaphore.clone();
    let tcp_lim = limiter.clone();
    let tcp_task = tokio::spawn(async move {
        run_tcp_loop(tcp, tcp_state, tcp_options, tcp_sem, tcp_lim).await;
    });

    let dot_task = match (options.dot_addr, options.dot_identity.clone()) {
        (Some(addr), Some(identity)) => {
            info!("Starting DNS-over-TLS on {addr}");
            let state = app_state.clone();
            let opts = options.clone();
            Some(tokio::spawn(async move {
                if let Err(e) = run_dot_loop(addr, identity, state, opts, semaphore, limiter).await
                {
                    warn!("DoT listener stopped: {e}");
                }
            }))
        }
        _ => None,
    };

    let _ = udp_task.await;
    let _ = tcp_task.await;
    if let Some(t) = dot_task {
        let _ = t.await;
    }
    Ok(())
}

async fn run_udp_loop(
    socket: Arc<UdpSocket>,
    state: Arc<AppState>,
    options: DnsOptions,
    semaphore: Arc<Semaphore>,
    limiter: Arc<RateLimiter>,
) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!("Failed to receive UDP packet: {e}");
                continue;
            }
        };
        if !limiter.allow(peer.ip()) {
            state.dns_metrics.rate_limited();
            debug!("DNS rate limit: dropping query from {peer}");
            continue;
        }
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            debug!("DNS concurrency bound reached; dropping query from {peer}");
            continue;
        };
        let req_bytes = buf[..len].to_vec();
        let socket_ref = socket.clone();
        let st = state.clone();
        let opts = options.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(resp) =
                build_responses(&req_bytes, &st, Transport::Udp, peer, &opts).await
                    .into_iter()
                    .next()
            {
                if let Err(e) = socket_ref.send_to(&resp, peer).await {
                    warn!("Failed to send DNS response to {peer}: {e}");
                }
            }
        });
    }
}

async fn run_tcp_loop(
    listener: TcpListener,
    state: Arc<AppState>,
    options: DnsOptions,
    semaphore: Arc<Semaphore>,
    limiter: Arc<RateLimiter>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let st = state.clone();
                let opts = options.clone();
                let sem = semaphore.clone();
                let lim = limiter.clone();
                tokio::spawn(async move {
                    handle_tcp_connection(stream, peer, st, opts, sem, lim).await;
                });
            }
            Err(e) => warn!("DNS TCP accept failed: {e}"),
        }
    }
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
    options: DnsOptions,
    semaphore: Arc<Semaphore>,
    limiter: Arc<RateLimiter>,
) {
    loop {
        let mut header = [0u8; 2];
        let read = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read_exact(&mut header))
            .await;
        match read {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let len = u16::from_be_bytes(header) as usize;
        if len == 0 || len > 65535 {
            return;
        }
        let mut payload = vec![0u8; len];
        if tokio::time::timeout(std::time::Duration::from_secs(30), stream.read_exact(&mut payload))
            .await
            .is_err()
        {
            return;
        }
        if !limiter.allow(peer.ip()) {
            state.dns_metrics.rate_limited();
            return;
        }
        let Ok(_permit) = semaphore.try_acquire() else {
            return;
        };
        let responses = build_responses(&payload, &state, Transport::Tcp, peer, &options).await;
        for resp in responses {
            if stream
                .write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .is_err()
                || stream.write_all(&resp).await.is_err()
            {
                return;
            }
        }
    }
}

async fn run_dot_loop(
    addr: SocketAddr,
    identity: native_tls::Identity,
    state: Arc<AppState>,
    options: DnsOptions,
    semaphore: Arc<Semaphore>,
    limiter: Arc<RateLimiter>,
) -> Result<(), Box<dyn std::error::Error>> {
    let acceptor = tokio_native_tls::TlsAcceptor::from(native_tls::TlsAcceptor::new(identity).expect("DoT TLS acceptor"));
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (stream, peer) = listener.accept().await?;
        let st = state.clone();
        let opts = options.clone();
        let sem = semaphore.clone();
        let lim = limiter.clone();
        let acc = acceptor.clone();
        tokio::spawn(async move {
            let Ok(mut tls) = acc.accept(stream).await else {
                return;
            };
            loop {
                let mut header = [0u8; 2];
                if tokio::time::timeout(std::time::Duration::from_secs(30), tls.read_exact(&mut header))
                    .await
                    .is_err()
                {
                    return;
                }
                let len = u16::from_be_bytes(header) as usize;
                if len == 0 || len > 65535 {
                    return;
                }
                let mut payload = vec![0u8; len];
                if tokio::time::timeout(std::time::Duration::from_secs(30), tls.read_exact(&mut payload))
                    .await
                    .is_err()
                {
                    return;
                }
                if !lim.allow(peer.ip()) {
                    st.dns_metrics.rate_limited();
                    return;
                }
                let Ok(_permit) = sem.try_acquire() else {
                    return;
                };
                let responses = build_responses(&payload, &st, Transport::Dot, peer, &opts).await;
                for resp in responses {
                    if tls.write_all(&(resp.len() as u16).to_be_bytes()).await.is_err()
                        || tls.write_all(&resp).await.is_err()
                    {
                        return;
                    }
                }
            }
        });
    }
}

// ===========================================================================
// Response construction
// ===========================================================================

struct ZoneInfo {
    apex: String,
    mname: String,
    rname: String,
    serial: u32,
    refresh: i32,
    retry: i32,
    expire: i32,
    minimum: u32,
    ttl: u32,
}

fn base_response(request: &Message) -> Message {
    let mut response = Message::new();
    response.set_message_type(MessageType::Response);
    response.set_id(request.id());
    response.set_op_code(request.header().op_code());
    response.set_recursion_desired(request.header().recursion_desired());
    response.set_recursion_available(false);
    response.set_authoritative(true);
    response
}

fn simple_error(request: &Message, code: ResponseCode) -> Message {
    let mut response = base_response(request);
    response.set_response_code(code);
    for q in request.queries() {
        response.add_query(q.clone());
    }
    response
}

fn serialize_with_edns(request: &Message, mut response: Message, transport: Transport) -> Vec<u8> {
    let client_edns = request.extensions().as_ref();
    let max_size: usize = match transport {
        Transport::Udp => match client_edns {
            Some(edns) => (edns.max_payload() as usize).clamp(512, 4096),
            None => 512,
        },
        Transport::Tcp | Transport::Dot => 65535,
        Transport::Doh => 65535,
    };
    if client_edns.is_some() && matches!(transport, Transport::Udp | Transport::Tcp | Transport::Dot) {
        let mut edns = Edns::new();
        edns.set_max_payload(max_size.min(4096) as u16);
        response.set_edns(edns);
    }
    let mut bytes = response.to_vec().unwrap_or_default();
    if bytes.len() > max_size {
        while bytes.len() > max_size && !response.answers_mut().is_empty() {
            response.answers_mut().pop();
            bytes = response.to_vec().unwrap_or_default();
        }
        response.set_truncated(true);
        bytes = response.to_vec().unwrap_or_default();
    }
    bytes
}

struct Snapshot {
    records: Vec<Record>,
    apexes: Vec<String>,
    zones: HashMap<String, Zone>,
}

async fn load_snapshot(db: &mut toasty::Db) -> Result<Snapshot, toasty::Error> {
    let records = toasty::query!(Record).exec(db).await?;
    let domains = toasty::query!(Domain).exec(db).await?;
    let zones = toasty::query!(Zone).exec(db).await?;
    let mut apexes: Vec<String> = domains
        .into_iter()
        .map(|d| normalize_dns_name(&d.id))
        .chain(zones.iter().map(|z| normalize_dns_name(&z.id)))
        .filter(|a| !a.is_empty())
        .collect();
    apexes.sort();
    apexes.dedup();
    // Longest first so the first suffix match wins.
    apexes.sort_by_key(|a| std::cmp::Reverse(a.len()));
    Ok(Snapshot {
        records,
        apexes,
        zones: zones.into_iter().map(|z| (normalize_dns_name(&z.id), z)).collect(),
    })
}

fn zone_of<'a>(qname: &str, apexes: &'a [String]) -> Option<&'a str> {
    apexes
        .iter()
        .find(|apex| qname == *apex || qname.ends_with(&format!(".{apex}")))
        .map(String::as_str)
}

fn zone_info(apex: &str, snapshot: &Snapshot) -> ZoneInfo {
    if let Some(z) = snapshot.zones.get(apex) {
        return ZoneInfo {
            apex: apex.to_string(),
            mname: z.mname.clone(),
            rname: z.rname.clone(),
            serial: z.serial,
            refresh: z.refresh,
            retry: z.retry,
            expire: z.expire,
            minimum: z.minimum,
            ttl: z.ttl,
        };
    }
    // Fall back to a stored SOA at the apex, else defaults with a serial
    // derived from the newest record update in the zone.
    for r in &snapshot.records {
        if record_owner_name(r) == apex && r.record_type == RecordType::SOA {
            if let Some(soa) = parse_soa(&r.value) {
                return ZoneInfo {
                    apex: apex.to_string(),
                    mname: soa.0,
                    rname: soa.1,
                    serial: soa.2,
                    refresh: soa.3,
                    retry: soa.4,
                    expire: soa.5,
                    minimum: soa.6,
                    ttl: r.ttl,
                };
            }
        }
    }
    let serial = snapshot
        .records
        .iter()
        .filter(|r| {
            let o = record_owner_name(r);
            o == apex || o.ends_with(&format!(".{apex}"))
        })
        .map(|r| r.updated_at.as_second() as u32)
        .max()
        .filter(|s| *s > 0)
        .unwrap_or(1);
    ZoneInfo {
        apex: apex.to_string(),
        mname: format!("ns1.{apex}"),
        rname: format!("hostmaster.{apex}"),
        serial,
        refresh: 3600,
        retry: 600,
        expire: 604_800,
        minimum: 300,
        ttl: 3600,
    }
}

fn soa_record(info: &ZoneInfo) -> Option<hickory_proto::rr::Record> {
    let mname = Name::from_str(&info.mname).ok()?;
    let rname = Name::from_str(&info.rname).ok()?;
    let owner = Name::from_str(&info.apex).ok()?;
    Some(hickory_proto::rr::Record::from_rdata(
        owner,
        info.ttl,
        RData::SOA(hickory_proto::rr::rdata::SOA::new(
            mname,
            rname,
            info.serial,
            info.refresh,
            info.retry,
            info.expire,
            info.minimum,
        )),
    ))
}

fn parse_soa(value: &str) -> Option<(String, String, u32, i32, i32, i32, u32)> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() != 7 {
        return None;
    }
    Some((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].parse().ok()?,
        parts[3].parse().ok()?,
        parts[4].parse().ok()?,
        parts[5].parse().ok()?,
        parts[6].parse().ok()?,
    ))
}

fn records_at<'a>(records: &'a [Record], owner: &str) -> Vec<&'a Record> {
    records
        .iter()
        .filter(|r| record_owner_name(r) == owner)
        .collect()
}

fn wildcard_owner(qname: &str) -> Option<String> {
    let (_first, parent) = qname.split_once('.')?;
    if parent.is_empty() {
        return None;
    }
    Some(format!("*.{parent}"))
}

fn to_hickory(rec: &Record, owner_name: &Name) -> Option<hickory_proto::rr::Record> {
    let rdata = parse_rdata(rec.record_type.into(), &rec.value)?;
    Some(hickory_proto::rr::Record::from_rdata(
        owner_name.clone(),
        rec.ttl,
        rdata,
    ))
}

/// Build 0..n serialized response messages (AXFR may produce several).
pub async fn build_responses(
    req_bytes: &[u8],
    state: &Arc<AppState>,
    transport: Transport,
    peer: SocketAddr,
    options: &DnsOptions,
) -> Vec<Vec<u8>> {
    let request = match Message::from_vec(req_bytes) {
        Ok(msg) => msg,
        Err(e) => {
            debug!("Failed to parse incoming DNS packet from {peer}: {e}");
            return Vec::new();
        }
    };
    let queries = request.queries();
    if queries.len() != 1 {
        let resp = simple_error(&request, ResponseCode::FormErr);
        state.dns_metrics.record("?", "FORMERR", false, false);
        return vec![serialize_with_edns(&request, resp, transport)];
    }
    if request.header().op_code() != OpCode::Query {
        // DNS UPDATE (RFC 2136) and other opcodes: writes go through the
        // HTTP API only (documented Phase 4 decision).
        let resp = simple_error(&request, ResponseCode::NotImp);
        state.dns_metrics.record("?", "NOTIMP", false, false);
        return vec![serialize_with_edns(&request, resp, transport)];
    }
    let query = &queries[0];
    let qtype = query.query_type();
    let qname = normalize_dns_name(&query.name().to_string());
    // Protocol-level trace (surfaced by `protocol_debug`): what was asked.
    trace!(
        qname = %qname,
        qtype = ?qtype,
        %peer,
        transport = ?transport,
        "DNS query"
    );

    if matches!(qtype, HickoryRecordType::AXFR | HickoryRecordType::IXFR) {
        if !matches!(transport, Transport::Tcp | Transport::Dot) {
            let resp = simple_error(&request, ResponseCode::Refused);
            state.dns_metrics.record("AXFR", "REFUSED", false, false);
            return vec![serialize_with_edns(&request, resp, transport)];
        }
        return build_axfr(&request, req_bytes, state, peer, options, qtype).await;
    }

    let mut db = state.db.clone();
    let snapshot = match load_snapshot(&mut db).await {
        Ok(s) => s,
        Err(e) => {
            warn!("DNS lookup failed for {qname}: {e}");
            let resp = simple_error(&request, ResponseCode::ServFail);
            state.dns_metrics.record(&format!("{qtype:?}"), "SERVFAIL", false, false);
            return vec![serialize_with_edns(&request, resp, transport)];
        }
    };

    let Some(apex) = zone_of(&qname, &snapshot.apexes) else {
        let resp = simple_error(&request, ResponseCode::Refused);
        state.dns_metrics.record(&format!("{qtype:?}"), "REFUSED", false, false);
        return vec![serialize_with_edns(&request, resp, transport)];
    };
    let info = zone_info(apex, &snapshot);

    let mut response = base_response(&request);
    response.add_query(query.clone());

    let exact = records_at(&snapshot.records, &qname);
    let (at_name, via_wildcard) = if !exact.is_empty() {
        (exact, false)
    } else {
        match wildcard_owner(&qname).and_then(|w| {
            let rows = records_at(&snapshot.records, &w);
            (!rows.is_empty()).then_some(rows)
        }) {
            Some(rows) => (rows, true),
            None => (Vec::new(), false),
        }
    };
    let _ = via_wildcard;
    let owner_name = query.name().clone();
    let is_apex = qname == apex;
    let empty_non_terminal = at_name.is_empty()
        && snapshot.records.iter().any(|r| {
            let o = record_owner_name(r);
            o.ends_with(&format!(".{qname}"))
        });
    let name_exists = !at_name.is_empty() || is_apex || empty_non_terminal;

    let mut answers: Vec<hickory_proto::rr::Record> = Vec::new();
    let mut rcode = ResponseCode::NoError;
    let cname = at_name
        .iter()
        .find(|r| r.record_type == RecordType::CNAME)
        .cloned();
    if qtype != HickoryRecordType::CNAME
        && qtype != HickoryRecordType::ANY
        && let Some(cname_rec) = &cname
    {
        // One hop: CNAME + the target's records of the queried type, when
        // the target is in the same zone.
        if let Some(rec) = to_hickory(cname_rec, &owner_name) {
            answers.push(rec);
        }
        let target = normalize_dns_name(&cname_rec.value);
        if zone_of(&target, &snapshot.apexes) == Some(apex) {
            for rec in records_at(&snapshot.records, &target) {
                if HickoryRecordType::from(rec.record_type) == qtype {
                    if let Some(r) = to_hickory(rec, &Name::from_str(&target).unwrap_or_default()) {
                        answers.push(r);
                    }
                }
            }
        }
    } else {
        match qtype {
            HickoryRecordType::SOA if is_apex && at_name.iter().all(|r| r.record_type != RecordType::SOA) => {
                if let Some(soa) = soa_record(&info) {
                    answers.push(soa);
                }
            }
            HickoryRecordType::NS if is_apex && at_name.iter().all(|r| r.record_type != RecordType::NS) => {
                if let (Ok(name), Ok(owner)) = (
                    Name::from_str(&info.mname),
                    Name::from_str(&info.apex),
                ) {
                    answers.push(hickory_proto::rr::Record::from_rdata(
                        owner,
                        info.ttl,
                        RData::NS(hickory_proto::rr::rdata::NS(name)),
                    ));
                }
            }
            HickoryRecordType::DNSKEY if is_apex => {
                if let Some(signer) = &options.dnssec {
                    answers.push(signer.dnskey_record(&owner_name, info.ttl));
                }
                for rec in &at_name {
                    if rec.record_type == RecordType::DNSKEY {
                        if let Some(r) = to_hickory(rec, &owner_name) {
                            answers.push(r);
                        }
                    }
                }
            }
            HickoryRecordType::DS if is_apex => {
                if let Some(signer) = &options.dnssec {
                    if let Some(ds) = signer.ds_record(&owner_name, info.ttl) {
                        answers.push(ds);
                    }
                }
                for rec in &at_name {
                    if rec.record_type == RecordType::DS {
                        if let Some(r) = to_hickory(rec, &owner_name) {
                            answers.push(r);
                        }
                    }
                }
            }
            _ => {
                for rec in &at_name {
                    if qtype == HickoryRecordType::ANY
                        || HickoryRecordType::from(rec.record_type) == qtype
                    {
                        if let Some(r) = to_hickory(rec, &owner_name) {
                            answers.push(r);
                        }
                    }
                }
            }
        }
    }

    let negative = if answers.is_empty() && !name_exists {
        rcode = ResponseCode::NXDomain;
        true
    } else {
        answers.is_empty()
    };
    response.set_response_code(rcode);
    // Sign answer RRsets *before* they enter the response, so RRSIGs are
    // part of the wire message.
    if let Some(signer) = &options.dnssec {
        sign_rrsets(signer, &mut answers);
    }
    for r in &answers {
        response.add_answer(r.clone());
    }

    // Authority: SOA for every in-zone answer (RFC 2308 negative caching),
    // unless the answer already carries the SOA.
    let mut authority: Vec<hickory_proto::rr::Record> = Vec::new();
    if !answers.iter().any(|r| r.record_type() == HickoryRecordType::SOA) {
        if let Some(soa) = soa_record(&info) {
            authority.push(soa);
        }
    }
    if let Some(signer) = &options.dnssec {
        if rcode == ResponseCode::NXDomain || (rcode == ResponseCode::NoError && negative) {
            if let Some(nsec) = build_nsec(&snapshot, &info, &qname, negative) {
                authority.push(nsec);
            }
        }
        sign_rrsets(signer, &mut authority);
    }
    for r in authority {
        response.add_name_server(r);
    }

    let truncated_before = response.answers().len();
    // Protocol-level trace (surfaced by `protocol_debug`): what was answered.
    trace!(
        qname = %qname,
        qtype = ?qtype,
        rcode = ?rcode,
        answers = truncated_before,
        %peer,
        transport = ?transport,
        "DNS response"
    );
    let bytes = serialize_with_edns(&request, response, transport);
    let truncated = truncated_before > 0 && bytes.len() >= 512 && transport == Transport::Udp;
    state.dns_metrics.record(
        &format!("{qtype:?}"),
        match rcode {
            ResponseCode::NoError => "NOERROR",
            ResponseCode::NXDomain => "NXDOMAIN",
            _ => "OTHER",
        },
        truncated,
        negative,
    );
    vec![bytes]
}

fn sign_rrsets(signer: &Arc<DnssecSigner>, records: &mut Vec<hickory_proto::rr::Record>) {
    let mut groups: HashMap<(String, HickoryRecordType), Vec<hickory_proto::rr::Record>> =
        HashMap::new();
    for r in records.iter() {
        groups
            .entry((r.name().to_string(), r.record_type()))
            .or_default()
            .push(r.clone());
    }
    let mut sigs = Vec::new();
    for ((name, _), rrset) in groups {
        if let Ok(owner) = Name::from_str(&name) {
            if let Some(sig) = signer.sign_rrset(&owner, &rrset) {
                sigs.push(sig);
            }
        }
    }
    records.extend(sigs);
}

/// NSEC denial for NXDOMAIN (predecessor name) / NODATA (queried name).
fn build_nsec(
    snapshot: &Snapshot,
    info: &ZoneInfo,
    qname: &str,
    nxdomain: bool,
) -> Option<hickory_proto::rr::Record> {
    let mut names: Vec<String> = snapshot
        .records
        .iter()
        .map(|r| record_owner_name(r).to_string())
        .filter(|o| *o == info.apex || o.ends_with(&format!(".{}", info.apex)))
        .collect();
    names.sort();
    names.dedup();
    let (owner, types, next) = if nxdomain {
        let mut sorted = names.clone();
        sorted.sort_by(|a, b| canonical_key(a).cmp(&canonical_key(b)));
        let predecessor = sorted
            .iter()
            .rev()
            .find(|n| canonical_key(n) < canonical_key(qname))
            .cloned()
            .unwrap_or_else(|| sorted.first().cloned().unwrap_or_else(|| info.apex.clone()));
        let next = sorted
            .iter()
            .find(|n| canonical_key(n.as_str()) > canonical_key(&predecessor))
            .cloned()
            .unwrap_or_else(|| sorted.first().cloned().unwrap_or_else(|| info.apex.clone()));
        let types = snapshot
            .records
            .iter()
            .filter(|r| record_owner_name(r) == predecessor)
            .map(|r| HickoryRecordType::from(r.record_type))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        (predecessor, types, next)
    } else {
        let types = snapshot
            .records
            .iter()
            .filter(|r| record_owner_name(r) == qname)
            .map(|r| HickoryRecordType::from(r.record_type))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut sorted = names.clone();
        sorted.sort_by(|a, b| canonical_key(a).cmp(&canonical_key(b)));
        let next = sorted
            .iter()
            .find(|n| canonical_key(n.as_str()) > canonical_key(qname))
            .cloned()
            .unwrap_or_else(|| sorted.first().cloned().unwrap_or_else(|| info.apex.clone()));
        (qname.to_string(), types, next)
    };
    let owner_name = Name::from_str(&owner).ok()?;
    let next_name = Name::from_str(&next).ok()?;
    Some(hickory_proto::rr::Record::from_rdata(
        owner_name,
        info.minimum,
        RData::DNSSEC(DNSSECRData::NSEC(hickory_proto::rr::dnssec::rdata::NSEC::new(
            next_name, types,
        ))),
    ))
}

fn canonical_key(name: &str) -> Vec<String> {
    name.split('.').rev().map(str::to_string).collect()
}

// ===========================================================================
// AXFR / IXFR (Phase 4)
// ===========================================================================

async fn build_axfr(
    request: &Message,
    req_bytes: &[u8],
    state: &Arc<AppState>,
    peer: SocketAddr,
    options: &DnsOptions,
    qtype: HickoryRecordType,
) -> Vec<Vec<u8>> {
    let deny = |code: ResponseCode| {
        vec![serialize_with_edns(
            request,
            simple_error(request, code),
            Transport::Tcp,
        )]
    };
    if !options.dns.axfr_allowed(peer.ip()) {
        state.dns_metrics.record("AXFR", "REFUSED", false, false);
        return deny(ResponseCode::Refused);
    }
    let mut db = state.db.clone();
    let snapshot = match load_snapshot(&mut db).await {
        Ok(s) => s,
        Err(e) => {
            warn!("AXFR lookup failed: {e}");
            return deny(ResponseCode::ServFail);
        }
    };
    let query = &request.queries()[0];
    let qname = normalize_dns_name(&query.name().to_string());
    let Some(apex) = zone_of(&qname, &snapshot.apexes) else {
        return deny(ResponseCode::Refused);
    };
    if qname != apex {
        return deny(ResponseCode::Refused);
    }
    if let Some(tsig) = &options.dns.tsig {
        if !verify_tsig(req_bytes, tsig) {
            state.dns_metrics.record("AXFR", "REFUSED", false, false);
            return deny(ResponseCode::Refused);
        }
    }
    let info = zone_info(apex, &snapshot);
    // IXFR up-to-date: a client SOA serial >= ours needs only the SOA.
    if qtype == HickoryRecordType::IXFR {
        for add in request.additionals() {
            if let Some(RData::SOA(soa)) = add.data() {
                if soa.serial() >= info.serial {
                    let mut response = base_response(request);
                    response.add_query(query.clone());
                    response.set_response_code(ResponseCode::NoError);
                    if let Some(soa_rec) = soa_record(&info) {
                        response.add_answer(soa_rec);
                    }
                    return vec![serialize_with_edns(request, response, Transport::Tcp)];
                }
            }
        }
    }
    let mut zone_records: Vec<hickory_proto::rr::Record> = Vec::new();
    let mut rows: Vec<&Record> = snapshot
        .records
        .iter()
        .filter(|r| {
            let o = record_owner_name(r);
            o == apex || o.ends_with(&format!(".{apex}"))
        })
        .collect();
    rows.sort_by(|a, b| {
        canonical_key(record_owner_name(a)).cmp(&canonical_key(record_owner_name(b)))
            .then_with(|| format!("{:?}", a.record_type).cmp(&format!("{:?}", b.record_type)))
            .then_with(|| a.value.cmp(&b.value))
    });
    for r in rows {
        if let Ok(owner) = Name::from_str(record_owner_name(r)) {
            if let Some(rec) = to_hickory(r, &owner) {
                zone_records.push(rec);
            }
        }
    }
    let mut all = Vec::new();
    if let Some(soa) = soa_record(&info) {
        all.push(soa);
    }
    all.extend(zone_records);
    if let Some(soa) = soa_record(&info) {
        all.push(soa);
    }
    // Chunk into <= 65535-byte messages, preserving SOA-first/SOA-last.
    let mut messages = Vec::new();
    let mut current: Vec<hickory_proto::rr::Record> = Vec::new();
    for rec in all {
        let rec = rec.clone();
        current.push(rec.clone());
        let mut probe = base_response(request);
        probe.add_query(query.clone());
        probe.set_response_code(ResponseCode::NoError);
        for r in &current {
            probe.add_answer(r.clone());
        }
        if probe.to_vec().map(|b| b.len()).unwrap_or(0) > 65535 && current.len() > 1 {
            current.pop();
            let mut msg = base_response(request);
            msg.add_query(query.clone());
            msg.set_response_code(ResponseCode::NoError);
            for r in current.drain(..) {
                msg.add_answer(r);
            }
            messages.push(serialize_with_edns(request, msg, Transport::Tcp));
            current.push(rec.clone());
        }
    }
    if !current.is_empty() {
        let mut msg = base_response(request);
        msg.add_query(query.clone());
        msg.set_response_code(ResponseCode::NoError);
        for r in current {
            msg.add_answer(r);
        }
        messages.push(serialize_with_edns(request, msg, Transport::Tcp));
    }
    state.dns_metrics.record("AXFR", "NOERROR", false, false);
    messages
}

/// Verify a TSIG signature on the raw request bytes (RFC 8945, HMAC-SHA256).
/// `verify_message_byte` recomputes the MAC over the message and compares it
/// in constant time; the returned time range is checked against the clock
/// with the configured fudge (300s).
fn verify_tsig(req_bytes: &[u8], tsig: &crate::config::TsigConfig) -> bool {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hickory_proto::rr::dnssec::tsig::TSigner;
    use hickory_proto::rr::dnssec::rdata::tsig::TsigAlgorithm;
    let Ok(secret) = STANDARD.decode(tsig.secret_b64.trim()) else {
        return false;
    };
    let Ok(key_name) = Name::from_str(tsig.key_name.trim_end_matches('.')) else {
        return false;
    };
    let Ok(signer) = TSigner::new(secret, TsigAlgorithm::HmacSha256, key_name, 300) else {
        return false;
    };
    let Ok((_hash, range, _time)) = signer.verify_message_byte(None, req_bytes, true) else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    range.contains(&now)
}

// ===========================================================================
// UDP test helper (kept from the original harness)
// ===========================================================================

pub async fn handle_dns_query(
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    req_bytes: &[u8],
    app_state: Arc<AppState>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(resp) = build_responses(
        req_bytes,
        &app_state,
        Transport::Udp,
        peer_addr,
        &DnsOptions::default(),
    )
    .await
    .into_iter()
    .next()
    {
        socket.send_to(&resp, peer_addr).await?;
    }
    Ok(())
}

// ===========================================================================
// RDATA serialization
// ===========================================================================

fn parse_algorithm_number(n: u8) -> Option<hickory_proto::rr::dnssec::Algorithm> {
    use hickory_proto::rr::dnssec::Algorithm;
    match n {
        8 => Some(Algorithm::RSASHA256),
        10 => Some(Algorithm::RSASHA512),
        13 => Some(Algorithm::ECDSAP256SHA256),
        14 => Some(Algorithm::ECDSAP384SHA384),
        15 => Some(Algorithm::ED25519),
        _ => None,
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn parse_rdata(qtype: HickoryRecordType, value: &str) -> Option<RData> {
    match qtype {
        HickoryRecordType::A => {
            let ipv4 = Ipv4Addr::from_str(value.trim()).ok()?;
            Some(RData::A(hickory_proto::rr::rdata::A(ipv4)))
        }
        HickoryRecordType::AAAA => {
            let ipv6 = Ipv6Addr::from_str(value.trim()).ok()?;
            Some(RData::AAAA(hickory_proto::rr::rdata::AAAA(ipv6)))
        }
        HickoryRecordType::TXT => {
            // Split into <=255-byte character-strings per RFC 1035.
            let mut chunks = Vec::new();
            let mut current = String::new();
            for ch in value.chars() {
                if current.len() + ch.len_utf8() > 255 {
                    chunks.push(std::mem::take(&mut current));
                }
                current.push(ch);
            }
            if !current.is_empty() || chunks.is_empty() {
                chunks.push(current);
            }
            Some(RData::TXT(hickory_proto::rr::rdata::TXT::new(chunks)))
        }
        HickoryRecordType::MX => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            if parts.len() == 2 {
                let pref: u16 = parts[0].parse().unwrap_or(10);
                let mx_name = Name::from_str(parts[1]).ok()?;
                Some(RData::MX(hickory_proto::rr::rdata::MX::new(pref, mx_name)))
            } else {
                None
            }
        }
        HickoryRecordType::PTR | HickoryRecordType::CNAME | HickoryRecordType::NS => {
            let name = Name::from_str(value.trim()).ok()?;
            Some(match qtype {
                HickoryRecordType::PTR => RData::PTR(hickory_proto::rr::rdata::PTR(name)),
                HickoryRecordType::CNAME => RData::CNAME(hickory_proto::rr::rdata::CNAME(name)),
                _ => RData::NS(hickory_proto::rr::rdata::NS(name)),
            })
        }
        HickoryRecordType::SOA => {
            let (mname, rname, serial, refresh, retry, expire, minimum) = parse_soa(value)?;
            Some(RData::SOA(hickory_proto::rr::rdata::SOA::new(
                Name::from_str(&mname).ok()?,
                Name::from_str(&rname).ok()?,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            )))
        }
        HickoryRecordType::SRV => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            if parts.len() == 4 {
                Some(RData::SRV(hickory_proto::rr::rdata::SRV::new(
                    parts[0].parse().ok()?,
                    parts[1].parse().ok()?,
                    parts[2].parse().ok()?,
                    Name::from_str(parts[3]).ok()?,
                )))
            } else {
                None
            }
        }
        HickoryRecordType::HINFO => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            if parts.len() == 2 {
                Some(RData::HINFO(hickory_proto::rr::rdata::HINFO::new(
                    parts[0].to_string(),
                    parts[1].to_string(),
                )))
            } else {
                None
            }
        }
        HickoryRecordType::CAA => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            if parts.len() >= 3 {
                let flags: u8 = parts[0].parse().ok()?;
                let tag = parts[1];
                let rest = value[parts[0].len() + parts[1].len() + 2..].trim();
                let (issuer, options) = match rest.split_once(';') {
                    Some((first, tail)) => (
                        first.trim().trim_matches('"').to_string(),
                        tail.split(';')
                            .filter_map(|kv| {
                                let (k, v) = kv.split_once('=')?;
                                Some(hickory_proto::rr::rdata::caa::KeyValue::new(
                                    k.trim().to_string(),
                                    v.trim().to_string(),
                                ))
                            })
                            .collect(),
                    ),
                    None => (rest.trim().trim_matches('"').to_string(), Vec::new()),
                };
                let name = if issuer.is_empty() {
                    None
                } else {
                    Some(Name::from_str(&issuer).ok()?)
                };
                let caa = match tag {
                    "issue" => hickory_proto::rr::rdata::CAA::new_issue(flags & 1 != 0, name, options),
                    "issuewild" => {
                        hickory_proto::rr::rdata::CAA::new_issuewild(flags & 1 != 0, name, options)
                    }
                    _ => return None, // iodef / unknown tags unsupported
                };
                Some(RData::CAA(caa))
            } else {
                None
            }
        }
        HickoryRecordType::DNSKEY => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            if parts.len() == 4 {
                let flags: u16 = parts[0].parse().ok()?;
                let protocol: u8 = parts[1].parse().ok()?;
                let algorithm = parse_algorithm_number(parts[2].parse().ok()?)?;
                let key = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, parts[3])
                    .ok()?;
                let key = hickory_proto::rr::dnssec::rdata::DNSKEY::new(
                    flags & 0x0100 != 0,
                    protocol == 3,
                    flags & 0x0080 != 0,
                    algorithm,
                    key,
                );
                Some(RData::DNSSEC(DNSSECRData::DNSKEY(key)))
            } else {
                None
            }
        }
        HickoryRecordType::DS => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            if parts.len() == 4 {
                let key_tag: u16 = parts[0].parse().ok()?;
                let algorithm = parse_algorithm_number(parts[1].parse().ok()?)?;
                let digest_type = match parts[2] {
                    "1" => hickory_proto::rr::dnssec::DigestType::SHA1,
                    "2" => hickory_proto::rr::dnssec::DigestType::SHA256,
                    _ => return None,
                };
                let digest = hex_decode(parts[3])?;
                let ds = hickory_proto::rr::dnssec::rdata::DS::new(
                    key_tag,
                    algorithm,
                    digest_type,
                    digest,
                );
                Some(RData::DNSSEC(DNSSECRData::DS(ds)))
            } else {
                None
            }
        }
        _ => None,
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{normalize_dns_name, RecordType as DbRecordType};
    use hickory_proto::op::Query;
    use std::net::Ipv4Addr;

    async fn seed_record(app: &mut crate::app::AppState, name: &str, domain_id: &str, rt: DbRecordType, value: &str) {
        let apex = normalize_dns_name(domain_id);
        if crate::db::Domain::get_by_id(&mut app.db, &apex).await.is_err() {
            toasty::create!(Domain { id: apex.clone() })
                .exec(&mut app.db)
                .await
                .expect("seed domain");
        }
        if crate::db::Zone::get_by_id(&mut app.db, &apex).await.is_err() {
            let z = crate::db::Zone::defaults_for(&apex);
            toasty::create!(Zone {
                id: z.id,
                mname: z.mname,
                rname: z.rname,
                serial: z.serial,
                refresh: z.refresh,
                retry: z.retry,
                expire: z.expire,
                minimum: z.minimum,
                ttl: z.ttl,
            })
            .exec(&mut app.db)
            .await
            .expect("seed zone");
        }
        toasty::create!(Record {
            domain_id: apex.clone(),
            name: normalize_dns_name(name),
            zone_id: apex,
            record_type: rt,
            value: value.to_string(),
            ttl: 3600,
        })
        .exec(&mut app.db)
        .await
        .expect("seed record");
    }

    #[test]
    fn parse_a_record_yields_ipv4() {
        let rdata = parse_rdata(HickoryRecordType::A, "93.184.216.34").expect("A record");
        match rdata {
            RData::A(a) => assert_eq!(a.0, Ipv4Addr::new(93, 184, 216, 34)),
            other => panic!("expected A, got {:?}", other),
        }
    }

    #[test]
    fn parse_aaaa_yields_ipv6() {
        let rdata = parse_rdata(HickoryRecordType::AAAA, "2001:db8::1").expect("AAAA");
        assert!(matches!(rdata, RData::AAAA(_)));
    }

    #[test]
    fn parse_cname_ns_soa() {
        assert!(matches!(
            parse_rdata(HickoryRecordType::CNAME, "target.example.com"),
            Some(RData::CNAME(_))
        ));
        assert!(matches!(
            parse_rdata(HickoryRecordType::NS, "ns1.example.com"),
            Some(RData::NS(_))
        ));
        let soa = parse_rdata(
            HickoryRecordType::SOA,
            "ns1.example.com hostmaster.example.com 42 3600 600 604800 300",
        )
        .expect("SOA");
        assert!(matches!(soa, RData::SOA(_)));
        assert!(parse_rdata(HickoryRecordType::SOA, "too few").is_none());
    }

    #[test]
    fn parse_txt_record_roundtrips_text() {
        let rdata =
            parse_rdata(HickoryRecordType::TXT, "v=spf1 include:_simplelogin.com ~all").expect("TXT");
        match rdata {
            RData::TXT(txt) => {
                let texts: Vec<String> = txt
                    .txt_data()
                    .iter()
                    .map(|chunk| String::from_utf8_lossy(&chunk[..]).to_string())
                    .collect();
                assert_eq!(texts, vec!["v=spf1 include:_simplelogin.com ~all"]);
            }
            other => panic!("expected TXT, got {:?}", other),
        }
    }

    #[test]
    fn parse_mx_record_keeps_preference_and_exchange() {
        let rdata = parse_rdata(HickoryRecordType::MX, "10 mail.example.com").expect("MX");
        match rdata {
            RData::MX(mx) => {
                assert_eq!(mx.preference(), 10);
                let exchange = mx.exchange().to_string();
                assert!(exchange.starts_with("mail.example.com"), "exchange={exchange}");
            }
            other => panic!("expected MX, got {:?}", other),
        }
    }

    #[test]
    fn parse_ptr_record_yields_pointer() {
        let rdata = parse_rdata(HickoryRecordType::PTR, "target.example.com").expect("PTR");
        assert!(matches!(rdata, RData::PTR(_)));
    }

    #[test]
    fn parse_rdata_unsupported_type_returns_none() {
        assert!(parse_rdata(HickoryRecordType::CAA, "0 issue \"example.com\"").is_some());
        assert!(parse_rdata(HickoryRecordType::Unknown(0x1234), "x").is_none());
    }

    fn build_query(name: &str, qtype: HickoryRecordType) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(1);
        msg.set_message_type(MessageType::Query);
        let mut q = Query::new();
        q.set_name(Name::from_str(name).unwrap());
        q.set_query_type(qtype);
        msg.add_query(q);
        msg.to_vec().unwrap()
    }

    async fn query_response(app: &Arc<AppState>, req: &[u8]) -> Message {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        handle_dns_query(&server, client_addr, req, app.clone()).await.unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("DNS response timed out")
            .unwrap();
        Message::from_vec(&buf[..n]).unwrap()
    }

    #[tokio::test]
    async fn existing_name_absent_type_is_nodata_not_nxdomain() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_record(&mut app, "example.com", "example.com", DbRecordType::MX, "10 mail.example.com").await;
        let state = Arc::new(app);

        let resp = query_response(&state, &build_query("example.com", HickoryRecordType::A)).await;
        assert_eq!(resp.response_code(), ResponseCode::NoError, "existing name + absent type => NODATA");
        assert!(resp.answers().is_empty(), "NODATA carries no answers");
        assert!(
            resp.name_servers().iter().any(|r| r.record_type() == HickoryRecordType::SOA),
            "NODATA authority carries SOA"
        );

        let resp = query_response(&state, &build_query("example.com", HickoryRecordType::MX)).await;
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1, "MX answer present");

        let resp = query_response(&state, &build_query("ghost.example.com", HickoryRecordType::A)).await;
        assert_eq!(resp.response_code(), ResponseCode::NXDomain, "absent in-zone name => NXDOMAIN");
        assert!(
            resp.name_servers().iter().any(|r| r.record_type() == HickoryRecordType::SOA),
            "NXDOMAIN authority carries SOA"
        );

        let resp = query_response(&state, &build_query("elsewhere.org", HickoryRecordType::A)).await;
        assert_eq!(resp.response_code(), ResponseCode::Refused, "out-of-zone => REFUSED");
    }

    #[tokio::test]
    async fn subdomain_and_case_insensitive_lookup() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_record(&mut app, "mail.example.com", "example.com", DbRecordType::A, "1.2.3.4").await;
        let state = Arc::new(app);
        let resp = query_response(&state, &build_query("MAIL.EXAMPLE.COM", HickoryRecordType::A)).await;
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);
        // Empty non-terminal: `example.com` itself has no records but has a child.
        let resp = query_response(&state, &build_query("example.com", HickoryRecordType::A)).await;
        assert_eq!(resp.response_code(), ResponseCode::NoError, "empty non-terminal is NODATA");
        assert!(resp.answers().is_empty());
    }

    #[tokio::test]
    async fn wildcard_matches_single_label() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_record(&mut app, "*.example.com", "example.com", DbRecordType::A, "9.9.9.9").await;
        let state = Arc::new(app);
        let resp = query_response(&state, &build_query("anything.example.com", HickoryRecordType::A)).await;
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1, "wildcard answer");
        let resp = query_response(&state, &build_query("deep.nested.example.com", HickoryRecordType::A)).await;
        assert_eq!(resp.response_code(), ResponseCode::NXDomain, "wildcard does not match two labels");
    }

    #[tokio::test]
    async fn cname_chases_one_hop() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_record(&mut app, "alias.example.com", "example.com", DbRecordType::CNAME, "real.example.com").await;
        seed_record(&mut app, "real.example.com", "example.com", DbRecordType::A, "5.6.7.8").await;
        let state = Arc::new(app);
        let resp = query_response(&state, &build_query("alias.example.com", HickoryRecordType::A)).await;
        assert_eq!(resp.answers().len(), 2, "CNAME + chased A");
        assert_eq!(resp.answers()[0].record_type(), HickoryRecordType::CNAME);
        assert_eq!(resp.answers()[1].record_type(), HickoryRecordType::A);
    }

    #[tokio::test]
    async fn multi_question_is_formerr_and_soa_is_served() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_record(&mut app, "example.com", "example.com", DbRecordType::MX, "10 mail.example.com").await;
        let state = Arc::new(app);

        let mut msg = Message::new();
        msg.set_id(7);
        msg.set_message_type(MessageType::Query);
        for (name, qt) in [("example.com", HickoryRecordType::A), ("example.com", HickoryRecordType::MX)] {
            let mut q = Query::new();
            q.set_name(Name::from_str(name).unwrap());
            q.set_query_type(qt);
            msg.add_query(q);
        }
        let resp = query_response(&state, &msg.to_vec().unwrap()).await;
        assert_eq!(resp.response_code(), ResponseCode::FormErr);

        let resp = query_response(&state, &build_query("example.com", HickoryRecordType::SOA)).await;
        assert_eq!(resp.answers().len(), 1);
        assert_eq!(resp.answers()[0].record_type(), HickoryRecordType::SOA);
    }

    #[tokio::test]
    async fn oversized_response_is_truncated_with_tc_bit() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        for i in 0..40u8 {
            seed_record(&mut app, "big.example", "big.example", DbRecordType::A, &format!("10.0.0.{i}")).await;
        }
        let state = Arc::new(app);
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        handle_dns_query(&server, client_addr, &build_query("big.example", HickoryRecordType::A), state).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("DNS response timed out")
            .unwrap();
        let resp = Message::from_vec(&buf[..n]).unwrap();
        assert!(n <= 512, "non-EDNS response must fit in 512 bytes, got {n}");
        assert!(resp.truncated(), "TC bit must be set");
        assert!(resp.answers().len() < 40);
        assert!(!resp.answers().is_empty());
    }

    #[tokio::test]
    async fn edns_client_receives_larger_response_with_opt_echo() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        for i in 0..40u8 {
            seed_record(&mut app, "big.example", "big.example", DbRecordType::A, &format!("10.0.0.{i}")).await;
        }
        let state = Arc::new(app);
        let mut msg = Message::new();
        msg.set_id(1);
        msg.set_message_type(MessageType::Query);
        let mut q = Query::new();
        q.set_name(Name::from_str("big.example").unwrap());
        q.set_query_type(HickoryRecordType::A);
        msg.add_query(q);
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        msg.set_edns(edns);
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        handle_dns_query(&server, client_addr, &msg.to_vec().unwrap(), state).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("DNS response timed out")
            .unwrap();
        let resp = Message::from_vec(&buf[..n]).unwrap();
        assert!(resp.extensions().is_some(), "response must echo EDNS");
        assert!(!resp.truncated());
        assert_eq!(resp.answers().len(), 40);
        assert!(n > 512);
    }

    #[tokio::test]
    async fn tcp_axfr_returns_zone() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_record(&mut app, "example.com", "example.com", DbRecordType::MX, "10 mail.example.com").await;
        seed_record(&mut app, "mail.example.com", "example.com", DbRecordType::A, "1.2.3.4").await;
        let state = Arc::new(app);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tcp_connection(
                stream,
                peer,
                st,
                DnsOptions::default(),
                Arc::new(Semaphore::new(16)),
                Arc::new(RateLimiter::new(&DnsConfig::default())),
            )
            .await;
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = build_query("example.com", HickoryRecordType::AXFR);
        stream.write_all(&(req.len() as u16).to_be_bytes()).await.unwrap();
        stream.write_all(&req).await.unwrap();
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes(header) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        let resp = Message::from_vec(&payload).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert!(resp.answers().len() >= 3, "SOA + records + SOA");
        assert_eq!(resp.answers().first().unwrap().record_type(), HickoryRecordType::SOA);
        assert_eq!(resp.answers().last().unwrap().record_type(), HickoryRecordType::SOA);
    }

    #[tokio::test]
    async fn dnssec_signs_answers_and_serves_dnskey() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_record(&mut app, "example.com", "example.com", DbRecordType::A, "1.2.3.4").await;
        let state = Arc::new(app);
        let dir = std::env::temp_dir().join(format!("zonemail-dns-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = crate::config::DnssecConfig {
            enabled: true,
            key_path: dir.join("zsk.pk8").to_string_lossy().into(),
            algorithm: "ECDSAP256SHA256".to_string(),
            validity_secs: 3600,
        };
        let signer = crate::dnssec::DnssecSigner::load(&cfg).unwrap().expect("signer");
        let opts = DnsOptions {
            dnssec: Some(signer),
            ..Default::default()
        };
        let req = build_query("example.com", HickoryRecordType::A);
        let bytes = build_responses(&req, &state, Transport::Udp, "127.0.0.1:5353".parse().unwrap(), &opts)
            .await
            .into_iter()
            .next()
            .expect("response");
        let resp = Message::from_vec(&bytes).unwrap();
        assert!(
            resp.answers().iter().any(|r| r.record_type() == HickoryRecordType::RRSIG),
            "answer RRset is signed"
        );
        let req = build_query("example.com", HickoryRecordType::DNSKEY);
        let bytes = build_responses(&req, &state, Transport::Udp, "127.0.0.1:5353".parse().unwrap(), &opts)
            .await
            .into_iter()
            .next()
            .expect("dnskey response");
        let resp = Message::from_vec(&bytes).unwrap();
        assert!(
            resp.answers().iter().any(|r| r.record_type() == HickoryRecordType::DNSKEY),
            "DNSKEY published"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
