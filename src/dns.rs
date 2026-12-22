use crate::app::AppState;
use crate::db::{Record, RecordType};
use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType as HickoryRecordType};
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tracing::{info, warn};

pub async fn run_dns_server(
    bind_addr: SocketAddr,
    app_state: Arc<AppState>,
) -> Result<(), Box<dyn std::error::Error>> {
    info!("Starting real DNS server on {}", bind_addr);
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    let mut buf = vec![0u8; 512];

    loop {
        let (len, peer_addr) = match socket.recv_from(&mut buf).await {
            Ok(val) => val,
            Err(e) => {
                warn!("Failed to receive UDP packet: {}", e);
                continue;
            }
        };

        let req_bytes = buf[..len].to_vec();
        let state = app_state.clone();
        let socket_ref = socket.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_dns_query(&socket_ref, peer_addr, &req_bytes, state).await {
                warn!("Error handling DNS query from {}: {}", peer_addr, e);
            }
        });
    }
}

async fn handle_dns_query(
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    req_bytes: &[u8],
    app_state: Arc<AppState>,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = match Message::from_vec(req_bytes) {
        Ok(msg) => msg,
        Err(e) => {
            warn!("Failed to parse incoming DNS packet: {}", e);
            return Ok(());
        }
    };

    // Create response using the builder-style API available in hickory-proto 0.24
    let mut response = Message::new();
    response.set_message_type(MessageType::Response);
    response.set_id(request.id());
    response.set_op_code(request.header().op_code());
    response.set_recursion_desired(request.header().recursion_desired());
    response.set_recursion_available(false);
    response.set_authoritative(true);

    let mut db = app_state.db.clone();

    for query in request.queries() {
        let name = query.name().to_string();
        let clean_name = name.trim_end_matches('.').to_string();
        let qtype = query.query_type();

        info!("DNS Query received for: {} type {:?}", clean_name, qtype);

        response.add_query(query.clone());

        let records = query_records(&mut db, &clean_name, qtype).await;

        // Distinguish "name absent from the zone" (NXDOMAIN) from "name present
        // but with no records of the *queried* type" (NODATA: NOERROR with an
        // empty answer). Returning NXDOMAIN for the latter would make resolvers
        // negative-cache the whole name and break its other record types
        // (RFC 2308). NOTE: the RCODE is message-level; with several questions in
        // one packet the last one wins, which is fine for the single-question
        // queries resolvers actually send to an authoritative server.
        if !name_exists(&mut db, &clean_name).await {
            response.set_response_code(ResponseCode::NXDomain);
        } else {
            response.set_response_code(ResponseCode::NoError);
            for rec in records {
                if let Some(rdata) = parse_rdata(qtype, &rec.value) {
                    let dns_record =
                        hickory_proto::rr::Record::from_rdata(query.name().clone(), rec.ttl, rdata);
                    response.add_answer(dns_record);
                }
            }
        }
    }
    // --- EDNS0 (RFC 6891) + TC truncation ---
    // hickory parses an OPT pseudo-record into the message's dedicated `edns`
    // field (not `additionals()`). Its presence marks an EDNS-capable client and
    // `max_payload()` carries the requester's advertised UDP buffer size.
    let client_edns = request.extensions().as_ref();

    // Maximum UDP payload we may put on the wire. Without EDNS this is the
    // RFC 1035 limit of 512; with EDNS, honour the client's advertised buffer
    // (clamped to a sane range — sizes below 512 are treated as 512 per
    // RFC 6891 §6.2.3).
    let max_size: usize = match client_edns {
        Some(edns) => (edns.max_payload() as usize).clamp(512, 4096),
        None => 512,
    };

    // RFC 6891 §6.1.3: a responder that sees OPT in a query MUST include an OPT
    // record in its response. hickory serializes the response's OPT from the
    // message's `edns` field, so set one advertising our payload budget.
    if client_edns.is_some() {
        let mut edns = Edns::new();
        edns.set_max_payload(max_size as u16);
        response.set_edns(edns);
    }

    // TC truncation: if the serialized response exceeds the payload budget, drop
    // answers (last first) until it fits and set the TC bit. This keeps us
    // RFC-1035/6891 compliant instead of emitting an oversized datagram the
    // resolver may silently discard; a resolver seeing TC may retry over TCP.
    let mut res_bytes = response.to_vec()?;
    if res_bytes.len() > max_size {
        while res_bytes.len() > max_size && !response.answers_mut().is_empty() {
            response.answers_mut().pop();
            res_bytes = response.to_vec()?;
        }
        response.set_truncated(true);
        res_bytes = response.to_vec()?;
    }

    socket.send_to(&res_bytes, peer_addr).await?;

    Ok(())
}

async fn query_records(db: &mut toasty::Db, name: &str, qtype: HickoryRecordType) -> Vec<Record> {
    let all_records = Record::filter(
        Record::fields()
            .domain_id()
            .eq(name)
            .and(Record::fields().record_type().eq(RecordType::from(qtype))),
    )
    .exec(db)
    .await
    .unwrap_or_else(|_| vec![]);
    all_records.into_iter().collect()
}

/// Whether the name has *any* stored record (of any type). Lets the response
/// distinguish NXDOMAIN (name absent from the zone) from NODATA (name present,
/// but no records of the queried type) per RFC 2308.
async fn name_exists(db: &mut toasty::Db, name: &str) -> bool {
    Record::filter(Record::fields().domain_id().eq(name))
        .exec(db)
        .await
        .map(|rows| !rows.is_empty())
        .unwrap_or(false)
}

fn parse_rdata(qtype: HickoryRecordType, value: &str) -> Option<RData> {
    match qtype {
        HickoryRecordType::A => {
            let ipv4 = Ipv4Addr::from_str(value).ok()?;
            Some(RData::A(hickory_proto::rr::rdata::A(ipv4)))
        }
        HickoryRecordType::TXT => {
            let txt = hickory_proto::rr::rdata::TXT::new(vec![value.to_string()]);
            Some(RData::TXT(txt))
        }
        HickoryRecordType::MX => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            if parts.len() == 2 {
                let pref = parts[0].parse().unwrap_or(10);
                let mx_name = Name::from_str(parts[1]).ok()?;
                Some(RData::MX(hickory_proto::rr::rdata::MX::new(pref, mx_name)))
            } else {
                None
            }
        }
        HickoryRecordType::PTR => {
            let ptr_name = Name::from_str(value).ok()?;
            Some(RData::PTR(hickory_proto::rr::rdata::PTR(ptr_name)))
        }
        _ => None,
    }
}

// ===========================================================================
// Tests
// ===========================================================================
//
// `parse_rdata` is a pure function turning a stored record string into hickory's
// `RData`; these cover every supported type plus the unsupported/invalid arms.
// One integration-style test exercises `query_records` against an in-memory DB.
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

      #[test]
    fn parse_a_record_yields_ipv4() {
        let rdata = parse_rdata(HickoryRecordType::A, "93.184.216.34").expect("A record");
        match rdata {
             RData::A(a) => assert_eq!(a.0, Ipv4Addr::new(93, 184, 216, 34)),
             other => panic!("expected A, got {:?}", other),
          }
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
                     // hickory appends the FQDN trailing dot when displaying a Name.
                assert!(exchange.starts_with("mail.example.com"), "exchange={exchange}");
              }
             other => panic!("expected MX, got {:?}", other),
          }
      }

      #[test]
    fn parse_mx_defaults_preference_malformed_but_keeps_value() {
         // A non-numeric preference falls back to 10; the exchange still parses.
        let rdata = parse_rdata(HickoryRecordType::MX, "pref mail.example.com").expect("MX");
        match rdata {
             RData::MX(mx) => assert_eq!(mx.preference(), 10),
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
          // CAA is a supported DB type but unsupported by the serializer, so it
          // maps to `None` rather than a bogus record.
        assert!(parse_rdata(HickoryRecordType::CAA, "0 \"issue\" \"example.com\"").is_none());
      }

      #[test]
    fn parse_a_rejects_non_ip_value() {
        assert!(parse_rdata(HickoryRecordType::A, "not-an-ip-address").is_none());
      }

      #[test]
    fn parse_mx_rejects_wrong_token_count() {
          // MX needs exactly `preference exchange`; one token or three is rejected.
        assert!(parse_rdata(HickoryRecordType::MX, "onlyone").is_none());
        assert!(parse_rdata(HickoryRecordType::MX, "10 a.example b.example").is_none());
      }

      #[tokio::test]
    async fn query_records_matches_domain_and_type_exactly() {
         let mut db = crate::app::AppState::connect_in_memory().await.unwrap().db;

             // Seed two records for `example.com` (A + MX) and one for `other.com`.
        toasty::create!(Record {
             domain_id: "example.com".to_string(),
             record_type: RecordType::A,
             value: "1.2.3.4".to_string(),
             ttl: 3600,
         }).exec(&mut db).await.expect("insert A");
         toasty::create!(Record {
             domain_id: "example.com".to_string(),
             record_type: RecordType::MX,
             value: "10 mail.example.com".to_string(),
             ttl: 3600,
         }).exec(&mut db).await.expect("insert MX");
         toasty::create!(Record {
             domain_id: "other.com".to_string(),
             record_type: RecordType::A,
             value: "5.6.7.8".to_string(),
             ttl: 3600,
         }).exec(&mut db).await.expect("insert other A");

             // Only the `example.com` A record is returned by an (A) query.
        let a_records = query_records(&mut db, "example.com", HickoryRecordType::A).await;
        assert_eq!(a_records.len(), 1);
        assert_eq!(a_records[0].value, "1.2.3.4");

             // An MX query on the same domain returns the MX record, not the A.
        let mx_records = query_records(&mut db, "example.com", HickoryRecordType::MX).await;
        assert_eq!(mx_records.len(), 1);
        assert_eq!(mx_records[0].value, "10 mail.example.com");

             // A different domain with the same type matches only its own row.
        let other = query_records(&mut db, "other.com", HickoryRecordType::A).await;
        assert_eq!(other.len(), 1);
        assert_eq!(other[0].value, "5.6.7.8");

             // An absent domain yields no records.
        let none = query_records(&mut db, "absent.com", HickoryRecordType::A).await;
        assert!(none.is_empty());
      }

      #[tokio::test]
      async fn name_exists_reflects_any_record_type() {
          let mut db = crate::app::AppState::connect_in_memory().await.unwrap().db;
          toasty::create!(Record {
              domain_id: "example.com".to_string(),
              record_type: RecordType::MX,
              value: "10 mail.example.com".to_string(),
              ttl: 3600,
          }).exec(&mut db).await.expect("insert MX");

          // The name exists (via its MX record) even though a type filter would not see it.
          assert!(name_exists(&mut db, "example.com").await);
          // A name with no records at all does not exist.
          assert!(!name_exists(&mut db, "absent.com").await);
      }

      // End-to-end RCODE check: drive `handle_dns_query` over a real UDP socket and
      // confirm an existing name queried for an absent type is answered NODATA
      // (NoError, empty answers) rather than NXDOMAIN, while a truly absent name
      // still gets NXDOMAIN. This is the RFC 2308 correctness the handler now has.
      #[tokio::test]
      async fn existing_name_absent_type_is_nodata_not_nxdomain() {
          use hickory_proto::op::Query;

          let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
          toasty::create!(Record {
              domain_id: "example.com".to_string(),
              record_type: RecordType::MX,
              value: "10 mail.example.com".to_string(),
              ttl: 3600,
          }).exec(&mut app.db).await.expect("seed MX");
          let state = Arc::new(app);

          let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
          let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
          let client_addr = client.local_addr().unwrap();

          let build_query = |name: &str, qtype: HickoryRecordType| {
              let mut msg = Message::new();
              msg.set_id(1);
              msg.set_message_type(MessageType::Query);
              let mut q = Query::new();
              q.set_name(Name::from_str(name).unwrap());
              q.set_query_type(qtype);
              msg.add_query(q);
              msg.to_vec().unwrap()
          };

          let mut buf = [0u8; 4096];

          // example.com exists (MX) but has no A record => NODATA => NoError.
          let q_a = build_query("example.com", HickoryRecordType::A);
          handle_dns_query(&server, client_addr, &q_a, state.clone()).await.unwrap();
          let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut buf))
              .await.expect("DNS response timed out").unwrap();
          let resp = Message::from_vec(&buf[..n]).unwrap();
          assert_eq!(resp.response_code(), ResponseCode::NoError, "existing name + absent type => NODATA");
          assert!(resp.answers().is_empty(), "NODATA carries no answers");

          // A queried type that does exist => NoError with an answer.
          let q_mx = build_query("example.com", HickoryRecordType::MX);
          handle_dns_query(&server, client_addr, &q_mx, state.clone()).await.unwrap();
          let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut buf))
              .await.expect("DNS response timed out").unwrap();
          let resp = Message::from_vec(&buf[..n]).unwrap();
          assert_eq!(resp.response_code(), ResponseCode::NoError);
          assert_eq!(resp.answers().len(), 1, "MX answer present");

          // A name with no records at all => NXDOMAIN.
          let q_gone = build_query("ghost.example", HickoryRecordType::A);
          handle_dns_query(&server, client_addr, &q_gone, state.clone()).await.unwrap();
          let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut buf))
              .await.expect("DNS response timed out").unwrap();
          let resp = Message::from_vec(&buf[..n]).unwrap();
          assert_eq!(resp.response_code(), ResponseCode::NXDomain, "absent name => NXDOMAIN");
      }

    // --- EDNS0 / TC-truncation helpers + tests ---

    /// Seed `domain` with `count` distinct A records so the answer section grows
    /// large enough to exercise size-based truncation. 40 A records land between
    /// the 512-byte legacy limit and a 1232-byte EDNS buffer, with or without
    /// DNS name compression.
    async fn seed_many_a_records(app: &mut crate::app::AppState, domain: &str, count: u8) {
        for i in 0..count {
            toasty::create!(Record {
                domain_id: domain.to_string(),
                record_type: RecordType::A,
                value: format!("10.0.0.{i}"),
                ttl: 300,
            }).exec(&mut app.db).await.expect("seed A record");
        }
    }

    /// Build an A query for `name`, optionally carrying an EDNS OPT record that
    /// advertises `edns_payload` UDP bytes.
    fn build_a_query(name: &str, edns_payload: Option<u16>) -> Vec<u8> {
        use hickory_proto::op::Query;
        let mut msg = Message::new();
        msg.set_id(1);
        msg.set_message_type(MessageType::Query);
        let mut q = Query::new();
        q.set_name(Name::from_str(name).unwrap());
        q.set_query_type(HickoryRecordType::A);
        msg.add_query(q);
        if let Some(payload) = edns_payload {
            // Attach EDNS via hickory's dedicated `edns` field (serialized as an
            // OPT record advertising `payload` UDP bytes).
            let mut edns = Edns::new();
            edns.set_max_payload(payload);
            msg.set_edns(edns);
        }
        msg.to_vec().unwrap()
    }

    /// Read one datagram from `client` and return its raw bytes.
    async fn recv_bytes(client: &UdpSocket) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("DNS response timed out")
            .unwrap();
        buf[..n].to_vec()
    }

    /// A non-EDNS client must get a response capped at 512 bytes with the TC bit
    /// set when the full answer would not fit (RFC 1035) — rather than an
    /// oversized datagram the resolver may silently discard.
    #[tokio::test]
    async fn oversized_response_is_truncated_with_tc_bit() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_many_a_records(&mut app, "big.example", 40).await;
        let state = Arc::new(app);

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let req = build_a_query("big.example", None);
        handle_dns_query(&server, client_addr, &req, state.clone()).await.unwrap();
        let bytes = recv_bytes(&client).await;
        let resp = Message::from_vec(&bytes).unwrap();

        assert!(bytes.len() <= 512, "non-EDNS response must fit in 512 bytes, got {}", bytes.len());
        assert!(resp.truncated(), "TC bit must be set when the response was truncated");
        assert!(resp.answers().len() < 40, "answers were dropped to fit (got {})", resp.answers().len());
        assert!(!resp.answers().is_empty(), "some answers still fit under 512 bytes");
    }

    /// An EDNS client advertising a larger buffer must get an OPT record back
    /// (RFC 6891 §6.1.3) and the full, untruncated response when it fits.
    #[tokio::test]
    async fn edns_client_receives_larger_response_with_opt_echo() {
        let mut app = crate::app::AppState::connect_in_memory().await.unwrap();
        seed_many_a_records(&mut app, "big.example", 40).await;
        let state = Arc::new(app);

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let req = build_a_query("big.example", Some(1232));
        handle_dns_query(&server, client_addr, &req, state.clone()).await.unwrap();
        let bytes = recv_bytes(&client).await;
        let resp = Message::from_vec(&bytes).unwrap();

        assert!(
            resp.extensions().is_some(),
            "response must echo EDNS (an OPT record) for an EDNS query"
        );
        assert!(!resp.truncated(), "40 A records fit in the 1232-byte EDNS buffer");
        assert_eq!(resp.answers().len(), 40, "all answers delivered over EDNS");
        assert!(bytes.len() > 512, "EDNS response legitimately exceeds the 512-byte legacy limit");
    }
}
