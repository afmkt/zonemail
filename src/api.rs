//! HTTP API surface for Zonemail.
//!
//! This module defines the *shape* of the REST API: request/response DTOs, the
//! handler signatures, the status-code + envelope conventions, and the route
//! wiring. Each handler wires the request to a `toasty` DB read/write (or SMTP
//! handoff).
//!
//! The response envelope types ([`ApiProblem`], [`ApiResponse`], [`Page`]) are
//! borrowed verbatim from the `janux` project so the two services speak the same
//! wire contract.
//!
//! ## Resources
#![allow(clippy::missing_errors_description)]
//!
//! * **Domain** — `GET/POST /domains`, `GET/PATCH/DELETE /domains/{domain_id}`
//! * **Mailbox (email address)** — `GET/POST /mailboxes`,
//!   `GET/PATCH/DELETE /mailboxes/{mailbox_id}`
//! * **DNS record** — `GET/POST /records`,
//!     `GET/PATCH/DELETE /records/{record_id}`
//! * **Send email** — `POST /mail`
//! * **Service control** — `GET /services`,
//!   `POST /services/{service}/start`, `POST /services/{service}/stop`,
//!   `POST /services/mode`
//! * **Messages of an email address (send or receive)** —
//!   `GET /mailboxes/{mailbox_id}/messages`,
//!   `GET /mailboxes/{mailbox_id}/messages/inbox`,
//!   `GET /mailboxes/{mailbox_id}/messages/sent`,
//!   `GET/DELETE /messages/{message_id}`
//!
//! All list endpoints accept `limit`/`offset` query params and return a
//! [`Page`] inside an [`ApiResponse`]. All endpoints return [`ApiProblem`] on
//! failure and [`ApiResponse`] on success.
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::app::AppState;
use crate::db::{
    normalize_dns_name, record_owner_name, Domain, Inbound, Mailbox, MailboxError, Message,
    Outbound, Record, RecordType, Zone,
};
use crate::mail_records::{
    apply_internal, compute_bundle, BundleOptions, MailRecordsRequest, RecordOutcome,
    INTERNAL_PROVIDER,
};
use crate::migrate::MigrateRequest;
use crate::send::{enqueue_forward, enqueue_outbound};
use crate::services::{BootMode, Service, ServiceManager, ServiceReport, ServiceResult};
use lettre::message::{header::ContentType, Mailbox as LettreMailbox, Message as LettreMessage};

// ===========================================================================
// Shared return data types (borrowed from `janux`)
// ===========================================================================

/// RFC-7807-ish problem document rendered on every error response.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiProblem {
    pub status: u16,
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ApiProblem {
    pub fn bad_request(msg: &str) -> Self {
        ApiProblem {
            status: StatusCode::BAD_REQUEST.as_u16(),
            r#type: "bad request".into(),
            detail: Some(msg.into()),
        }
    }
    pub fn not_found(msg: &str) -> Self {
        ApiProblem {
            status: StatusCode::NOT_FOUND.as_u16(),
            r#type: "not_found".into(),
            detail: Some(msg.into()),
        }
    }
    pub fn validation_error(detail: &str) -> Self {
        ApiProblem {
            status: StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            r#type: "validation_error".into(),
            detail: Some(detail.into()),
        }
    }
    pub fn unauthorized() -> Self {
        ApiProblem {
            status: StatusCode::UNAUTHORIZED.as_u16(),
            r#type: "unauthorized".into(),
            detail: None,
        }
    }
    pub fn forbidden() -> Self {
        ApiProblem {
            status: StatusCode::FORBIDDEN.as_u16(),
            r#type: "forbidden".into(),
            detail: None,
        }
    }
    pub fn conflict(msg: &str) -> Self {
        ApiProblem {
            status: StatusCode::CONFLICT.as_u16(),
            r#type: "conflict".into(),
            detail: Some(msg.into()),
        }
    }
    pub fn server_error(msg: &str) -> Self {
        ApiProblem {
            status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
            r#type: "server_error".into(),
            detail: Some(msg.into()),
        }
    }
}

/// Uniform success envelope: `{ "ok": true, "data": <T> }`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiResponse<T> {
    pub ok: bool,
    pub data: T,
}

impl<T> ApiResponse<T> {
    pub fn ok(data: T) -> Self {
        ApiResponse { ok: true, data }
    }
}

/// Default page size for paginated list endpoints.
pub const DEFAULT_PAGE_LIMIT: usize = 50;

/// Hard cap on page size.
pub const MAX_PAGE_LIMIT: usize = 200;

/// Pagination envelope for list endpoints. `next_offset` is `Some` only when
/// more rows follow this page, so clients can loop without a total count.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub limit: usize,
    pub offset: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

impl<T> Page<T> {
    /// Build a page from an already-loaded in-memory collection.
    pub fn from_all(rows: Vec<T>, limit: usize, offset: usize) -> Self {
        let end = offset.saturating_add(limit);
        let has_more = rows.len() > end;
        let items = rows.into_iter().skip(offset).take(limit).collect();
        Page {
            items,
            limit,
            offset,
            next_offset: has_more.then_some(end),
        }
    }
}

/// Parse the `limit`/`offset` query parameters shared by all paginated list
/// endpoints. `limit` is clamped to `[1, MAX_PAGE_LIMIT]` (default
/// [`DEFAULT_PAGE_LIMIT`]); a missing or malformed `offset` falls back to 0.
pub fn page_params(req: &Request) -> (usize, usize) {
    let limit = req
        .query::<usize>("limit")
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);
    let offset = req
        .query::<usize>("offset")
        .unwrap_or(0)
        .min(i64::MAX as usize);
    (limit, offset)
}

// ===========================================================================
// Domain CRUD
// ===========================================================================

/// API DTO / wire projection of a [`Domain`](crate::db::Domain).
///
/// This is an internal DTO name with no bearing on the JSON wire shape (which is
/// fixed by `Serialize` + field names). Only the response *envelope* is shared
/// with janux; the payload semantics are zonemail's own.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DomainDTO {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&Domain> for DomainDTO {
    fn from(domain: &Domain) -> Self {
        DomainDTO {
            id: domain.id.clone(),
            created_at: domain.created_at.to_string(),
            updated_at: domain.updated_at.to_string(),
          }
      }
}
impl From<Domain> for DomainDTO {
    fn from(domain: Domain) -> Self {
        DomainDTO {
            id: domain.id,
            created_at: domain.created_at.to_string(),
            updated_at: domain.updated_at.to_string(),
          }
      }
}

/// Body for creating a domain.
#[derive(Debug, Deserialize, ToSchema)]
pub struct NewDomain {
    /// The domain name, e.g. `example.com`.
    pub id: String,
}

/// Body for patching a domain.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchDomain {
    // Placeholder fields; the current [`Domain`](crate::db::Domain) model is
    // essentially a key, so PATCH is shape-only for now.
    #[serde(default)]
    pub note: Option<String>,
}

#[endpoint(
    summary = "List all domains",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "All domains", body = ApiResponse<Page<DomainDTO>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn list_domains(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let (limit, offset) = page_params(req);
    // Load every domain and project each row into its API DTO.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    match toasty::query!(Domain).exec(&mut db).await {
        Ok(domains) => {
            let items: Vec<DomainDTO> = domains.into_iter().map(DomainDTO::from).collect();
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(Page::from_all(items, limit, offset))));
          }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
          }
      }
}

/// Render the 200 response for a created or idempotently-confirmed domain. A
/// `Domain` has no mutable business fields, so any pre-existing row of the same
/// id *is* the requested domain, and a re-create simply confirms that row.
fn render_domain_created(res: &mut Response, domain: &Domain) {
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(DomainDTO::from(domain))));
}

/// Decide the response when a mailbox create collides with an existing row.
/// Idempotent on identical config: an incoming (normalized) mailbox matching the
/// existing row's owning domain and `forward_to` confirms it with 200; a config
/// difference is a genuine 409, since reconfiguring a mailbox is a patch.
fn mailbox_resolve(res: &mut Response, existing: &Mailbox, incoming: &Mailbox) {
    if existing.forward_to == incoming.forward_to && existing.domain_id == incoming.domain_id {
        res.status_code(StatusCode::OK);
        res.render(Json(ApiResponse::ok(MailboxDTO::from(existing))));
    } else {
        let msg = format!(
            "mailbox '{}' already exists with a different configuration",
            existing.id,
        );
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(ApiProblem::conflict(&msg)));
    }
}

/// Decide the response when a record create collides with another row of the
/// same owner domain. Idempotent on the full `(record_type, value, ttl)` tuple:
/// an identical row confirms the create with 200; a row that matches type/value
/// but has a different `ttl` is a genuine 409 (a ttl change is a patch). Returns
/// `true` once a response was rendered, so the caller can tell a resolved match
/// from "no matching row" - proceed to the create (pre-check) or 500 if
/// the insert lost a race the re-scan cannot explain.
fn record_resolve(
    res: &mut Response,
    rows: &[Record],
    name: &str,
    record_type: &RecordType,
    value: &str,
    ttl: u32,
) -> bool {
    match rows
        .iter()
        .find(|r| record_owner_name(r) == name && r.record_type == *record_type && r.value.as_str() == value)
    {
        Some(existing) if existing.ttl == ttl => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(RecordApiDTO::from(existing))));
            true
        }
        Some(_) => {
            let msg = format!(
                "a {} record for '{name}' with value '{}' already exists with a different ttl",
                record_type_to_string(*record_type),
                value,
            );
            res.status_code(StatusCode::CONFLICT);
            res.render(Json(ApiProblem::conflict(&msg)));
            true
        }
        None => false,
    }
}

#[endpoint(
    summary = "Create a new domain",
    request_body = NewDomain,
    responses(
        (status_code = 200, description = "Domain created, or confirmed if it already exists (idempotent)", body = ApiResponse<DomainDTO>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 409, description = "Domain already exists", body = ApiProblem)
    )
)]
pub async fn create_domain(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let body = match req.parse_json::<NewDomain>().await {
        Ok(b) => b,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to parse request body",
            )));
            return;
        }
    };
// Idempotent create: repeated creates of the same domain succeed and return the
// existing row. A `Domain` has no mutable business fields, so there is no
// "different" duplicate to reject — only a fresh insert or a confirmed 200.
    let domain_id = body.id.trim().to_string();
    if domain_id.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request(
              "domain id must not be empty",
         )));
        return;
      }
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
// Idempotent: a pre-existing row of the same id *is* the requested domain;
// the create confirms it with 200 rather than 409 so repeated creates are safe.
    if let Ok(domain) = Domain::get_by_id(&mut db, &domain_id).await {
        let _ = ensure_zone(&mut db, &domain_id).await;
        render_domain_created(res, &domain);
        return;
        }
    match toasty::create!(Domain { id: domain_id.clone() }).exec(&mut db).await {
        Ok(domain) => {
            let _ = ensure_zone(&mut db, &domain_id).await;
            render_domain_created(res, &domain);
            }
        Err(e) => {
                    // A concurrent create may have won the unique-constraint guard in
                    // the window between the check above and this insert; confirm the
                    // winner's row idempotently, or 500 if the insert genuinely failed.
            match Domain::get_by_id(&mut db, &domain_id).await {
                Ok(domain) => {
                    render_domain_created(res, &domain);
                    }
                Err(_) => {
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    res.render(Json(ApiProblem::server_error(&e.to_string())));
                    }
               }
            }
        }
}

#[endpoint(
    summary = "Get a single domain",
    parameters(
        ("domain_id" = String, Path, description = "Domain name, e.g. example.com")
    ),
    responses(
        (status_code = 200, description = "The domain", body = ApiResponse<DomainDTO>),
        (status_code = 404, description = "Domain not found", body = ApiProblem)
    )
)]
pub async fn get_domain(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let domain_id = req.param::<String>("domain_id").unwrap_or_default();
    // Load the domain by id, surfacing a 404 when it is absent.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let domain = match Domain::get_by_id(&mut db, &domain_id).await {
        Ok(domain) => domain,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(&format!(
                  "domain '{domain_id}' not found",
             ))));
            return;
          }
      };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(DomainDTO::from(&domain))));
}

#[endpoint(
    summary = "Update a domain",
    request_body = PatchDomain,
    parameters(
        ("domain_id" = String, Path, description = "Domain name, e.g. example.com")
    ),
    responses(
        (status_code = 200, description = "Domain updated", body = ApiResponse<DomainDTO>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 404, description = "Domain not found", body = ApiProblem)
    )
)]
pub async fn patch_domain(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let domain_id = req.param::<String>("domain_id").unwrap_or_default();
    let body = match req.parse_json::<PatchDomain>().await {
        Ok(b) => b,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to parse request body",
            )));
            return;
        }
    };
    // The current `Domain` model exposes no mutable business columns, so a patch
    // is a fetch-and-echo of the live row. `body` is parsed for wire
    // compatibility but not yet acted upon; apply future fields here.
    let _ = &body;
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let domain = match Domain::get_by_id(&mut db, &domain_id).await {
        Ok(domain) => domain,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(&format!(
                  "domain '{domain_id}' not found",
             ))));
            return;
          }
      };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(DomainDTO::from(&domain))));
}

#[endpoint(
    summary = "Delete a domain",
    parameters(
        ("domain_id" = String, Path, description = "Domain name, e.g. example.com")
    ),
    responses(
        (status_code = 200, description = "Domain deleted successfully", body = ApiResponse<()>),
        (status_code = 404, description = "Domain not found", body = ApiProblem)
    )
)]
pub async fn delete_domain(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let domain_id = req.param::<String>("domain_id").unwrap_or_default();
    // Fetch first so a missing domain surfaces as a 404: a bare filtered
    // delete would silently remove zero rows and report success.
    //
    // NOTE: this removes the `Domain` row *and*, via toasty's engine-level
    // cascade over its `#[has_many]` relations, its dependents too: every
    // `Mailbox`/`Record` of the domain and, transitively, their `Inbound`/
    // `Outbound` links (each cascading its `DeliveryStatus` rows).
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    if Domain::get_by_id(&mut db, &domain_id).await.is_err() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found(&format!(
              "domain '{domain_id}' not found",
         ))));
        return;
      }
    match toasty::query!(Domain filter .id == #domain_id)
          .delete()
          .exec(&mut db)
          .await
      {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
          }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
          }
      }
}

// ===========================================================================
// Mailbox (email address) CRUD
// ===========================================================================

/// API DTO / wire projection of a [`Mailbox`](crate::db::Mailbox) (a provisioned
/// email address).
///
/// As with [`DomainDTO`], this is an internal name with no bearing on the JSON
/// wire shape (which is fixed by `Serialize` + field names); only the response
/// *envelope* is shared with janux.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MailboxDTO {
    /// Full address, e.g. `user@example.com`.
    pub id: String,
    pub domain_id: String,
    pub created_at: String,
    pub updated_at: String,
    pub forward_to: Option<String>,
}

impl From<&Mailbox> for MailboxDTO {
    fn from(mailbox: &Mailbox) -> Self {
        MailboxDTO {
            id: mailbox.id.clone(),
            domain_id: mailbox.domain_id.clone(),
            created_at: mailbox.created_at.to_string(),
            updated_at: mailbox.updated_at.to_string(),
            forward_to: mailbox.forward_to.clone(),
        }
    }
}
impl From<Mailbox> for MailboxDTO {
    fn from(mailbox: Mailbox) -> Self {
        MailboxDTO {
            id: mailbox.id,
            domain_id: mailbox.domain_id,
            created_at: mailbox.created_at.to_string(),
            updated_at: mailbox.updated_at.to_string(),
            forward_to: mailbox.forward_to,
        }
    }
}

/// Body for creating a mailbox. `id` is the full address; `domain_id` is
/// optional and, when omitted, is derived from the address's domain part.
#[derive(Debug, Deserialize, ToSchema)]
pub struct NewMailbox {
    /// Full address, e.g. `user@example.com`.
    pub id: String,
    /// Owning domain. When omitted it is derived from `id`.
    #[serde(default)]
    pub domain_id: Option<String>,
     #[serde(default)]
    pub forward_to: Option<String>,
}

/// Body for patching a mailbox.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchMailbox {
    #[serde(default)]
    pub domain_id: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
     #[serde(default)]
    pub forward_to: Option<String>,
}

#[endpoint(
    summary = "List all mailboxes",
    parameters(
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
        ("domain_id" = Option<String>, Query, description = "Optional filter by owning domain"),
    ),
    responses(
        (status_code = 200, description = "All mailboxes", body = ApiResponse<Page<MailboxDTO>>),
        (status_code = 400, description = "Bad request", body = ApiProblem)
    )
)]
pub async fn list_mailboxes(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let (limit, offset) = page_params(req);
    let domain_filter = req.query::<String>("domain_id");
    // Load every mailbox, optionally narrowed to a single owning domain, then
    // project each row into its DTO.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let rows: Result<Vec<Mailbox>, _> = match domain_filter {
        Some(domain_id) => toasty::query!(Mailbox filter .domain_id == #domain_id)
           .exec(&mut db)
           .await,
        None => toasty::query!(Mailbox).exec(&mut db).await,
    };
    let items: Vec<MailboxDTO> = match rows {
        Ok(rows) => rows.into_iter().map(MailboxDTO::from).collect(),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
        }
    };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(Page::from_all(items, limit, offset))));
}

#[endpoint(
    summary = "Create a new mailbox (email address)",
    request_body = NewMailbox,
    responses(
        (status_code = 200, description = "Mailbox created, or confirmed with identical config (idempotent)", body = ApiResponse<MailboxDTO>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 409, description = "Mailbox already exists", body = ApiProblem)
    )
)]
pub async fn create_mailbox(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let body = match req.parse_json::<NewMailbox>().await {
        Ok(b) => b,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to parse request body",
            )));
            return;
        }
    };
    // Build and validate the mailbox. The id is the full address; normalize it
    // to lowercase (matching the seeding path) so open-relay lookups, which
    // also lowercase, stay consistent. An explicit `domain_id` must agree with
    // the address's own domain part, otherwise fall back to the derived one.
    let mailbox_id = body.id.trim().to_lowercase();
    if mailbox_id.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request(
                "email address must not be empty",
        )));
        return;
    }
    let mut mailbox = match Mailbox::try_from(mailbox_id) {
        Ok(mailbox) => mailbox,
        Err(MailboxError::InvalidFormat) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(
                "invalid email address (missing domain part)",
            )));
            return;
        }
    };
    if let Some(domain_id) = body.domain_id {
        let provided = domain_id.trim().to_lowercase();
        // Reject a contradictory explicit domain rather than trusting it: the
        // stored domain must be the address's own domain part.
        if provided != mailbox.domain_id {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(
                "domain_id does not match the domain part of the address",
            )));
            return;
        }
        mailbox.domain_id = provided;
    }
    mailbox.forward_to = body.forward_to;
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
// Idempotent on identical config: a re-create matching the existing row's owning
// domain and `forward_to` confirms it with 200; a differing configuration is a
// genuine 409, since reconfiguring a mailbox is a patch, not a re-create.
    if let Ok(existing) = Mailbox::get_by_id(&mut db, &mailbox.id).await {
        mailbox_resolve(res, &existing, &mailbox);
        return;
        }
    match toasty::create!(Mailbox {
        id: mailbox.id.clone(),
        domain_id: mailbox.domain_id.clone(),
        forward_to: mailbox.forward_to.clone(),
       })
       .exec(&mut db)
       .await
       {
        Ok(created) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(MailboxDTO::from(&created))));
           }
        Err(e) => {
                    // A concurrent create may have won the guard; confirm the winner
                    // idempotently or 409 on a config difference, else a genuine 500.
            match Mailbox::get_by_id(&mut db, &mailbox.id).await {
                Ok(existing) => {
                    mailbox_resolve(res, &existing, &mailbox);
                    }
                Err(_) => {
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    res.render(Json(ApiProblem::server_error(&e.to_string())));
                    }
               }
           }
        }
}

#[endpoint(
    summary = "Get a single mailbox",
    parameters(
        ("mailbox_id" = String, Path, description = "Full address, e.g. user@example.com, URL-encoded")
    ),
    responses(
        (status_code = 200, description = "The mailbox", body = ApiResponse<MailboxDTO>),
        (status_code = 404, description = "Mailbox not found", body = ApiProblem)
    )
)]
pub async fn get_mailbox(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mailbox_id = req.param::<String>("mailbox_id").unwrap_or_default();
    // Load the mailbox by its full address, 404 when absent.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let mailbox = match Mailbox::get_by_id(&mut db, &mailbox_id).await {
        Ok(mailbox) => mailbox,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(
                    &format!("mailbox '{mailbox_id}' not found"),
            )));
            return;
        }
    };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(MailboxDTO::from(&mailbox))));
}

#[endpoint(
    summary = "Update a mailbox",
    request_body = PatchMailbox,
    parameters(
        ("mailbox_id" = String, Path, description = "Full address, e.g. user@example.com, URL-encoded")
    ),
    responses(
        (status_code = 200, description = "Mailbox updated", body = ApiResponse<MailboxDTO>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 404, description = "Mailbox not found", body = ApiProblem)
    )
)]
pub async fn patch_mailbox(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mailbox_id = req.param::<String>("mailbox_id").unwrap_or_default();
    let body = match req.parse_json::<PatchMailbox>().await {
        Ok(b) => b,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                "Failed to parse request body",
            )));
            return;
        }
    };
    // Fetch the target (404 when absent) and apply the optional patch fields:
    // `forward_to` (partial — `None` leaves it untouched) and an optional
    // `domain_id` override that must keep matching the address's domain part.
    // `note` has no backing column and is ignored, as in the `PatchDomain`
    // placeholder. After persisting we re-read the row so the response carries
    // the DB-updated timestamps.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let mut mailbox = match Mailbox::get_by_id(&mut db, &mailbox_id).await {
        Ok(mailbox) => mailbox,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(
                    &format!("mailbox '{mailbox_id}' not found"),
            )));
            return;
        }
    };
    if let Some(domain_id) = body.domain_id {
        let provided = domain_id.trim().to_lowercase();
        if provided != mailbox.domain_id {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(
                "domain_id does not match the domain part of the address",
            )));
            return;
        }
        mailbox.domain_id = provided;
    }
    mailbox.forward_to = body.forward_to.or_else(|| mailbox.forward_to.clone());
    // Snapshot the post-patch values so the update target (which needs `&mut
    // mailbox` for its primary key) and the assignment values don't contend for
    // the same binding.
    let new_domain_id = mailbox.domain_id.clone();
    let new_forward_to = mailbox.forward_to.clone();
    match toasty::update! {
            mailbox {
                domain_id: new_domain_id,
                forward_to: new_forward_to,
            }
        }
        .exec(&mut db)
        .await
        {
        Ok(_) => {}
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
        }
    }
    // Re-read so the response reflects the stored value, including timestamps.
    let updated = match Mailbox::get_by_id(&mut db, &mailbox_id).await {
        Ok(updated) => updated,
        Err(_) => {
                // We just wrote this row, so a second miss is a real error.
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(
                    "mailbox vanished after update",
            )));
            return;
        }
    };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(MailboxDTO::from(&updated))));
}

#[endpoint(
    summary = "Delete a mailbox",
    parameters(
        ("mailbox_id" = String, Path, description = "Full address, e.g. user@example.com, URL-encoded")
    ),
    responses(
        (status_code = 200, description = "Mailbox deleted successfully", body = ApiResponse<()>),
        (status_code = 404, description = "Mailbox not found", body = ApiProblem)
    )
)]
pub async fn delete_mailbox(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mailbox_id = req.param::<String>("mailbox_id").unwrap_or_default();
    // Fetch first so a missing mailbox surfaces as a 404 (a bare filtered delete
    // would silently remove zero rows and still report success).
    //
    // NOTE: this removes the `Mailbox` row *and*, via toasty's engine-level
    // cascade over its `#[has_many]` relations, its `Inbound`/`Outbound`
    // link rows too (each cascading its `DeliveryStatus` rows).
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    if Mailbox::get_by_id(&mut db, &mailbox_id).await.is_err() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found(
                &format!("mailbox '{mailbox_id}' not found"),
        )));
        return;
    }
    match toasty::query!(Mailbox filter .id == #mailbox_id)
             .delete()
             .exec(&mut db)
             .await
        {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
        }
    }
}

// ===========================================================================
// DNS Record CRUD
// ===========================================================================

/// Default time-to-live (seconds) applied to a created record that omits `ttl`.
const DEFAULT_RECORD_TTL: u32 = 3600;

/// `serde` default for the optional `ttl` field on record bodies.
fn default_record_ttl() -> u32 {
    DEFAULT_RECORD_TTL
}

/// Render a [`RecordType`] as its canonical enum name (e.g. `"MX"`) for the wire
/// form. Uses `serde` so every variant has a stable, round-trippable name
/// without a separate `Display` impl in the salvo-free `db` module.
fn record_type_to_string(rt: RecordType) -> String {
    serde_json::to_string(&rt)
          .map(|s| s.trim_matches('"').to_string())
          .unwrap_or_else(|_| "Unknown".to_string())
}

/// Parse a wire `record_type` string (e.g. `"MX"`) back to a [`RecordType`]. An
/// unrecognized type yields a 400 so callers get a clear message instead of a
/// deserialization failure inside a request body.
fn parse_record_type(s: &str) -> Result<RecordType, ApiProblem> {
       // Wrap the bare type name in quotes so serde sees a valid JSON string literal.
    let json = format!("\"{s}\"");
    serde_json::from_str::<RecordType>(&json)
            .map_err(|_e| ApiProblem::bad_request(&format!("unknown record type '{s}'")))
}

/// API DTO / wire projection of a [`Record`](crate::db::Record) (a stored DNS
/// record). As with [`DomainDTO`]/[`MailboxDTO`], the name is internal and has
/// no bearing on the JSON wire shape; only the response *envelope* is shared.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RecordApiDTO {
     /// Auto-generated primary key.
    pub id: u64,
    pub domain_id: String,
    pub name: String,
    pub zone_id: String,
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&Record> for RecordApiDTO {
    fn from(record: &Record) -> Self {
        RecordApiDTO {
            id: record.id,
            domain_id: record.domain_id.clone(),
            name: record_owner_name(record).to_string(),
            zone_id: record.zone_id.clone(),
            record_type: record_type_to_string(record.record_type),
            value: record.value.clone(),
            ttl: record.ttl,
            created_at: record.created_at.to_string(),
            updated_at: record.updated_at.to_string(),
         }
     }
}
impl From<Record> for RecordApiDTO {
    fn from(record: Record) -> Self {
        RecordApiDTO::from(&record)
     }
}

/// Body for creating a DNS record. `record_type` is a `RecordType` (deserialized
/// from its enum name, e.g. `"MX"`), so an unknown/typo'd type is a 400.
#[derive(Debug, Deserialize, ToSchema)]
pub struct NewRecord {
     /// Owning domain, e.g. `example.com`; must already be provisioned.
    pub domain_id: String,
    /// Owner name (FQDN), e.g. `mail.example.com`. Defaults to `domain_id`
    /// (the apex). Must be the apex or a subdomain of it.
    #[serde(default)]
    pub name: Option<String>,
     /// DNS record type name, e.g. `MX`, `A`, `TXT`, `PTR`.
    pub record_type: String,
     /// The record's RDATA-as-text value, e.g. `10 mail.example.com`.
    pub value: String,
     /// Time-to-live in seconds; defaults to [`DEFAULT_RECORD_TTL`] when omitted.
     #[serde(default = "default_record_ttl")]
    pub ttl: u32,
}

/// Body for patching a DNS record. Every field is optional; an omitted field is
/// left untouched.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchRecord {
     #[serde(default)]
    pub domain_id: Option<String>,
     #[serde(default)]
    pub record_type: Option<String>,
     #[serde(default)]
    pub value: Option<String>,
     #[serde(default)]
    pub ttl: Option<u32>,
}

/// Shared validation for the mutable record fields. Returns an `ApiProblem` on
/// the first offending field: a missing/empty record value, or a `domain_id`
/// that names a domain that has not been provisioned.
async fn validate_record_fields(
    db: &mut toasty::Db,
    domain_id: &str,
    value: &str,
) -> Result<(), ApiProblem> {
    if value.trim().is_empty() {
        return Err(ApiProblem::bad_request("value must not be empty"));
     }
     // A record must reference a provisioned domain so the DNS server can answer
     // against a real zone rather than an orphan FQDN.
    if Domain::get_by_id(db, domain_id).await.is_err() {
        return Err(ApiProblem::bad_request(&format!(
               "domain '{domain_id}' is not provisioned",
          )));
     }
    Ok(())
}

/// Ensure the zone row for a provisioned apex exists (created with default
/// SOA parameters on first use).
async fn ensure_zone(db: &mut toasty::Db, apex: &str) -> Result<(), ApiProblem> {
    if Zone::get_by_id(db, apex).await.is_err() {
        let z = Zone::defaults_for(apex);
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
        .exec(db)
        .await
        .map_err(|e| ApiProblem::server_error(&e.to_string()))?;
    }
    Ok(())
}

/// Whether `name` is `apex` or a subdomain of it (the owner-name rule).
fn owner_within_apex(name: &str, apex: &str) -> bool {
    name == apex || name.ends_with(&format!(".{apex}"))
}

#[endpoint(
    summary = "List all DNS records",
    parameters(
         ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
         ("offset" = Option<usize>, Query, description = "Number of items to skip"),
         ("domain_id" = Option<String>, Query, description = "Optional filter by owning domain"),
         ("record_type" = Option<String>, Query, description = "Optional filter by record type"),
     ),
    responses(
         (status_code = 200, description = "All DNS records", body = ApiResponse<Page<RecordApiDTO>>),
         (status_code = 400, description = "Bad request", body = ApiProblem)
     )
)]
pub async fn list_records(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let (limit, offset) = page_params(req);
    let domain_filter =
        req.query::<String>("domain_id").map(|d| normalize_dns_name(&d));
    let name_filter = req.query::<String>("name").map(|n| normalize_dns_name(&n));
    let type_filter: Option<RecordType> = match req.query::<String>("record_type") {
        Some(raw) => match parse_record_type(raw.trim()) {
            Ok(t)   => Some(t),
            Err(problem) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(problem));
                return;
              }
          },
        None => None,
       };
     // Load every stored record, then narrow in memory by the optional filters:
     // a domain match on the normalized id and an exact record-type match.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let rows: Result<Vec<Record>, _> = toasty::query!(Record).exec(&mut db).await;
    let items: Vec<RecordApiDTO> = match rows {
        Ok(records) => records
            .into_iter()
            .filter(|r| match &domain_filter {
                Some(d) => r.domain_id.eq_ignore_ascii_case(d),
                None => true,
             })
            .filter(|r| match &name_filter {
                Some(n) => record_owner_name(r) == n,
                None => true,
            })
            .filter(|r| match type_filter {
                Some(t) => r.record_type == t,
                None => true,
             })
            .map(RecordApiDTO::from)
            .collect(),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
         }
     };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(Page::from_all(items, limit, offset))));
}

#[endpoint(
    summary = "Create a new DNS record",
    request_body = NewRecord,
    responses(
         (status_code = 200, description = "DNS record created, or confirmed with identical tuple (idempotent)", body = ApiResponse<RecordApiDTO>),
         (status_code = 400, description = "Bad request", body = ApiProblem),
         (status_code = 409, description = "An equivalent record already exists", body = ApiProblem)
     )
)]
pub async fn create_record(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let body = match req.parse_json::<NewRecord>().await {
        Ok(b) => b,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                 "Failed to parse request body",
             )));
            return;
         }
     };
     // Normalize the owning domain (case-insensitive) and the value, then
     // validate: a non-empty value and a provisioned owning domain.
    let domain_id = normalize_dns_name(&body.domain_id);
    let name = body
        .name
        .as_deref()
        .map(normalize_dns_name)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| domain_id.clone());
    if !owner_within_apex(&name, &domain_id) {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request(
            &format!("name '{name}' is not the apex or a subdomain of '{domain_id}'"),
        )));
        return;
    }
    let value = body.value.trim().to_string();
       // Parse the wire record-type name string into a `RecordType`; an unknown
       // name is a 400 so callers get a clear message.
    let record_type = match parse_record_type(body.record_type.trim()) {
        Ok(record_type) => record_type,
        Err(problem) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(problem));
            return;
             }
      };
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    if let Err(problem) =
         validate_record_fields(&mut db, &domain_id, &value).await
     {
        res.status_code(StatusCode::from_u16(problem.status).unwrap_or(StatusCode::BAD_REQUEST));
        res.render(Json(problem));
        return;
     }
        // The `(domain_id, record_type, value)` triple is unique. A pre-check
        // scoped to the owning domain's records (the `domain_id` index) surfaces
        // a duplicate as a 409 rather than letting the DB constraint 500. The
        // record-type/value match is done in Rust, avoiding an interpolated record
        // type, so exact values can be compared directly.
    // Clone the domain for the scoped query so the original stays in scope for
    // the conflict message and the create below.
    let dup_domain = domain_id.clone();
    let duplicates = toasty::query!(Record filter .domain_id == #dup_domain).exec(&mut db).await;
    match duplicates {
        Ok(rows) => {
               // Idempotent on the full (type, value, ttl) tuple; record_resolve
               // also 409s on a ttl mismatch. Returning means it decided (a 200 or a
               // 409), so the create must not run.
            if record_resolve(res, &rows, &name, &record_type, &value, body.ttl) {
                return;
               }
           }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
         }
     }
    match toasty::create!(Record {
            domain_id: domain_id.clone(),
            name: name.clone(),
            zone_id: domain_id.clone(),
            record_type: record_type,
            value: value.clone(),
            ttl: body.ttl,
          })
          .exec(&mut db)
          .await
     {
        Ok(created) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(RecordApiDTO::from(&created))));
         }
        Err(e) => {
                    // A concurrent create may have won the triple guard in the window
                    // between the pre-check and this insert. Re-scan the owner's
                    // records: an identical row confirms it (200), a ttl-matching
                    // row conflicts (409); if none matches the insert genuinely
                    // failed (the row vanished mid-race) and it is a 500.
            let raced = toasty::query!(Record filter .domain_id == #domain_id)
                            .exec(&mut db).await;
            match raced {
                Ok(rows) => {
                    if !record_resolve(res, &rows, &name, &record_type, &value, body.ttl) {
                        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                        res.render(Json(ApiProblem::server_error(&e.to_string())));
                        }
                   }
                Err(_) => {
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    res.render(Json(ApiProblem::server_error(&e.to_string())));
                    }
                }
           }
     }
}

#[endpoint(
    summary = "Get a single DNS record",
    parameters(
         ("record_id" = u64, Path, description = "Record primary key")
     ),
    responses(
         (status_code = 200, description = "The DNS record", body = ApiResponse<RecordApiDTO>),
         (status_code = 404, description = "Record not found", body = ApiProblem)
     )
)]
pub async fn get_record(req: &mut Request, depot: &mut Depot, res: &mut Response) {
        let record_id = match req.param::<u64>("record_id") {
        Some(id) => id,
        None => {
            // A missing or non-numeric id names no record.
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("record not found")));
            return;
          }
      };
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let record = match Record::get_by_id(&mut db, &record_id).await {
        Ok(record) => record,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(&format!(
                   "record '{record_id}' not found",
              ))));
            return;
         }
     };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(RecordApiDTO::from(&record))));
}

#[endpoint(
    summary = "Update a DNS record",
    request_body = PatchRecord,
    parameters(
         ("record_id" = u64, Path, description = "Record primary key")
     ),
    responses(
         (status_code = 200, description = "DNS record updated", body = ApiResponse<RecordApiDTO>),
         (status_code = 400, description = "Bad request", body = ApiProblem),
         (status_code = 404, description = "Record not found", body = ApiProblem),
         (status_code = 409, description = "An equivalent record already exists", body = ApiProblem)
     )
)]
pub async fn patch_record(req: &mut Request, depot: &mut Depot, res: &mut Response) {
        let record_id = match req.param::<u64>("record_id") {
        Some(id) => id,
        None => {
            // A missing or non-numeric id names no record.
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("record not found")));
            return;
          }
      };
    let body = match req.parse_json::<PatchRecord>().await {
        Ok(b) => b,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                   "Failed to parse request body",
              )));
            return;
         }
     };
     // Fetch the target (404 when absent) and layer the optional patch fields
     // over the stored row, normalizing the domain/value like create does.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let mut record = match Record::get_by_id(&mut db, &record_id).await {
        Ok(record) => record,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(&format!(
                   "record '{record_id}' not found",
              ))));
            return;
         }
     };
    if let Some(domain_id) = body.domain_id {
        record.domain_id = domain_id.trim().to_lowercase();
     }
    if let Some(record_type) = body.record_type {
         // The type arrives as a name string; parse it (400 on a bad name).
         match parse_record_type(record_type.trim()) {
            Ok(parsed) => record.record_type = parsed,
            Err(problem) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(problem));
                return;
              }
          }
     }
    if let Some(value) = body.value {
        record.value = value.trim().to_string();
     }
    if let Some(ttl) = body.ttl {
        record.ttl = ttl;
     }
     // Re-validate the (possibly changed) fields: non-empty value + provisioned
     // domain.
    if let Err(problem) =
         validate_record_fields(&mut db, &record.domain_id, &record.value).await
     {
        res.status_code(StatusCode::from_u16(problem.status).unwrap_or(StatusCode::BAD_REQUEST));
        res.render(Json(problem));
        return;
     }
      // Snapshot the post-patch values so the collision check and the update
      // target (which needs `&mut record` for its primary key) read one
      // consistent set; we then re-read so the response carries fresh timestamps.
    let new_domain_id = record.domain_id.clone();
    let new_name = record.name.clone();
    let new_zone_id = record.zone_id.clone();
    let new_record_type = record.record_type;
    let new_value = record.value.clone();
    let new_ttl = record.ttl;
        // Reject a patch that collides with a *different* existing record on the
        // unique (domain_id, record_type, value) triple. Scoped to the owning
        // domain's records, the self-exclusion and type/value match happen in
        // Rust so a record type need not be interpolated; a fresh `collide_domain`
        // clone keeps the original in scope for the update below.
    let collide_domain = new_domain_id.clone();
    let collisions = toasty::query!(Record filter .domain_id == #collide_domain).exec(&mut db).await;
    match collisions {
        Ok(rows) => {
            if rows.iter().any(|r| {
                r.id != record_id
                    && record_owner_name(r) == new_name
                    && r.record_type == new_record_type
                    && r.value == new_value
            }) {
                res.status_code(StatusCode::CONFLICT);
                res.render(Json(ApiProblem::conflict(
                         "a record with the same domain, type, and value already exists", )));
                return;
              }
          }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
          }
      }
    match toasty::update! {
            record {
                domain_id: new_domain_id,
                name: new_name,
                zone_id: new_zone_id,
                record_type: new_record_type,
                value: new_value,
                ttl: new_ttl,
             }
         }
         .exec(&mut db)
         .await
     {
        Ok(_) => {}
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
         }
     }
    let updated = match Record::get_by_id(&mut db, &record_id).await {
        Ok(updated) => updated,
        Err(_) => {
                 // We just wrote this row, so a second miss is a real error.
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(
                   "record vanished after update",
             )));
            return;
         }
     };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(RecordApiDTO::from(&updated))));
}

#[endpoint(
    summary = "Delete a DNS record",
    parameters(
         ("record_id" = u64, Path, description = "Record primary key")
     ),
    responses(
         (status_code = 200, description = "DNS record deleted successfully", body = ApiResponse<()>),
         (status_code = 404, description = "Record not found", body = ApiProblem)
     )
)]
pub async fn delete_record(req: &mut Request, depot: &mut Depot, res: &mut Response) {
        let record_id = match req.param::<u64>("record_id") {
        Some(id) => id,
        None => {
            // A missing or non-numeric id names no record.
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found("record not found")));
            return;
          }
      };
     // Fetch first so a missing record surfaces as a 404: a bare filtered delete
     // would silently remove zero rows and still report success.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    if Record::get_by_id(&mut db, &record_id).await.is_err() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found(&format!(
               "record '{record_id}' not found",
          ))));
        return;
     }
    match toasty::query!(Record filter .id == #record_id)
           .delete()
           .exec(&mut db)
           .await
     {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
         }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
         }
     }
}

// ===========================================================================
// Send email
// ===========================================================================

/// Body for sending a message. Mirrors the `From`/`To`/`Cc`/`Bcc`/`Subject`/
/// body of an email; the sender is a provisioned mailbox.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SendEmail {
    /// Envelope sender (`MAIL FROM`); must be a provisioned mailbox.
    pub from: String,
    /// Forward-path recipients.
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub bcc: Vec<String>,
    #[serde(default)]
    pub subject: Option<String>,
    /// Message body (text or HTML depending on `content_type`).
    pub body: String,
    /// MIME content type of `body`, defaults to `text/plain`.
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Result of a successful send: the stored message id plus the enqueued delivery
/// job ids (one [`Outbound`](crate::db::Outbound) queue entry per recipient).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SendResult {
    pub message_id: u64,
    pub outbound_ids: Vec<u64>,
}

#[endpoint(
    summary = "Send an email",
    request_body = SendEmail,
    responses(
        (status_code = 200, description = "Message enqueued for delivery", body = ApiResponse<SendResult>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 409, description = "Sender is not a provisioned mailbox", body = ApiProblem),
        (status_code = 500, description = "Internal server error", body = ApiProblem)
    )
)]
pub async fn send_email(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let body = match req.parse_json::<SendEmail>().await {
        Ok(b) => b,
        Err(_) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::validation_error(
                  "Failed to parse request body",
             )));
            return;
         }
     };

     // Recipients: `to`, then `cc`, then `bcc`, de-duplicated in first-seen
     // order. An empty set has nowhere to deliver, so it is a bad request. Since
     // `Outbound.rcpt_to` carries a single address, each recipient gets its own
     // `Outbound` job sharing one stored `Message`.
    let mut recipients: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for r in body.to.iter().chain(&body.cc).chain(&body.bcc) {
        if seen.insert(r.to_string()) {
            recipients.push(r.to_string());
        }
     }
    if recipients.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request(
             "no recipients: at least one of to, cc, or bcc is required",
          )));
        return;
     }

     // The envelope sender must be a provisioned mailbox because
     // `Outbound.sender_id` is a non-nullable foreign key. Normalize exactly like
     // `create_mailbox` does (trim + lowercase) so a sender stored as
     // `alice@example.com` matches a `from` of `Alice@Example.com`; otherwise the
     // FK lookup misses and a valid sender gets a spurious 409.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let sender = body.from.trim().to_lowercase();
    if Mailbox::get_by_id(&mut db, &sender).await.is_err() {
        res.status_code(StatusCode::CONFLICT);
        res.render(Json(ApiProblem::conflict(
             &format!("sender '{sender}' is not a provisioned mailbox"),
          )));
        return;
     }

     // Build the message once; it is shared by every recipient's delivery job.
    let message = match build_send_message(
          &sender,
          &body.to,
          &body.cc,
          &body.bcc,
         body.subject.as_deref(),
          &body.body,
         body.content_type.as_deref(),
      ) {
        Ok(m) => m,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(ApiProblem::bad_request(&e.to_string())));
            return;
         }
     };

     // The first recipient persists the `Message` and enqueues its job; the rest
     // reuse that `message_id` via the forward path (no duplicate `Message` row).
    let (message_id, first_outbound) =
        match enqueue_outbound(&mut db, &sender, &recipients[0], message, &body.bcc).await {
            Ok(pair) => pair,
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(ApiProblem::server_error(&e.to_string())));
                return;
             }
          };
    let mut outbound_ids = vec![first_outbound];
    for recipient in &recipients[1..] {
        match enqueue_forward(&mut db, message_id, &sender, recipient).await {
            Ok(outbound_id) => outbound_ids.push(outbound_id),
            Err(e) => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(ApiProblem::server_error(&e.to_string())));
                return;
             }
          }
      }

    let result = SendResult {
        message_id,
        outbound_ids,
      };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(result)));
}

// Build a `lettre` message from the `SendEmail` fields. Recipient strings are
// `Mailbox`-parsed up front so a malformed address surfaces as a `400` rather than
// failing later in the delivery worker. `content_type` is optional; a missing one
// keeps the `text/plain` default `lettre` picks for a plain `String` body.
fn build_send_message(
    from: &str,
    to: &[String],
    cc: &[String],
    bcc: &[String],
    subject: Option<&str>,
    body: &str,
    content_type: Option<&str>,
) -> Result<LettreMessage, Box<dyn std::error::Error + Send + Sync>> {
    let from = from
         .parse::<LettreMailbox>()
         .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(format!("invalid From address '{from}': {e}")))?;
    let to_addrs = parse_addrs(to)?;
    let cc_addrs = parse_addrs(cc)?;
    let bcc_addrs = parse_addrs(bcc)?;

    let mut builder = LettreMessage::builder().from(from);
    for a in to_addrs {
        builder = builder.to(a);
     }
    for a in cc_addrs {
        builder = builder.cc(a);
     }
    for a in bcc_addrs {
        builder = builder.bcc(a);
     }

     // Only override the content type when one is supplied; otherwise let `lettre`
     // apply its `text/plain` default.
    if let Some(ct) = content_type {
        let ct_header = ContentType::parse(ct)
              .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(format!("invalid content_type '{ct}': {e}")))?;
        builder = builder.header(ct_header);
     }
    if let Some(s) = subject {
        builder = builder.subject(s.to_string());
     }
    builder
         .body(body.to_string())
         .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(format!("failed to build message: {e}")))
}

// Parse a slice of recipient strings into `lettre` addresses, mapping any parse
// error to a `Send + Sync` box so a bad address yields a `400`.
fn parse_addrs(addrs: &[String]) -> Result<Vec<LettreMailbox>, Box<dyn std::error::Error + Send + Sync>> {
    addrs
         .iter()
         .map(|s| s.parse::<LettreMailbox>().map_err(Box::<dyn std::error::Error + Send + Sync>::from))
         .collect()
}

// ===========================================================================
// Messages of an email address (send or receive)
// ===========================================================================

/// Direction filter for listing a mailbox's messages.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub enum MessageDirection {
    /// Every message the mailbox sent or received.
    Both,
    /// Messages received (the `Inbound` relation).
    Inbound,
    /// Messages sent (the `Outbound` relation).
    Outbound,
}

/// Wire view of a [`Message`](crate::db::Message), annotated with which way it
/// flowed relative to a mailbox.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MessageDTO {
    pub id: u64,
    /// `inbound` / `outbound` — empty when the message is shown in isolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    pub mail_from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_address: Option<String>,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub bcc: Vec<String>,
    /// The full message (headers + body) as base64-encoded raw MIME. Populated
    /// only by the single-message endpoint (`GET /messages/{id}`); omitted
    /// (`None`) in list responses to keep them lean. This is the message
    /// *content* — `MessageDTO` otherwise carries metadata only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_base64: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&Message> for MessageDTO {
    fn from(message: &Message) -> Self {
        MessageDTO {
            id: message.id,
            direction: None,
            mail_from: message.mail_from.clone(),
            subject: message.subject.clone(),
            message_id_header: message.message_id_header.clone(),
            content_type: message.content_type.clone(),
            from_address: message.from_address.clone(),
            to: message.to.clone(),
            cc: message.cc.clone(),
            bcc: message.bcc.clone(),
            raw_base64: None,
            created_at: message.created_at.to_string(),
            updated_at: message.updated_at.to_string(),
        }
    }
}

impl From<Message> for MessageDTO {
    fn from(message: Message) -> Self {
        MessageDTO {
            id: message.id,
            direction: None,
            mail_from: message.mail_from,
            subject: message.subject,
            message_id_header: message.message_id_header,
            content_type: message.content_type,
            from_address: message.from_address,
            to: message.to,
            cc: message.cc,
            bcc: message.bcc,
            raw_base64: None,
            created_at: message.created_at.to_string(),
            updated_at: message.updated_at.to_string(),
        }
    }
}

/// Per-message listing filters for a mailbox.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ListMessagesQuery {
    /// Which direction to return; defaults to `both`.
    #[serde(default)]
    pub direction: Option<MessageDirection>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[endpoint(
    summary = "List messages of a mailbox (sent and/or received)",
    parameters(
        ("mailbox_id" = String, Path, description = "Full address, e.g. user@example.com, URL-encoded"),
        ("direction" = Option<String>, Query, description = "both | inbound | outbound (default: both)"),
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Messages of the mailbox", body = ApiResponse<Page<MessageDTO>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 404, description = "Mailbox not found", body = ApiProblem)
    )
)]
pub async fn list_mailbox_messages(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mailbox_id = req.param::<String>("mailbox_id").unwrap_or_default();
    let query = req.parse_queries::<ListMessagesQuery>().ok();
        // Capture the direction filter before `query` is consumed below.
    let direction = query.as_ref().and_then(|q| q.direction.clone());
    let (limit, offset) = if let Some(q) = query {
        (q.limit.unwrap_or(DEFAULT_PAGE_LIMIT), q.offset.unwrap_or(0))
    } else {
        page_params(req)
    };
        // A 404 for an unprovisioned mailbox rather than a misleading empty list.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    if !ensure_mailbox_exists(&mut db, &mailbox_id, res).await {
        return;
      }
    let items = match load_mailbox_messages(&mut db, &mailbox_id, direction).await {
        Ok(items) => items,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
          }
      };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(Page::from_all(items, limit, offset))));
}

#[endpoint(
    summary = "List received messages of a mailbox",
    parameters(
        ("mailbox_id" = String, Path, description = "Full address, e.g. user@example.com, URL-encoded"),
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Inbound messages of the mailbox", body = ApiResponse<Page<MessageDTO>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 404, description = "Mailbox not found", body = ApiProblem)
    )
)]
pub async fn list_mailbox_inbox(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mailbox_id = req.param::<String>("mailbox_id").unwrap_or_default();
    let (limit, offset) = page_params(req);
        // 404 for an unprovisioned mailbox, then load its received (inbox) messages.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    if !ensure_mailbox_exists(&mut db, &mailbox_id, res).await {
        return;
      }
    let items = match load_mailbox_messages(&mut db, &mailbox_id, Some(MessageDirection::Inbound)).await {
        Ok(items) => items,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
          }
      };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(Page::from_all(items, limit, offset))));
}

#[endpoint(
    summary = "List sent messages of a mailbox",
    parameters(
        ("mailbox_id" = String, Path, description = "Full address, e.g. user@example.com, URL-encoded"),
        ("limit" = Option<usize>, Query, description = "Max items per page (server-enforced default and cap)"),
        ("offset" = Option<usize>, Query, description = "Number of items to skip"),
    ),
    responses(
        (status_code = 200, description = "Outbound messages of the mailbox", body = ApiResponse<Page<MessageDTO>>),
        (status_code = 400, description = "Bad request", body = ApiProblem),
        (status_code = 404, description = "Mailbox not found", body = ApiProblem)
    )
)]
pub async fn list_mailbox_sent(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mailbox_id = req.param::<String>("mailbox_id").unwrap_or_default();
    let (limit, offset) = page_params(req);
        // 404 for an unprovisioned mailbox, then load its sent (outbox) messages.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    if !ensure_mailbox_exists(&mut db, &mailbox_id, res).await {
        return;
      }
    let items = match load_mailbox_messages(&mut db, &mailbox_id, Some(MessageDirection::Outbound)).await {
        Ok(items) => items,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
            return;
          }
      };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(Page::from_all(items, limit, offset))));
}

#[endpoint(
    summary = "Get a single message",
    parameters(
        ("message_id" = u64, Path, description = "Numeric message id")
    ),
    responses(
        (status_code = 200, description = "The message", body = ApiResponse<MessageDTO>),
        (status_code = 404, description = "Message not found", body = ApiProblem)
    )
)]
pub async fn get_message(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let message_id: u64 = req.param::<u64>("message_id").unwrap_or_default();
        // Load the message by id, 404 when absent.
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    let message = match Message::get_by_id(&mut db, &message_id).await {
        Ok(message) => message,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(&format!("message '{message_id}' not found"))));
            return;
          }
      };
    // Include the full raw MIME (base64) so callers can retrieve the message
    // *body*, not just metadata. This is the only place `raw_base64` is set;
    // list responses leave it `None` (omitted from the JSON).
    let mut dto = MessageDTO::from(&message);
    dto.raw_base64 = Some(STANDARD.encode(&message.raw));
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(dto)));
}

#[endpoint(
    summary = "Delete a message",
    parameters(
        ("message_id" = u64, Path, description = "Numeric message id")
    ),
    responses(
        (status_code = 200, description = "Message deleted successfully", body = ApiResponse<()>),
        (status_code = 404, description = "Message not found", body = ApiProblem)
    )
)]
pub async fn delete_message(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let message_id: u64 = req.param::<u64>("message_id").unwrap_or_default();
        // Fetch-first for a proper 404 (a bare filtered delete would silently
        // remove zero rows and report success), then delete the `Inbound`/
        // `Outbound` link rows before the `Message` itself. Each `Outbound`
        // deletion cascades to its `DeliveryStatus` children automatically
        // (toasty engine-level cascade via the `#[has_many]` relation).
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let mut db = state.db.clone();
    if Message::get_by_id(&mut db, &message_id).await.is_err() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found(&format!("message '{message_id}' not found"))));
        return;
      }
        // Remove link rows first so no dangling references remain.
    if let Err(e) = toasty::query!(Inbound filter .message_id == #message_id).delete().exec(&mut db).await {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(Json(ApiProblem::server_error(&e.to_string())));
        return;
      }
    if let Err(e) = toasty::query!(Outbound filter .message_id == #message_id).delete().exec(&mut db).await {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(Json(ApiProblem::server_error(&e.to_string())));
        return;
      }
    match toasty::query!(Message filter .id == #message_id).delete().exec(&mut db).await {
        Ok(()) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(())));
          }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(&e.to_string())));
          }
      }
}

// ===========================================================================
// Per-mailbox message loading (shared by the message-listing handlers)
// ===========================================================================

/// Render a 404 and return `false` when `mailbox_id` is not provisioned, so an
/// unknown mailbox never masquerades as an empty inbox/outbox.
async fn ensure_mailbox_exists(db: &mut toasty::Db, mailbox_id: &str, res: &mut Response) -> bool {
    match Mailbox::get_by_id(db, &mailbox_id.to_lowercase()).await {
        Ok(_) => true,
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(&format!("mailbox '{mailbox_id}' not found"))));
            false
          }
      }
}

/// Load the [`MessageDTO`]s associated with `mailbox_id` for the requested
/// [`MessageDirection`]. `Inbound` lists received mail (the mailbox as the
/// `rcpt_to` of an [`Inbound`] link); `Outbound` lists sent mail (the mailbox as
/// the `sender_id` of an [`Outbound`] link); `None`/`Both` unions the two, de-
/// duplicated by message id. Each returned DTO carries its `direction`.
async fn load_mailbox_messages(
    db: &mut toasty::Db, mailbox_id: &str, direction: Option<MessageDirection>,
) -> Result<Vec<MessageDTO>, toasty::Error> {
    let want_in = !matches!(direction, Some(MessageDirection::Outbound));
    let want_out = !matches!(direction, Some(MessageDirection::Inbound));
    let mut ids: Vec<u64> = Vec::new();
    let mut dirs: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    if want_in {
        let key = mailbox_id.to_lowercase();
        let inbounds = toasty::query!(Inbound filter .rcpt_to == #key).exec(db).await?;
        for row in inbounds {
            ids.push(row.message_id);
            dirs.insert(row.message_id, "inbound".to_string());
          }
       }
    if want_out {
        let key = mailbox_id.to_lowercase();
        let outbounds = toasty::query!(Outbound filter .sender_id == #key).exec(db).await?;
        for row in outbounds {
            ids.push(row.message_id);
            dirs.insert(row.message_id, "outbound".to_string());
          }
       }
    // A message can be both received and sent; collapse its duplicate id.
    ids.sort_unstable();
    ids.dedup();
    let mut items: Vec<MessageDTO> = Vec::new();
    for id in ids {
        // Skip link rows whose `Message` has been removed.
        if let Ok(message) = Message::get_by_id(db, &id).await {
            let mut dto = MessageDTO::from(&message);
            dto.direction = dirs.get(&id).cloned();
            items.push(dto);
          }
       }
     Ok(items)
}

// ===========================================================================
// Root / health
// ===========================================================================

#[endpoint(
    summary = "Health check",
    responses(
        (status_code = 200, description = "API is running", body = ApiResponse<HealthInfo>)
    )
)]
async fn health() -> Json<ApiResponse<HealthInfo>> {
        Json(ApiResponse::ok(HealthInfo {
            service: "zonemail".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            status: "healthy".to_string(),
        }))
    }

/// Payload returned by the health probe, mirrored into the uniform
/// [`ApiResponse`] success envelope like every other endpoint.
/// DNS query counters (Prometheus text format). Public like `/health`.
#[endpoint(summary = "DNS metrics", responses((status_code = 200, description = "Metrics in Prometheus text format")))]
async fn metrics(depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    res.status_code(StatusCode::OK);
    let mut body = state.dns_metrics.render();
    // API rate-limiter counter, alongside the DNS counters above.
    body.push_str(&state.rate_limit.render_metrics());
    // DKIM signing counters (present only when keys are configured).
    if let Some(dkim) = &state.dkim {
        body.push_str(&dkim.render_metrics());
    }
    res.render(salvo::writing::Text::Plain(body));
}

/// `POST /domains/{domain_id}/mail-records` — the standard mail record set
/// (MX, mail-host A/AAAA, SPF, DKIM, DMARC) in one call.
///
/// `provider` selects the target: omitted ⇒ the bundle is computed and
/// **returned** for manual provisioning (nothing is written — paste it into
/// whatever DNS hosts the zone); `"internal"` ⇒ applied to zonemail's own
/// zone (idempotent; differing records are reported as conflicts and replaced
/// only with `force`); any other name ⇒ a registered `[[dns_providers]]`
/// entry (Cloudflare/Contabo via `dns-update`), pushed with the same
/// conflict-safe policy where the provider can list its records. `dry_run:
/// true` reports what applying would do without writing.
#[endpoint(summary = "Provision mail DNS records", responses((status_code = 200, description = "The record set, or the applied outcome"), (status_code = 400, description = "Bad request"), (status_code = 404, description = "Domain not provisioned")))]
async fn provision_mail_records(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let domain_id = normalize_dns_name(&req.param::<String>("domain_id").unwrap_or_default());
    if domain_id.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request("domain id must not be empty")));
        return;
    }

    // An empty body is legal: the default bundle in manual mode.
    let raw: Vec<u8> = req.payload().await.map(|b| b.to_vec()).unwrap_or_default();
    let body: MailRecordsRequest =
        if raw.is_empty() || raw.iter().all(|b| b.is_ascii_whitespace()) {
            MailRecordsRequest::default()
        } else {
            match serde_json::from_slice::<MailRecordsRequest>(&raw) {
                Ok(b) => b,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(ApiProblem::validation_error(&format!(
                        "invalid request body: {e}"
                    ))));
                    return;
                }
            }
        };

    // Same gate as record creation: the domain must be provisioned.
    if Domain::get_by_id(&mut state.db, &domain_id).await.is_err() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found(&format!(
            "domain '{domain_id}' is not provisioned"
        ))));
        return;
    }

    // Mail host: `mail.<domain>` by default; must be the apex or a subdomain
    // (the bundle issues its A/AAAA records inside this zone).
    let mail_host = body
        .mail_host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(normalize_dns_name)
        .unwrap_or_else(|| format!("mail.{domain_id}"));
    if mail_host != domain_id && !mail_host.ends_with(&format!(".{domain_id}")) {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request(&format!(
            "mail_host '{mail_host}' is not within '{domain_id}'"
        ))));
        return;
    }
    let opts = BundleOptions {
        domain: domain_id.clone(),
        mail_host: mail_host.clone(),
        mail_host_ips: body
            .mail_host_ips
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        spf: body.spf.clone(),
        dmarc: body.dmarc.clone(),
    };
    let dkim_key = state.dkim.as_ref().and_then(|d| d.lookup(&domain_id));

    let provider = body
        .provider
        .as_deref()
        .map(|p| p.trim().to_ascii_lowercase());
    match provider.as_deref() {
        // Manual mode: compute the bundle and return it; write nothing.
        None => {
            let (bundle, warnings) = compute_bundle(&opts, dkim_key);
            let outcomes: Vec<RecordOutcome> = bundle
                .into_iter()
                .map(|record| RecordOutcome {
                    record,
                    status: "listed",
                    existing: vec![],
                    error: None,
                })
                .collect();
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(serde_json::json!({
                "domain": domain_id,
                "provider": serde_json::Value::Null,
                "dry_run": false,
                "applied": false,
                "records": outcomes,
                "warnings": warnings,
            }))));
        }
        Some(INTERNAL_PROVIDER) => {
            // Records need their zone to exist for the DNS listener to answer.
            if let Err(problem) = ensure_zone(&mut state.db, &domain_id).await {
                let status = StatusCode::from_u16(problem.status)
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                res.status_code(status);
                res.render(Json(problem));
                return;
            }
            let (bundle, mut warnings) = compute_bundle(&opts, dkim_key);
            let (outcomes, apply_warnings) = match apply_internal(
                &mut state.db,
                &domain_id,
                &bundle,
                body.force,
                body.dry_run,
            )
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!("mail-records apply failed for {domain_id}: {e}");
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    res.render(Json(ApiProblem::server_error(
                        "failed to provision mail records",
                    )));
                    return;
                }
            };
            warnings.extend(apply_warnings);
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(serde_json::json!({
                "domain": domain_id,
                "provider": INTERNAL_PROVIDER,
                "dry_run": body.dry_run,
                "applied": !body.dry_run,
                "records": outcomes,
                "warnings": warnings,
            }))));
        }
        Some(name) => {
            // A registered provider: push the bundle through the dns-update
            // engine (conflict-safe where the provider can list; additive
            // fallback where it cannot — see `crate::dns_providers`).
            let Some(provider) = state.dns_providers.lookup(name) else {
                let known = state.dns_providers.names();
                let detail = if known.is_empty() {
                    "no DNS providers are registered — add a [[dns_providers]] entry to the config"
                        .to_string()
                } else {
                    format!("registered providers: {}", known.join(", "))
                };
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(ApiProblem::bad_request(&format!(
                    "unknown DNS provider '{name}' ({detail}); omit `provider` for the manual record set"
                ))));
                return;
            };
            let (bundle, mut warnings) = compute_bundle(&opts, dkim_key);
            let (outcomes, apply_warnings) = crate::dns_providers::apply_bundle(
                &*provider,
                &domain_id,
                &bundle,
                body.force,
                body.dry_run,
            )
            .await;
            warnings.extend(apply_warnings);
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(serde_json::json!({
                "domain": domain_id,
                "provider": name,
                "dry_run": body.dry_run,
                "applied": !body.dry_run,
                "records": outcomes,
                "warnings": warnings,
            }))));
        }
    }
}

/// `POST /domains/{domain_id}/migrate` — migrate an existing domain onto
/// zonemail's DNS: check readiness, copy the domain's current records into
/// zonemail's zone (conflict-safe, never deletes), and **always** return the
/// registrar cutover instructions plus every record still to apply by hand.
///
/// The NS delegation itself is a registrar operation zonemail does not
/// automate — `cutover.automatic` is always `false` and the instructions are
/// the normal, successful outcome. **Precondition:** the domain must be
/// provisioned first (`POST /domains`); see `docs/DNS_MIGRATION.md`.
#[endpoint(summary = "Migrate a domain's DNS to zonemail", responses((status_code = 200, description = "Migration report: checks, copied records, coverage and cutover instructions"), (status_code = 400, description = "Bad request"), (status_code = 404, description = "Domain not provisioned")))]
async fn migrate_domain(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let domain_id = normalize_dns_name(&req.param::<String>("domain_id").unwrap_or_default());
    if domain_id.is_empty() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request("domain id must not be empty")));
        return;
    }

    // An empty body is legal: probe the current zone and report.
    let raw: Vec<u8> = req.payload().await.map(|b| b.to_vec()).unwrap_or_default();
    let body: MigrateRequest =
        if raw.is_empty() || raw.iter().all(|b| b.is_ascii_whitespace()) {
            MigrateRequest::default()
        } else {
            match serde_json::from_slice::<MigrateRequest>(&raw) {
                Ok(b) => b,
                Err(e) => {
                    res.status_code(StatusCode::BAD_REQUEST);
                    res.render(Json(ApiProblem::validation_error(&format!(
                        "invalid request body: {e}"
                    ))));
                    return;
                }
            }
        };

    // Precondition: the domain must be provisioned (docs/DNS_MIGRATION.md §1).
    if Domain::get_by_id(&mut state.db, &domain_id).await.is_err() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found(&format!(
            "domain '{domain_id}' is not provisioned — create it with POST /domains before migrating (see docs/DNS_MIGRATION.md)"
        ))));
        return;
    }
    // Records need their zone to exist for the DNS listener to answer.
    if let Err(problem) = ensure_zone(&mut state.db, &domain_id).await {
        let status = StatusCode::from_u16(problem.status)
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        res.status_code(status);
        res.render(Json(problem));
        return;
    }

    match crate::migrate::run_migration(
        &mut state.db,
        &domain_id,
        &body,
        &state.migration_config,
        &*state.migration_source,
    )
    .await
    {
        Ok(report) => {
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(report)));
        }
        Err(e) => {
            tracing::error!("dns migration failed for {domain_id}: {e}");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(ApiProblem::server_error(
                "failed to run the migration",
            )));
        }
    }
}

/// `GET /dkim/{domain}/public-key` — the DNS TXT record carrying the public
/// half of a domain's DKIM key: exactly what receivers fetch to verify the
/// signatures zonemail puts on that domain's mail, and what an operator needs
/// when the zone lives at a third-party DNS provider. Public by design: it is
/// world-readable key material mirrored from DNS. 404 when the domain has no
/// configured key (or DKIM is disabled/unconfigured).
#[endpoint(summary = "DKIM public key", responses((status_code = 200, description = "The public-key TXT record"), (status_code = 404, description = "No DKIM key for this domain")))]
async fn dkim_public_key(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    let domain = req.param::<String>("domain").unwrap_or_default();
    match state.dkim.as_ref().and_then(|d| d.lookup(&domain)) {
        Some(key) => {
            let payload = serde_json::json!({
                "domain": key.domain,
                "selector": key.selector,
                "record": key.record_name(),
                "fqdn": format!("{}.{}", key.record_name(), key.domain),
                "record_type": "TXT",
                "value": key.txt_record(),
            });
            res.status_code(StatusCode::OK);
            res.render(Json(ApiResponse::ok(payload)));
        }
        None => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(ApiProblem::not_found(
                "no DKIM key configured for this domain",
            )));
        }
    }
}

/// RFC 8484 DNS-over-HTTPS: `GET /dns-query?dns=<base64>` or
/// `POST /dns-query` with an `application/dns-message` body. Disabled
/// (404) unless `[dns_tls] doh_enabled` was set at boot.
#[handler]
async fn dns_query(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed_mut::<AppState>().expect("AppState not found");
    if !state.doh_enabled {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(ApiProblem::not_found("dns-over-https is not enabled")));
        return;
    }
    let wire: Option<Vec<u8>> = if let Some(dns) = req.query::<String>("dns") {
        STANDARD.decode(dns.trim()).ok()
    } else {
        req.payload().await.ok().map(|b| b.to_vec())
    };
    let Some(wire) = wire.filter(|w| !w.is_empty()) else {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(ApiProblem::bad_request("missing or invalid `dns` query parameter / body")));
        return;
    };
    let peer = match req.remote_addr() {
        salvo::conn::SocketAddr::IPv4(v4) => std::net::SocketAddr::V4(*v4),
        salvo::conn::SocketAddr::IPv6(v6) => std::net::SocketAddr::V6(*v6),
        _ => "127.0.0.1:0".parse().unwrap(),
    };
    let state_arc = Arc::new((*state).clone());
    let responses = crate::dns::build_responses(
        &wire,
        &state_arc,
        crate::dns::Transport::Doh,
        peer,
        &crate::dns::DnsOptions::default(),
    )
    .await;
    let Some(resp) = responses.into_iter().next() else {
        res.status_code(StatusCode::BAD_REQUEST);
        return;
    };
    res.status_code(StatusCode::OK);
    res.headers_mut()
        .insert("content-type", "application/dns-message".parse().unwrap());
    let _ = res.write_body(resp);
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct HealthInfo {
      /// Service name.
    pub service: String,
      /// Semantic version of the running build.
    pub version: String,
      /// Probe outcome (e.g. `"healthy"`).
    pub status: String,
}

// ===========================================================================
// Services (optional SMTP / DNS listener control)
//
// The API and the outbound worker are always on and not controllable. Only the
// SMTP and DNS listeners are; they are owned by the injected `ServiceManager`
// (a second depot value, retrieved as `Arc<ServiceManager>` — not the by-value
// `AppState`). Start/stop are idempotent: a command that is already satisfied
// reports `changed: false` rather than erroring.
// ===========================================================================

/// Body for switching the optional servers between boot modes.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SetModeBody {
        /// `full` (default: API + email + DNS), `email` (API + inbound email),
        /// `dns` (API + DNS), or `off` (no controllable listeners). `smtp` is
        /// accepted as a legacy alias for `email`.
    pub mode: BootMode,
}

/// Pull the injected `ServiceManager` out of the depot, or fail the request with
/// a 500. The manager is a process-global `Arc` control plane, so a clone reaches
/// the same underlying state as `main`.
fn extract_manager(depot: &mut Depot, res: &mut Response) -> Option<Arc<ServiceManager>> {
    match depot.get_typed_mut::<Arc<ServiceManager>>() {
         Ok(mgr) => Some((*mgr).clone()),
         Err(_e) => {
             res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
             res.render(Json(ApiProblem::server_error(
                  "service manager not injected",
              )));
             None
            }
          }
        }

#[endpoint(
     summary = "List controllable services and their status",
     responses(
           (status_code = 200, description = "Service status", body = ApiResponse<Vec<ServiceReport>>),
           (status_code = 500, description = "Server error", body = ApiProblem)
        )
)]
async fn list_services(depot: &mut Depot, res: &mut Response) {
    let mgr = match extract_manager(depot, res) {
         Some(mgr) => mgr,
         None => return,
          };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(mgr.list())));
 }

#[endpoint(
     summary = "Start a controllable service (idempotent)",
     responses(
           (status_code = 200, description = "Service start result", body = ApiResponse<ServiceResult>),
           (status_code = 400, description = "Unknown service", body = ApiProblem),
           (status_code = 500, description = "Server error / bind failure", body = ApiProblem)
        )
)]
async fn start_service(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mgr = match extract_manager(depot, res) {
         Some(mgr) => mgr,
         None => return,
          };
    let service_name = req.param::<String>("service").unwrap_or_default();
    let svc = match Service::parse(&service_name) {
         Some(svc) => svc,
         None => {
             res.status_code(StatusCode::BAD_REQUEST);
             res.render(Json(ApiProblem::bad_request(
                  &format!("unknown service '{service_name}'; expected one of 'api', 'smtp', 'smtps', 'dns'"),
              )));
             return;
            }
          };
    match mgr.start(svc) {
         Ok(result) => {
             res.status_code(StatusCode::OK);
             res.render(Json(ApiResponse::ok(result)));
            }
         Err(e) => {
             res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
             res.render(Json(ApiProblem::server_error(&format!("failed to start {:?}: {e}", svc))));
            }
          }
 }

#[endpoint(
     summary = "Stop a controllable service (idempotent)",
     responses(
           (status_code = 200, description = "Service stop result", body = ApiResponse<ServiceResult>),
           (status_code = 400, description = "Unknown service", body = ApiProblem),
           (status_code = 500, description = "Server error", body = ApiProblem)
        )
)]
async fn stop_service(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mgr = match extract_manager(depot, res) {
         Some(mgr) => mgr,
         None => return,
          };
    let service_name = req.param::<String>("service").unwrap_or_default();
    let svc = match Service::parse(&service_name) {
         Some(svc) => svc,
         None => {
             res.status_code(StatusCode::BAD_REQUEST);
             res.render(Json(ApiProblem::bad_request(
                  &format!("unknown service '{service_name}'; expected one of 'api', 'smtp', 'smtps', 'dns'"),
              )));
             return;
            }
          };
    match mgr.stop(svc) {
         Ok(result) => {
             res.status_code(StatusCode::OK);
             res.render(Json(ApiResponse::ok(result)));
            }
         Err(e) => {
             res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
             res.render(Json(ApiProblem::server_error(&format!("failed to stop {:?}: {e}", svc))));
            }
          }
 }

#[endpoint(
     summary = "Switch the optional services to a named mode",
     request_body = SetModeBody,
     responses(
           (status_code = 200, description = "Resulting service statuses", body = ApiResponse<Vec<ServiceReport>>),
           (status_code = 400, description = "Bad request / unknown mode", body = ApiProblem),
           (status_code = 500, description = "Server error", body = ApiProblem)
        )
)]
async fn set_mode(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mgr = match extract_manager(depot, res) {
         Some(mgr) => mgr,
         None => return,
          };
    let body = match req.parse_json::<SetModeBody>().await {
         Ok(body) => body,
         Err(_e) => {
             res.status_code(StatusCode::BAD_REQUEST);
             res.render(Json(ApiProblem::bad_request(
                  "invalid mode; expected one of full|smtp|dns|api-only",
              )));
             return;
            }
          };
    res.status_code(StatusCode::OK);
    res.render(Json(ApiResponse::ok(mgr.apply_mode(body.mode))));
 }

// ===========================================================================
// Router assembly
// ===========================================================================

pub fn create_router() -> Router {
    Router::new()
        // Health
        .push(Router::with_path("health").get(health))
        .push(Router::with_path("metrics").get(metrics))
        // DKIM public-key lookup (public: world-readable key material).
        .push(Router::with_path("dkim/{domain}/public-key").get(dkim_public_key))
        // DNS-over-HTTPS (RFC 8484), gated on [dns_tls] doh_enabled
        .push(Router::with_path("dns-query").get(dns_query).post(dns_query))
        // Domain CRUD
        .push(
            Router::with_path("domains")
                .get(list_domains)
                .post(create_domain)
                .push(
                    Router::with_path("{domain_id}")
                        .get(get_domain)
                        .patch(patch_domain)
                        .delete(delete_domain)
                        .push(
                            Router::with_path("mail-records").post(provision_mail_records),
                        )
                        .push(
                            Router::with_path("migrate").post(migrate_domain),
                        ),
                ),
        )
        // Mailbox (email address) CRUD
        .push(
            Router::with_path("mailboxes")
                .get(list_mailboxes)
                .post(create_mailbox)
                .push(
                    Router::with_path("{mailbox_id}")
                        .get(get_mailbox)
                        .patch(patch_mailbox)
                        .delete(delete_mailbox)
                        // Messages of an email address (send or receive)
                        .push(
                            Router::with_path("messages")
                                .get(list_mailbox_messages)
                                .push(Router::with_path("inbox").get(list_mailbox_inbox))
                                .push(Router::with_path("sent").get(list_mailbox_sent)),
                        ),
                ),
        )
         // DNS record CRUD
         .push(
            Router::with_path("records")
                 .get(list_records)
                 .post(create_record)
                 .push(
                    Router::with_path("{record_id}")
                         .get(get_record)
                         .patch(patch_record)
                         .delete(delete_record),
                 ),
          )
         // Send email
         .push(Router::with_path("mail").post(send_email))
        // Service control (optional SMTP / DNS listeners). The API and the
        // outbound worker are not controllable and have no route here.
        .push(
             Router::with_path("services")
                   .get(list_services)
                   .push(Router::with_path("mode").post(set_mode))
                   .push(
             Router::with_path("{service}")
                          .push(Router::with_path("start").post(start_service))
                          .push(Router::with_path("stop").post(stop_service)),
                   ),
        )
        // Message CRUD (by id, resource-agnostic)
        .push(
            Router::with_path("messages").push(
                Router::with_path("{message_id}")
                    .get(get_message)
                    .delete(delete_message),
            ),
        )
}

/// The API router wrapped with a generated OpenAPI document and a Scalar UI.
///
/// Mirrors `janux::router::api_with_doc`: the same `api_router` is first merged
/// into an [`OpenApi`] spec, which is then (1) exposed as raw JSON at
/// `/doc/openapi.json`, (2) rendered as a browser UI by Scalar at
/// `/doc/scalar`, and (3) the underlying router is mounted for live requests.
/// See [`create_router`] for the endpoint inventory.
pub fn api_with_doc() -> Router {
    let api_router = create_router();
    let doc = OpenApi::new("Zonemail API", "1.0.0").merge_router(&api_router);

    Router::new()
        .push(doc.into_router("/doc/openapi.json"))
        .push(Scalar::new("/doc/openapi.json").into_router("/doc"))
        .push(api_router)
}


// ===========================================================================
// Tests
// ===========================================================================
//
// The HTTP handlers are exercised through salvo's in-process `TestClient`, which
// drives a real `Request` through the router and inspects the resulting
// `Response` without opening a socket. Every test gets its own isolated in-memory
// database via `AppState::connect_in_memory`, so suites are parallel-safe and
// self-contained (no fixtures, no on-disk state).
//
// Request bodies are built with `serde_json::json!` because the request DTOs
// (`NewDomain`, `NewMailbox`, `PatchMailbox`, `SendEmail`) are `Deserialize`-
// only (inbound bodies are never serialized on our side), while the response DTOs
// all derive `Deserialize`, letting tests deserialize `take_json` results.
#[cfg(test)]
mod tests {
    use super::*;
    use salvo::test::{ResponseExt, TestClient};

    use crate::app::AppState;
    use crate::services::Status;

      /// A fresh API service backed by its own in-memory database, with the
      /// `AppState` injected into the router's depot for every request. The state
      /// is injected *by value* (not `Arc<..>`): the handlers call
      /// `depot.get_typed_mut::<AppState>()`, and affix-state keys the depot by
      /// the exact `TypeId` of the injected value, so the two must agree.
    async fn api_service() -> salvo::Service {
        let state = AppState::connect_in_memory().await.expect("in-memory state");
        let router = create_router().hoop(salvo::affix_state::inject(state));
        salvo::Service::new(router)
      }

     // --- Uniform API envelope ----------------------------------------------

     #[test]
    fn api_problem_constructions_carry_status_and_detail() {
        let bad = ApiProblem::bad_request("nope");
        assert_eq!(bad.status, 400);
        assert_eq!(bad.r#type, "bad request");
        assert_eq!(bad.detail.as_deref(), Some("nope"));

        assert_eq!(ApiProblem::not_found("x").status, 404);
        assert_eq!(ApiProblem::unauthorized().status, 401);
        assert_eq!(ApiProblem::forbidden().status, 403);
        assert_eq!(ApiProblem::conflict("x").status, 409);
        assert_eq!(ApiProblem::server_error("x").status, 500);
        assert_eq!(ApiProblem::validation_error("x").status, 422);

          // `unauthorized`/`forbidden` carry no detail; the others do.
        assert!(ApiProblem::unauthorized().detail.is_none());
        assert!(ApiProblem::forbidden().detail.is_none());
        assert!(ApiProblem::conflict("x").detail.is_some());
      }

      #[test]
    fn api_response_ok_envelope() {
        let resp = ApiResponse::ok(42);
        assert!(resp.ok);
        assert_eq!(resp.data, 42);
      }

      #[test]
    fn page_from_all_slices_and_marks_more() {
        let items: Vec<i32> = (1..=5).collect();

          // Offset 1, limit 2 -> [2, 3]; end (3) < total (5) so `next_offset` set.
        let page = Page::from_all(items.clone(), 2, 1);
        assert_eq!(page.items, vec![2, 3]);
        assert_eq!(page.limit, 2);
        assert_eq!(page.offset, 1);
        assert_eq!(page.next_offset, Some(3));

          // A full page leaves no next offset.
        let page = Page::from_all(items.clone(), 10, 0);
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.next_offset, None);

          // An offset past the end yields an empty page, not a panic.
        let empty = Page::from_all(items, 10, 100);
        assert!(empty.items.is_empty());
      }

     // --- Health ------------------------------------------------------------

     #[tokio::test]
    async fn health_probe_and_missing_route() {
        let service = api_service().await;

          // The health probe returns 200.
        let res = TestClient::get("http://localhost/health").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

          // An unregistered path surfaces as 404 (no root handler is mounted on
          // this router), so the probe is not swallowed by a catch-all.
        let res = TestClient::get("http://localhost/nope").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
      }

     // --- Domain CRUD -------------------------------------------------------

     #[tokio::test]
    async fn domain_crud_roundtrip() {
        let service = api_service().await;

          // Create.
        let mut res = TestClient::post("http://localhost/domains")
             .json(&serde_json::json!({"id": "example.com"}))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let body: ApiResponse<DomainDTO> = res.take_json().await.expect("json body");
        assert!(body.ok);
        let created = body.data;
        assert_eq!(created.id, "example.com");
          // DB-stamped timestamps are present on the projected DTO.
        assert!(!created.created_at.is_empty());
        assert!(!created.updated_at.is_empty());

          // Get the created domain.
        let res = TestClient::get("http://localhost/domains/example.com").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

          // A missing domain 404s.
        let res = TestClient::get("http://localhost/domains/gone.example").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));

          // A duplicate create is idempotent: the identical create confirms the row.
        let res = TestClient::post("http://localhost/domains")
             .json(&serde_json::json!({"id": "example.com"}))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

          // Delete succeeds, then the domain is gone.
        let res = TestClient::delete("http://localhost/domains/example.com").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let res = TestClient::get("http://localhost/domains/example.com").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
          // Deleting an already-absent domain still 404s.
        let res = TestClient::delete("http://localhost/domains/example.com").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
      }

     // --- Mailbox CRUD ------------------------------------------------------

     #[tokio::test]
    async fn mailbox_crud_roundtrip_normalizes_case() {
        let service = api_service().await;

          // Create with mixed case; the stored id is normalized to lowercase.
        let mut res = TestClient::post("http://localhost/mailboxes")
             .json(&serde_json::json!({"id": "alice@example.com"}))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let body: ApiResponse<MailboxDTO> = res.take_json().await.expect("json body");
        assert!(body.ok);
        assert_eq!(body.data.id, "alice@example.com");

          // Fetch by the normalized (lowercase) address.
        let res = TestClient::get("http://localhost/mailboxes/alice@example.com").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

          // A duplicate address with identical config is idempotent (200).
        let res = TestClient::post("http://localhost/mailboxes")
             .json(&serde_json::json!({"id": "alice@example.com"}))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

          // Patch forward_to.
        let res = TestClient::patch("http://localhost/mailboxes/alice@example.com")
             .json(&serde_json::json!({"forward_to": "external@host.com"}))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

          // Delete, then it is gone.
        let res = TestClient::delete("http://localhost/mailboxes/alice@example.com")
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let res = TestClient::get("http://localhost/mailboxes/alice@example.com").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
      }

      #[tokio::test]
    async fn create_mailbox_rejects_address_without_domain() {
        let service = api_service().await;
        let res = TestClient::post("http://localhost/mailboxes")
             .json(&serde_json::json!({"id": "no-domain-part"}))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
      }

      // --- DNS record CRUD ---------------------------------------------------

      #[tokio::test]
  async fn record_crud_roundtrip() {
      let service = api_service().await;

          // A domain must exist first: create_record validates the referent.
      let res = TestClient::post("http://localhost/records")
               .json(&serde_json::json!({
                "domain_id": "example.com",
                "record_type": "MX",
                "value": "10 mail.example.com",
                "ttl": 300,
             }))
               .send(&service)
               .await;
      assert_eq!(
              res.status_code,
              Some(StatusCode::BAD_REQUEST),
           "record create must reject a not-yet-provisioned domain",
          );

      TestClient::post("http://localhost/domains")
               .json(&serde_json::json!({ "id": "example.com" }))
               .send(&service)
               .await;

          // Create: an omitted ttl falls back to the default; domain id is normalized.
      let mut res = TestClient::post("http://localhost/records")
               .json(&serde_json::json!({
                "domain_id": "Example.COM",
                "record_type": "MX",
                "value": "10 mail.example.com",
             }))
               .send(&service)
               .await;
      assert_eq!(res.status_code, Some(StatusCode::OK));
      let body: ApiResponse<RecordApiDTO> = res.take_json().await.expect("json body");
      assert!(body.ok);
      let created = body.data;
      assert_eq!(created.domain_id, "example.com", "domain id is normalized to lowercase");
      assert_eq!(created.record_type, "MX");
      assert_eq!(created.value, "10 mail.example.com");
      assert_eq!(created.ttl, DEFAULT_RECORD_TTL, "omitted ttl uses the default");
      assert!(!created.created_at.is_empty());
      assert!(!created.updated_at.is_empty());

          // Fetch by numeric id.
      let res =
           TestClient::get(&format!("http://localhost/records/{id}", id = created.id)).send(&service).await;
      assert_eq!(res.status_code, Some(StatusCode::OK));

          // List, filtered by both domain and type.
      let mut res = TestClient::get("http://localhost/records?domain_id=example.com&record_type=MX")
               .send(&service)
               .await;
      assert_eq!(res.status_code, Some(StatusCode::OK));
      let page: ApiResponse<Page<RecordApiDTO>> = res.take_json().await.expect("json body");
      assert_eq!(page.data.items.len(), 1);
      assert_eq!(page.data.items[0].id, created.id);

          // A bad record type name 400s.
      let res = TestClient::post("http://localhost/records")
               .json(&serde_json::json!({
                "domain_id": "example.com",
                "record_type": "NOTATYPE",
                "value": "x",
             }))
               .send(&service)
               .await;
      assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));

          // An empty value 400s.
      let res = TestClient::post("http://localhost/records")
               .json(&serde_json::json!({
                "domain_id": "example.com",
                "record_type": "TXT",
                "value": "    ",
             }))
               .send(&service)
               .await;
      assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));

          // A duplicate triple with an identical ttl is idempotent (200).
      let res = TestClient::post("http://localhost/records")
               .json(&serde_json::json!({
                "domain_id": "example.com",
                "record_type": "MX",
                "value": "10 mail.example.com",
             }))
               .send(&service)
               .await;
      assert_eq!(res.status_code, Some(StatusCode::OK));

          // Patch the value; the new triple must not collide with the self row.
      let mut res = TestClient::patch(&format!("http://localhost/records/{id}", id = created.id))
               .json(&serde_json::json!({ "value": "10 mx2.example.com" }))
               .send(&service)
               .await;
      assert_eq!(res.status_code, Some(StatusCode::OK));
      let body: ApiResponse<RecordApiDTO> = res.take_json().await.expect("json body");
      assert_eq!(body.data.value, "10 mx2.example.com");

          // Delete, then it is gone; a second delete 404s.
      let res = TestClient::delete(&format!("http://localhost/records/{id}", id = created.id))
               .send(&service)
               .await;
      assert_eq!(res.status_code, Some(StatusCode::OK));
      let res =
           TestClient::get(&format!("http://localhost/records/{id}", id = created.id)).send(&service).await;
      assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
      let res = TestClient::delete(&format!("http://localhost/records/{id}", id = created.id))
               .send(&service)
               .await;
      assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
       }

     // --- Send + messages ---------------------------------------------------

      // A helper that provisions a sender mailbox so the send endpoints reach the
      // code paths beyond the "sender must be provisioned" 409 gate.
    async fn provision_sender(service: &salvo::Service, sender: &str) {
        let res = TestClient::post("http://localhost/mailboxes")
             .json(&serde_json::json!({"id": sender}))
             .send(service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
      }

      #[tokio::test]
    async fn send_email_enqueues_one_job_per_recipient() {
        let service = api_service().await;
        provision_sender(&service, "sender@example.com").await;

          // One Outbound job per distinct recipient (to + cc).
        let mut res = TestClient::post("http://localhost/mail")
             .json(&serde_json::json!({
                   "from": "sender@example.com",
                   "to": ["bob@ext.com"],
                   "cc": ["carol@ext.com"],
                   "subject": "Hi there",
                   "body": "Hello world"
               }))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let result: ApiResponse<SendResult> = res.take_json().await.expect("json body");
        assert!(result.ok);
        let data = result.data;
        assert_eq!(data.outbound_ids.len(), 2, "one Outbound per recipient");

          // The shared Message row is addressable by its id.
        let mut res =
            TestClient::get(&format!("http://localhost/messages/{}", data.message_id)).send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let msg: ApiResponse<MessageDTO> = res.take_json().await.expect("json body");
        assert_eq!(msg.data.mail_from, "sender@example.com");
      }

      #[tokio::test]
    async fn send_email_requires_a_provisioned_sender() {
        let service = api_service().await;
        // `ghost@example.com` was never provisioned, so the send is rejected even
        // though the recipient is well-formed.
        let res = TestClient::post("http://localhost/mail")
             .json(&serde_json::json!({
                   "from": "ghost@example.com",
                   "to": ["bob@ext.com"],
                   "body": "x"
               }))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::CONFLICT));
      }

    #[tokio::test]
    async fn send_email_normalizes_sender_case() {
        let service = api_service().await;
        // Provision the mailbox in its normalized (lowercase) form...
        provision_sender(&service, "alice@example.com").await;
        // ...then send with a mixed-case `from`: it must match the provisioned
        // mailbox rather than 409-ing as "not provisioned". Regression guard for
        // the trim+lowercase normalization in `send_email`.
        let res = TestClient::post("http://localhost/mail")
            .json(&serde_json::json!({
                "from": "Alice@Example.COM",
                "to": ["bob@ext.com"],
                "body": "x"
            }))
            .send(&service)
            .await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::OK),
            "mixed-case sender matches the provisioned mailbox"
        );
    }

      #[tokio::test]
    async fn send_email_rejects_missing_recipients() {
        let service = api_service().await;
        let res = TestClient::post("http://localhost/mail")
             .json(&serde_json::json!({
                   "from": "sender@example.com",
                   "to": [],
                   "body": "x"
               }))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
      }

      #[tokio::test]
    async fn send_email_rejects_malformed_recipient() {
        let service = api_service().await;
          // Provision the sender so we reach recipient parsing, not the 409 gate.
        provision_sender(&service, "sender@example.com").await;
        let res = TestClient::post("http://localhost/mail")
             .json(&serde_json::json!({
                   "from": "sender@example.com",
                   "to": ["not-an-email"],
                   "body": "x"
               }))
             .send(&service)
             .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
      }

     // --- Pagination --------------------------------------------------------

     #[tokio::test]
    async fn pagination_limit_query_param_is_honored() {
        let service = api_service().await;
          // `?limit=5` is reflected in the returned page envelope.
        let mut res = TestClient::get("http://localhost/domains?limit=5").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let page: ApiResponse<Page<DomainDTO>> = res.take_json().await.expect("json page");
        assert_eq!(page.data.limit, 5);
      }

      #[tokio::test]
    async fn pagination_limit_is_capped_at_max() {
        let service = api_service().await;
        let mut res =
            TestClient::get(&format!("http://localhost/domains?limit={}", MAX_PAGE_LIMIT + 500))
                  .send(&service)
                  .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let page: ApiResponse<Page<DomainDTO>> = res.take_json().await.expect("json page");
        assert_eq!(page.data.limit, MAX_PAGE_LIMIT);
      }


       #[tokio::test]
    async fn message_lifecycle_get_and_delete_by_id() {
        let service = api_service().await;
        provision_sender(&service, "sender@example.com").await;

          // Send one message, capturing its stored id.
        let mut res = TestClient::post("http://localhost/mail")
              .json(&serde_json::json!({
                    "from": "sender@example.com",
                    "to": ["bob@ext.com"],
                    "subject": "Lifecycle",
                    "body": "hello"
                 }))
              .send(&service)
              .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let result: ApiResponse<SendResult> = res.take_json().await.expect("json body");
        let message_id = result.data.message_id;

          // Fetch the message by id.
        let res =
             TestClient::get(&format!("http://localhost/messages/{message_id}")).send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

          // An id that was never created 404s.
        let res =
             TestClient::get("http://localhost/messages/999999").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));

          // Delete it.
        let res =
             TestClient::delete(&format!("http://localhost/messages/{message_id}")).send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));

          // ...and now it is gone.
        let res =
             TestClient::get(&format!("http://localhost/messages/{message_id}")).send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::NOT_FOUND));
       }

    #[tokio::test]
    async fn get_message_returns_decodable_raw_body() {
        let service = api_service().await;
        provision_sender(&service, "sender@example.com").await;
        let mut res = TestClient::post("http://localhost/mail")
            .json(&serde_json::json!({
                "from": "sender@example.com",
                "to": ["bob@ext.com"],
                "subject": "Body test",
                "body": "unique-body-marker-12345"
            }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let result: ApiResponse<SendResult> = res.take_json().await.expect("json body");
        let message_id = result.data.message_id;

        // A single-message fetch must carry the full raw MIME (base64) so the
        // caller can retrieve the body — not just metadata.
        let mut res = TestClient::get(&format!("http://localhost/messages/{message_id}")).send(&service).await;
        let msg: ApiResponse<MessageDTO> = res.take_json().await.expect("json body");
        let raw_b64 = msg.data.raw_base64.expect("raw_base64 present on single-message fetch");
        let raw = String::from_utf8(STANDARD.decode(raw_b64).expect("valid base64")).expect("utf-8 MIME");
        assert!(raw.contains("unique-body-marker-12345"), "raw MIME contains the body");
        assert!(raw.contains("Body test"), "raw MIME contains the subject");
    }

    #[tokio::test]
    async fn send_email_records_bcc_metadata_without_leaking_it() {
        let service = api_service().await;
        provision_sender(&service, "sender@example.com").await;
        let mut res = TestClient::post("http://localhost/mail")
            .json(&serde_json::json!({
                "from": "sender@example.com",
                "to": ["bob@ext.com"],
                "bcc": ["hidden@ext.com"],
                "subject": "Bcc test",
                "body": "secret"
            }))
            .send(&service)
            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let result: ApiResponse<SendResult> = res.take_json().await.expect("json body");
        let message_id = result.data.message_id;

        let mut res = TestClient::get(&format!("http://localhost/messages/{message_id}")).send(&service).await;
        let msg: ApiResponse<MessageDTO> = res.take_json().await.expect("json body");
        // Bcc is recorded as metadata for the sender's own sent-mail view...
        assert_eq!(msg.data.bcc, vec!["hidden@ext.com".to_string()], "bcc recorded as metadata");
        // ...but the wire message must NOT contain the Bcc header or recipient
        // (lettre strips it so BCCs are never leaked to the other recipients).
        let raw_b64 = msg.data.raw_base64.expect("raw_base64 present");
        let raw = String::from_utf8(STANDARD.decode(raw_b64).expect("valid base64")).expect("utf-8 MIME");
        assert!(!raw.to_ascii_lowercase().contains("bcc:"), "Bcc header must not leak into the wire message");
        assert!(!raw.contains("hidden@ext.com"), "Bcc recipient must not leak into the wire message");
    }

         // --- Service control -------------------------------------------------
        /// like [`api_service`], but also injects a test `ServiceManager` that
        /// never binds a real port (`ServiceManager::for_test`), so the control
        /// routes can be exercised without opening :25/:53.
    async fn service_api_service() -> salvo::Service {
        use crate::services::ServiceManager;
        let mgr = ServiceManager::for_test();
        let state = AppState::connect_in_memory().await.expect("in-memory state");
        let router = (create_router())
                  .hoop(salvo::affix_state::inject(state))
                  .hoop(salvo::affix_state::inject(mgr));
        salvo::Service::new(router)
          }

         #[tokio::test]
    async fn service_list_defaults_to_idle() {
        let service = service_api_service().await;
        let mut res = TestClient::get("http://localhost/services").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let body: ApiResponse<Vec<ServiceReport>> = res.take_json().await.expect("json body");
        assert!(body.ok);
        assert_eq!(body.data.len(), 4);
        for r in &body.data {
            assert_eq!(r.status, Status::Idle);
            assert!(
                r.service == Service::Api
                     || r.service == Service::Dns
                     || r.service == Service::Smtp
                       || r.service == Service::Smtps
                 );
              }
            }

        #[tokio::test]
    async fn service_start_stop_is_idempotent() {
        let service = service_api_service().await;

              // Start is a real change the first time, a no-op the second.
        let mut res = TestClient::post("http://localhost/services/smtp/start").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let r: ApiResponse<ServiceResult> = res.take_json().await.expect("json body");
        assert!(r.data.changed);
        assert_eq!(r.data.status, Status::Running);

        let mut res = TestClient::post("http://localhost/services/smtp/start").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let r: ApiResponse<ServiceResult> = res.take_json().await.expect("json body");
        assert!(!r.data.changed);

              // The outbound delivery worker is *not* a controllable service, so a start
            // for it has no route and 400s (`api`/`smtp`/`dns` are 'api'/'smtp'/'dns' plus the config-gated 'smtps').
        let res = TestClient::post("http://localhost/services/outbound/start").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));

              // Stop is a real change once; a second stop is a no-op.
        let mut res = TestClient::post("http://localhost/services/smtp/stop").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let r: ApiResponse<ServiceResult> = res.take_json().await.expect("json body");
        assert!(r.data.changed);
        assert_eq!(r.data.status, Status::Idle);

        let mut res = TestClient::post("http://localhost/services/smtp/stop").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let r: ApiResponse<ServiceResult> = res.take_json().await.expect("json body");
        assert!(!r.data.changed);
            }

        #[tokio::test]
    async fn service_mode_switches_all_services() {
        let service = service_api_service().await;

              // Switch to DNS mode (API + DNS), leaving SMTP stopped.
        let mut res =
             TestClient::post("http://localhost/services/mode")
                            .json(&serde_json::json!({ "mode": "dns" }))
                            .send(&service)
                            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let body: ApiResponse<Vec<ServiceReport>> = res.take_json().await.expect("json body");
        let dns = body.data.iter().find(|r| r.service == Service::Dns).unwrap();
        let smtp = body.data.iter().find(|r| r.service == Service::Smtp).unwrap();
        assert_eq!(dns.status, Status::Running);
        assert_eq!(smtp.status, Status::Idle);

              // A full-mode switch brings all three up.
        let mut res =
             TestClient::post("http://localhost/services/mode")
                            .json(&serde_json::json!({ "mode": "full" }))
                            .send(&service)
                            .await;
        assert_eq!(res.status_code, Some(StatusCode::OK));
        let body: ApiResponse<Vec<ServiceReport>> = res.take_json().await.expect("json body");
        assert_eq!(body.data.len(), 4);
        let running: Vec<_> = body.data.iter().filter(|r| r.service != Service::Smtps).collect();
        assert!(running.iter().all(|r| r.status == Status::Running));
        assert_eq!(body.data.iter().find(|r| r.service == Service::Smtps).unwrap().status, Status::Idle);

              // An unknown mode 400s.
        let res =
             TestClient::post("http://localhost/services/mode")
                            .json(&serde_json::json!({ "mode": "banana" }))
                            .send(&service)
                            .await;
        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
            }
}
