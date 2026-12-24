//! Resource-scoped role policy — the built-in catalog.
//!
//! Zonemail is an authn/authz **verifier**, not an authz server: the upstream
//! auth server (e.g. Janux) mints the JWTs, and zonemail resolves the caller's
//! role names against a fixed, **built-in** catalog — there are no role or
//! grant definitions in configuration. Roles are *resource-scoped* and come in
//! a read/write split ([`BUILTIN_ROLES`]):
//!
//! | Role            | Grants                               |
//! |-----------------|--------------------------------------|
//! | `domain-read`   | `domains:read`                       |
//! | `domain-write`  | `domains:write`, `domains:delete`    |
//! | `mailbox-read`  | `mailboxes:read`                     |
//! | `mailbox-write` | `mailboxes:write`, `mailboxes:delete`|
//! | `record-read`   | `records:read`                       |
//! | `record-write`  | `records:write`, `records:delete`    |
//! | `mail-read`     | `messages:read`                      |
//! | `mail-write`    | `mail:write`, `messages:delete`      |
//! | `service-read`  | `services:read`                      |
//! | `service-write` | `services:write`                     |
//!
//! A JWT may carry **multiple roles** (in one claim array, or across several
//! `role_claims` fields); access is the union of every recognized role's
//! grants. CRUD on a resource is just the pair: `["mailbox-read",
//! "mailbox-write"]`. A send-only mailer is `["mail-write"]`; a read-only
//! auditor takes the `-read` roles it needs. Unknown role names grant nothing —
//! default-deny, and a token whose roles are all unknown is denied every
//! governed route.
//!
//! A "permission" is `resource:verb`, matching the shape the API routes take:
//!
//! | resource    | route(s)                                    |
//! |------------|---------------------------------------------|
//! | `domains`  | `/domains`, `/domains/{id}`                  |
//! | `mailboxes`| `/mailboxes`, `/mailboxes/{id}` (+messages) |
//! | `records`  | `/records`, `/records/{id}`                  |
//! | `mail`     | `/mail` (POST — send)                        |
//! | `services` | `/services`, `/services/**`                  |
//! | `messages` | `/messages/{id}`                             |
//! | `health`,`doc`,`metrics` | always public (see the default `public` list) |
//!
//! Note: the inbox/sent history views live under `/mailboxes/{id}/messages/...`,
//! so they resolve to the `mailboxes` resource (browsing them needs
//! `mailbox-read`); only the direct `/messages/{id}` endpoints resolve to
//! `messages` (`mail-read`/`mail-write`).

use std::collections::{HashMap, HashSet};

use salvo::http::Method;

/// A class of request, derived from its HTTP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verb {
    Read,
    Write,
    Delete,
}

impl Verb {
    /// The canonical grant-token name for this verb.
    pub fn name(self) -> &'static str {
        match self {
            Verb::Read => "read",
            Verb::Write => "write",
            Verb::Delete => "delete",
        }
    }

    /// Classify an HTTP method into a verb. `GET`/`HEAD`/`OPTIONS` are reads,
    /// `DELETE` is a delete; everything else (`POST`/`PUT`/`PATCH`, and any
    /// non-standard method) is a *write* so an unlisted method is never silently
    /// allowed as a read.
    pub fn from_method(method: &Method) -> Verb {
        match method.as_str() {
            "GET" | "HEAD" | "OPTIONS" => Verb::Read,
            "DELETE" => Verb::Delete,
            _ => Verb::Write,
        }
    }

    fn parse(token: &str) -> Option<Verb> {
        match token.trim().to_ascii_lowercase().as_str() {
            "read" | "get" | "r" => Some(Verb::Read),
            "write" | "post" | "put" | "patch" | "w" => Some(Verb::Write),
            "delete" | "del" | "d" => Some(Verb::Delete),
            _ => None,
        }
    }
}

/// A single permission granted to a role.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Grant {
    /// `"*"` — every resource and verb.
    All,
    /// `"res:*"` — any verb on a specific resource.
    AnyVerb(String),
    /// `"*:verb"` — any resource for a specific verb.
    AnyResource(Verb),
    /// `"res:verb"` — an exact resource and verb.
    Exact(String, Verb),
}

impl Grant {
    /// Parse one grant token (e.g. `"domains:read"`). Returns `None` for an
    /// unrecognized verb component; unknown tokens are ignored (fail-closed),
    /// never silently broadened.
    fn parse(token: &str) -> Option<Grant> {
        let raw = token.trim();
        if raw == "*" || raw == "*:*" || raw.to_ascii_lowercase() == "all" {
            return Some(Grant::All);
        }

        let (lhs, rhs) = match raw.split_once(':') {
            Some((l, r)) => (l.trim(), r.trim()),
            // No colon: treat as a bare resource granting every verb on it.
            None => return Some(Grant::AnyVerb(raw.to_string())),
        };

        // Wildcard on the *verb* side: `res:*` (or `res:` / `res`).
        if rhs == "*" || rhs.is_empty() {
            return Some(if lhs == "*" {
                Grant::All
            } else {
                Grant::AnyVerb(lhs.to_ascii_lowercase())
            });
        }
        // Wildcard on the *resource* side: `*:verb`.
        if lhs == "*" {
            return Verb::parse(rhs).map(Grant::AnyResource);
        }
        // Exact `res:verb`.
        Verb::parse(rhs).map(|v| Grant::Exact(lhs.to_ascii_lowercase(), v))
    }

    /// Does this grant cover `(resource, verb)`?
    fn matches(&self, resource: &str, verb: Verb) -> bool {
        match self {
            Grant::All => true,
            Grant::AnyVerb(r) => r == resource,
            Grant::AnyResource(v) => *v == verb,
            Grant::Exact(r, v) => r == resource && *v == verb,
        }
    }
}

/// The built-in role catalog — the entire authorization model.
///
/// Resource-scoped roles with a read/write split: `<resource>-read` covers
/// GET/HEAD/OPTIONS on that resource, `<resource>-write` covers every mutating
/// verb (write + delete). Coarse access is composition, not hierarchy: a token
/// carrying both roles of a pair has full CRUD on that resource (a JWT may
/// carry multiple roles; grants union). There is deliberately no `admin`
/// role — a full-power token holds the roles it needs, and every name is
/// mintable by the upstream auth server.
pub const BUILTIN_ROLES: &[(&str, &[&str])] = &[
    ("domain-read", &["domains:read"]),
    ("domain-write", &["domains:write", "domains:delete"]),
    ("mailbox-read", &["mailboxes:read"]),
    ("mailbox-write", &["mailboxes:write", "mailboxes:delete"]),
    ("record-read", &["records:read"]),
    ("record-write", &["records:write", "records:delete"]),
    // `mail-read`/`mail-write` are the user-facing "mail" noun: browsing and
    // deleting message history, and sending (`POST /mail`).
    ("mail-read", &["messages:read"]),
    ("mail-write", &["mail:write", "messages:delete"]),
    ("service-read", &["services:read"]),
    ("service-write", &["services:write", "services:delete"]),
];

/// The request-side coordinates a route resolves to for an authz check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTarget {
    pub resource: String,
    pub verb: Verb,
}

/// Map a request path to the governed resource it belongs to, or `None` if the
/// path is outside the API resource surface (an unregistered path, a `/` root,
/// etc.). Only the first path segment matters.
pub fn resource_for_path(path: &str) -> Option<String> {
    let seg = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default();
    if seg.is_empty() {
        return None;
    }
    Some(seg.to_ascii_lowercase())
}

/// Map a request (path + method) to its `(resource, verb)` target. `None` means
/// the path is not a governed API resource.
pub fn route_target(path: &str, method: &Method) -> Option<RouteTarget> {
    let resource = resource_for_path(path)?;
    Some(RouteTarget { resource, verb: Verb::from_method(method) })
}

/// The compiled role → permission table, plus the set of resources that stay
/// open (public) regardless of role.
#[derive(Debug, Clone, Default)]
pub struct AuthPolicy {
    /// Grant sets per built-in role name (lowercased).
    role_grants: HashMap<String, HashSet<Grant>>,
    /// Resources that bypass authorization.
    public: HashSet<String>,
}

impl AuthPolicy {
    /// Compile the [`BUILTIN_ROLES`] catalog plus the public-resource list.
    pub fn build(public: &[String]) -> AuthPolicy {
        let mut role_grants: HashMap<String, HashSet<Grant>> = HashMap::new();
        for (name, grants) in BUILTIN_ROLES {
            let set = grants.iter().filter_map(|g| Grant::parse(g)).collect();
            role_grants.insert(name.to_ascii_lowercase(), set);
        }
        AuthPolicy {
            role_grants,
            public: public.iter().map(|s| s.to_ascii_lowercase()).collect(),
        }
    }

    /// Is this resource public (bypasses the role check)?
    pub fn is_public(&self, resource: &str) -> bool {
        self.public.contains(&resource.to_ascii_lowercase())
    }

    /// Is `(resource, verb)` permitted for any of the caller's roles? A JWT may
    /// carry several roles (possibly from several claims); the union of their
    /// grants decides. Unknown roles contribute nothing (default-deny).
    pub fn allows(&self, roles: &[String], target: &RouteTarget) -> bool {
        // Public resources need no role.
        let resource = target.resource.to_ascii_lowercase();
        if self.public.contains(&resource) {
            return true;
        }
        for role in roles {
            let key = role.to_ascii_lowercase();
            if let Some(grants) = self.role_grants.get(&key) {
                if grants.iter().any(|g| g.matches(&resource, target.verb)) {
                    return true;
                }
            }
        }
        false
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn target(resource: &str, verb: Verb) -> RouteTarget {
        RouteTarget { resource: resource.to_string(), verb }
    }

    fn roles(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn policy() -> AuthPolicy {
        AuthPolicy::build(&["health".to_string(), "doc".to_string()])
    }

    #[test]
    fn no_roles_is_deny_default() {
        let p = policy();
        assert!(!p.allows(&[], &target("domains", Verb::Read)));
        assert!(!p.allows(&[], &target("mailboxes", Verb::Write)));
        // Unknown role names grant nothing — including names from the old
        // config-defined model ("admin", tier roles) and made-up ones.
        assert!(!p.allows(&roles(&["admin", "operator", "nobody"]), &target("domains", Verb::Read)));
    }

    #[test]
    fn read_roles_allow_reads_only_on_their_resource() {
        let p = policy();
        for (role, resource) in [
            ("domain-read", "domains"),
            ("mailbox-read", "mailboxes"),
            ("record-read", "records"),
            ("service-read", "services"),
        ] {
            assert!(p.allows(&roles(&[role]), &target(resource, Verb::Read)), "{role}: read");
            assert!(!p.allows(&roles(&[role]), &target(resource, Verb::Write)), "{role}: write");
            assert!(!p.allows(&roles(&[role]), &target(resource, Verb::Delete)), "{role}: delete");
            // Scoped to its own resource: another resource's read stays denied.
            let other = if resource == "domains" { "records" } else { "domains" };
            assert!(!p.allows(&roles(&[role]), &target(other, Verb::Read)), "{role}: scoping");
        }
        // `mail-read` is the messages resource (direct /messages/{id} reads).
        assert!(p.allows(&roles(&["mail-read"]), &target("messages", Verb::Read)));
        assert!(!p.allows(&roles(&["mail-read"]), &target("messages", Verb::Delete)));
        assert!(!p.allows(&roles(&["mail-read"]), &target("mail", Verb::Write)));
    }

    #[test]
    fn write_roles_cover_write_and_delete_but_not_read() {
        let p = policy();
        for (role, resource) in [
            ("domain-write", "domains"),
            ("mailbox-write", "mailboxes"),
            ("record-write", "records"),
            ("service-write", "services"),
        ] {
            assert!(p.allows(&roles(&[role]), &target(resource, Verb::Write)), "{role}: write");
            assert!(p.allows(&roles(&[role]), &target(resource, Verb::Delete)), "{role}: delete");
            assert!(!p.allows(&roles(&[role]), &target(resource, Verb::Read)), "{role}: not a read role");
        }
        // `mail-write` = send + delete messages (the "CRUD mail" noun).
        assert!(p.allows(&roles(&["mail-write"]), &target("mail", Verb::Write)));
        assert!(p.allows(&roles(&["mail-write"]), &target("messages", Verb::Delete)));
        assert!(!p.allows(&roles(&["mail-write"]), &target("messages", Verb::Read)));
    }

    #[test]
    fn crud_is_the_read_write_pair() {
        let p = policy();
        // A mailbox manager: the pair composes full CRUD, and nothing else.
        let manager = roles(&["mailbox-read", "mailbox-write"]);
        assert!(p.allows(&manager, &target("mailboxes", Verb::Read)));
        assert!(p.allows(&manager, &target("mailboxes", Verb::Write)));
        assert!(p.allows(&manager, &target("mailboxes", Verb::Delete)));
        assert!(!p.allows(&manager, &target("domains", Verb::Read)));
        assert!(!p.allows(&manager, &target("mail", Verb::Write)));
    }

    #[test]
    fn multiple_roles_union() {
        let p = policy();
        // The janux-mailer shape: send-only.
        assert!(p.allows(&roles(&["mail-write"]), &target("mail", Verb::Write)));
        assert!(!p.allows(&roles(&["mail-write"]), &target("domains", Verb::Read)));
        // A composed principal: domains read + mailboxes CRUD.
        let combo = roles(&["domain-read", "mailbox-read", "mailbox-write"]);
        assert!(p.allows(&combo, &target("domains", Verb::Read)));
        assert!(!p.allows(&combo, &target("domains", Verb::Write)));
        assert!(p.allows(&combo, &target("mailboxes", Verb::Delete)));
        // Unknown roles mixed in are ignored; known ones still count.
        assert!(p.allows(&roles(&["banana", "service-read"]), &target("services", Verb::Read)));
        // ...but a token whose roles are ALL unknown is denied.
        assert!(!p.allows(&roles(&["banana", "admin"]), &target("services", Verb::Read)));
    }

    #[test]
    fn public_resources_bypass_roles() {
        let p = policy();
        assert!(p.allows(&[], &target("health", Verb::Read)));
        assert!(p.allows(&[], &target("doc", Verb::Read)));
        assert!(!p.allows(&[], &target("domains", Verb::Read)));
    }

    #[test]
    fn role_matching_is_case_insensitive() {
        let p = policy();
        assert!(p.allows(&roles(&["Mailbox-Read"]), &target("mailboxes", Verb::Read)));
        assert!(p.allows(&roles(&["MAILBOX-READ"]), &target("MAILBOXES", Verb::Read)));
    }

    #[test]
    fn builtin_catalog_names_are_unique_and_lowercase() {
        let mut names: Vec<&str> = BUILTIN_ROLES.iter().map(|(n, _)| *n).collect();
        names.sort();
        let count = names.len();
        names.dedup();
        assert_eq!(names.len(), count, "duplicate role name in catalog");
        for n in names {
            assert_eq!(n, n.to_ascii_lowercase(), "role name must be lowercase: {n}");
        }
    }

    #[test]
    fn grant_parsing_is_exact_and_fail_closed() {
        let read = Grant::parse("domains:read").unwrap();
        assert!(read.matches("domains", Verb::Read));
        assert!(!read.matches("domains", Verb::Write));
        // Unrecognized verbs are dropped, never broadened.
        assert!(Grant::parse("domains:banana").is_none());
        // Wildcards still parse (the built-ins don't use them; the grammar
        // supports them for future catalogs).
        assert!(Grant::parse("*").unwrap().matches("anything", Verb::Delete));
        assert!(Grant::parse("domains:*").unwrap().matches("domains", Verb::Write));
        assert!(Grant::parse("*:read").unwrap().matches("services", Verb::Read));
    }

    #[test]
    fn method_to_verb_classification() {
        assert_eq!(Verb::from_method(&Method::GET), Verb::Read);
        assert_eq!(Verb::from_method(&Method::HEAD), Verb::Read);
        assert_eq!(Verb::from_method(&Method::OPTIONS), Verb::Read);
        assert_eq!(Verb::from_method(&Method::POST), Verb::Write);
        assert_eq!(Verb::from_method(&Method::PATCH), Verb::Write);
        assert_eq!(Verb::from_method(&Method::PUT), Verb::Write);
        assert_eq!(Verb::from_method(&Method::DELETE), Verb::Delete);
    }

    #[test]
    fn resource_for_path_and_target() {
        assert_eq!(resource_for_path("/domains/abc"), Some("domains".to_string()));
        assert_eq!(resource_for_path("/services/smtp/start"), Some("services".to_string()));
        assert_eq!(resource_for_path("/messages/9"), Some("messages".to_string()));
        assert_eq!(resource_for_path("/"), None);
        assert_eq!(resource_for_path(""), None);
        assert_eq!(route_target("/domains/abc", &Method::GET), Some(target("domains", Verb::Read)));
        assert_eq!(route_target("/domains", &Method::POST), Some(target("domains", Verb::Write)));
    }
}