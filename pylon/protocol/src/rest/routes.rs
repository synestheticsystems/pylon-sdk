//! Where each route of a registry's HTTP surface lives, so that the server, the web
//! app and callers name the same paths. A path is written as axum writes a route, each
//! `{name}` a segment the asker fills with an id; the functions below fill them. An id is the
//! base64 text Ankurah writes an entity's id in, whose characters a path segment takes as
//! they are.
//!
//! Each route says what it takes and how it answers. "A person" is a bearer of a session
//! token, and "a caller" a bearer of an API key; a route that takes either says "anyone
//! signed in". A credential travels as `Authorization: Bearer <token or key>`.

/// `GET`, with no credential: the server's [`super::WellKnown`] document.
pub const WELL_KNOWN_PATH: &str = "/.well-known/koinon-pylon";

/// `POST` a [`super::SessionRequest`], with no credential: answered with a [`super::Session`].
pub const SESSION_PATH: &str = "/api/session";

/// `GET`, by anyone signed in: answered with the [`super::ScopeListing`] of what the
/// credential reaches. `POST` a [`super::NewScope`], by a person: makes a scope, with the
/// person as its member as a whole, answered with its [`super::ListedScope`].
pub const SCOPES_PATH: &str = "/api/scopes";

/// `POST` a [`super::NewScope`], by a person who is a member of the scope as a whole: makes
/// a sub-scope of it, answered with its [`super::ListedSubScope`].
pub const SUB_SCOPES_PATH: &str = "/api/scopes/{scope}/sub-scopes";

/// `GET`, by a person who is a member of the scope: answered with the [`super::KeyListing`]
/// of its keys. `POST` a [`super::NewKey`], by a person: issues a key for the scope, answered
/// with the [`super::IssuedKey`].
pub const KEYS_PATH: &str = "/api/scopes/{scope}/keys";

/// `DELETE`, by a person who reaches the key's placement: revokes the key, answered with
/// [`crate::Acknowledged`], also when it was revoked already.
pub const KEY_PATH: &str = "/api/keys/{key}";

/// `POST` a [`super::PrintRequest`], by anyone signed in: answered with the job's
/// [`crate::JobReport`]. A person's test print from the web app is such a print.
pub const PRINT_PATH: &str = "/api/print";

/// `POST` a [`super::WeighRequest`], by anyone signed in: answered with the scale's
/// [`crate::Weight`].
pub const WEIGH_PATH: &str = "/api/weigh";

/// `GET` with a websocket upgrade: where the server's durable Ankurah node takes the websocket
/// of another node, such as the web app, an ephemeral node of the server's. Ankurah's
/// websocket client adds this path to the address it is given, so Ankurah sets it. The
/// connection itself carries no credential: each request the web app's node sends through it
/// carries the person's session token, which the server's policy checks.
pub const WEBSOCKET_PATH: &str = "/ws";

/// `GET`, with no credential: answered with status 200 and no body while the server serves,
/// so that the load balancer in front of it sends it requests only then.
pub const HEALTH_PATH: &str = "/health";

/// [`SUB_SCOPES_PATH`] for the scope with the id `scope`.
pub fn sub_scopes_path(scope: &str) -> String {
    format!("/api/scopes/{scope}/sub-scopes")
}

/// [`KEYS_PATH`] for the scope with the id `scope`.
pub fn keys_path(scope: &str) -> String {
    format!("/api/scopes/{scope}/keys")
}

/// [`KEY_PATH`] for the key with the id `key`.
pub fn key_path(key: &str) -> String {
    format!("/api/keys/{key}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // A function that fills another path than its route's would send the asker elsewhere.
    #[test]
    fn each_function_fills_its_routes_path() {
        assert_eq!(sub_scopes_path("{scope}"), SUB_SCOPES_PATH);
        assert_eq!(keys_path("{scope}"), KEYS_PATH);
        assert_eq!(key_path("{key}"), KEY_PATH);
        assert_eq!(keys_path("c2NvcGUtYWNtZQ"), "/api/scopes/c2NvcGUtYWNtZQ/keys");
    }

    #[test]
    fn every_route_has_a_path_of_its_own() {
        let paths = [
            WELL_KNOWN_PATH,
            SESSION_PATH,
            SCOPES_PATH,
            SUB_SCOPES_PATH,
            KEYS_PATH,
            KEY_PATH,
            PRINT_PATH,
            WEIGH_PATH,
            WEBSOCKET_PATH,
            HEALTH_PATH,
        ];
        for (index, path) in paths.iter().enumerate() {
            assert!(path.starts_with('/'), "{path}");
            assert!(!paths[..index].contains(path), "{path} is named twice");
        }
    }
}
