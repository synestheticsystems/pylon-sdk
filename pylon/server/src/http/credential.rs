//! Who sends a request to the API: a person, by the session token the server minted for them, or
//! a caller, by an API key's secret, each presented as `Authorization: Bearer <credential>`.

use std::sync::Arc;

use ankurah::{Context, EntityId};
use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use koinon_pylon_model::registry::ScopeMember;
use koinon_pylon_protocol::rest::ApiErrorCode;

use super::{failure::ApiFailure, Api};
use crate::{
    records::StoreError,
    registry::{
        keys::{self, Key, SECRET_PREFIX},
        scopes,
    },
};

/// What a credential acts for once the registry serves koinon/pylon/2: the one application whose
/// key the registry signs the credential's jobs with, and the placements it acts through. The
/// registry carries it through every request: it finds the grant of a device's station for that
/// application, by the station's key and the application together, before it checks the grant's
/// placement against these; it looks a job's id up among that application's jobs in the placement;
/// and it lists only the stations whose grants are that application's. So two applications' callers
/// placed in one scope never reach each other's stations, jobs or job ids.
pub(crate) struct Acting {
    /// The registry's record of the application.
    pub application: EntityId,
    pub placements: Vec<ScopeMember>,
}

/// The credential a request presents, accepted.
pub(crate) enum Credential {
    /// A person, by their principal.
    Person(EntityId),
    /// A caller, by its API key.
    Key(Key),
}

impl Credential {
    /// The placements the credential acts through: a person's memberships, or a key's own.
    pub async fn placements(&self, context: &Context) -> Result<Vec<ScopeMember>, StoreError> {
        match self {
            Credential::Person(person) => scopes::memberships(context, *person).await,
            Credential::Key(key) => Ok(vec![key.placement.clone()]),
        }
    }

    /// What the credential acts for under koinon/pylon/2: a key, for the application its
    /// `ForApplication` names, which the registry writes as it issues the key; a person, for the
    /// application this registry hosts, through their
    /// memberships. On a registry that hosts one application every credential acts for that one,
    /// and the registry binds each key, grant and job written with no application to it before it
    /// hosts a second ([`crate::registry::hosting::bind_to_first_application`]), so that no
    /// credential's application is ever in doubt.
    pub async fn acting(&self, context: &Context, application: EntityId) -> Result<Acting, StoreError> {
        if let Credential::Key(key) = self {
            let associated = context.get::<koinon_commons::authority::ForApplicationView>(key.id).await?;
            if associated.application()?.id() != application {
                return Err(StoreError::Invariant("credential belongs to another application".into()));
            }
        }
        Ok(Acting { application, placements: self.placements(context).await? })
    }

    /// The person who sends a request that only a person may send.
    pub fn person(&self) -> Result<EntityId, ApiFailure> {
        match self {
            Credential::Person(person) => Ok(*person),
            Credential::Key(_) => Err(ApiFailure::new(ApiErrorCode::NotAuthorized, "Only a person may do this, not an API key.")),
        }
    }
}

impl FromRequestParts<Arc<Api>> for Credential {
    type Rejection = ApiFailure;

    async fn from_request_parts(parts: &mut Parts, api: &Arc<Api>) -> Result<Self, ApiFailure> {
        let mut headers = parts.headers.get_all(AUTHORIZATION).iter();
        let Some(header) = headers.next() else {
            return Err(ApiFailure::new(
                ApiErrorCode::NoCredential,
                "This request needs a credential: Authorization: Bearer, then a session token or an API key.",
            ));
        };
        let refused = |why: &str| ApiFailure::new(ApiErrorCode::CredentialRefused, why);
        if headers.next().is_some() {
            return Err(refused("The request presents more than one credential."));
        }
        let credential =
            header.to_str().ok().and_then(bearer).ok_or_else(|| refused("The Authorization header is not Bearer, then a credential."))?;
        if credential.starts_with(SECRET_PREFIX) {
            let key = keys::presented(&api.context, credential).await.map_err(ApiFailure::internal)?;
            return key
                .map(Credential::Key)
                .ok_or_else(|| refused("The server does not accept this API key: it is not one it issued, or it is revoked."));
        }
        api.sign_in
            .session_principal(credential)
            .map(Credential::Person)
            .map_err(|_| refused("The server does not accept this session: it did not mint it, or it has expired. Sign in again."))
    }
}

/// The credential of an `Authorization` header's value, which is exactly `Bearer`, one space,
/// then the credential. The scheme's name is matched without regard to case, as HTTP defines it.
fn bearer(value: &str) -> Option<&str> {
    let (scheme, credential) = value.split_at_checked("Bearer ".len())?;
    (scheme.eq_ignore_ascii_case("Bearer ") && !credential.is_empty()).then_some(credential)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bearer_credential_is_what_follows_the_scheme_and_one_space() {
        assert_eq!(bearer("Bearer abc"), Some("abc"));
        assert_eq!(bearer("bearer abc"), Some("abc"));
        for refused in ["Bearer ", "Basic abc", "abc", "Bearerabc", ""] {
            assert_eq!(bearer(refused), None, "{refused:?}");
        }
    }
}
