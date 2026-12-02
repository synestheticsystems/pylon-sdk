//! The principal a person acts as on this server: found by the binding of their account at the
//! identity provider, or recorded at their first sign-in. A person is keyed as the Ankurah
//! Commons' identity namespace keys one: an `IdentityBinding` whose subject names the account,
//! pointing at the `Principal` that acts.

use ankurah::{property::Ref, Context, EntityId, View};
use ankurah_commons::identity::{IdentityBinding, IdentityBindingView, Principal, PrincipalKind};
use tokio::sync::Mutex;

use super::id_token::Verified;
use crate::records::{is_closed, query, StoreError};

/// Finds and records the people who sign in to the server.
pub(crate) struct People {
    context: Context,
    /// Held from looking a person up until their principal is recorded, so that two first
    /// sign-ins of one person at once record one principal.
    recording: Mutex<()>,
}

impl People {
    pub fn new(context: Context) -> Self {
        People { context, recording: Mutex::new(()) }
    }

    /// The principal of the person `verified` names at the provider `issuer`, recorded now if
    /// they have not signed in to this server before.
    pub async fn principal(&self, issuer: &str, verified: &Verified) -> Result<EntityId, StoreError> {
        let subject = account(issuer, &verified.subject);
        let _recording = self.recording.lock().await;
        let bindings: Vec<IdentityBindingView> = self.context.fetch(query("subject = ?", [subject.as_str().into()])?).await?;
        for binding in bindings {
            if !is_closed(binding.entity())? {
                return Ok(binding.principal()?.id());
            }
        }
        let principal = Principal {
            kind: PrincipalKind::Human,
            // The provider's names for them as the token gave them, and nothing made up where
            // it gave none.
            handle: verified.email.clone().unwrap_or_default(),
            display_name: verified.name.clone().or_else(|| verified.email.clone()).unwrap_or_default(),
        };
        let transaction = self.context.begin();
        let id = transaction.create(&principal).await?.id();
        transaction.create(&IdentityBinding { principal: Ref::new(id), subject }).await?;
        transaction.commit().await?;
        Ok(id)
    }
}

/// The subject of the binding of the account `subject` at the provider `issuer`: the issuer,
/// then `#`, then the account, so that two providers' accounts never meet, as the Commons'
/// `service:account` keeps two services' apart.
fn account(issuer: &str, subject: &str) -> String {
    format!("{issuer}#{subject}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ankurah_commons::identity::PrincipalView;

    fn verified(subject: &str) -> Verified {
        Verified { subject: subject.into(), name: Some("Ada Lovelace".into()), email: Some("ada@example.com".into()) }
    }

    #[tokio::test]
    async fn a_person_is_recorded_at_their_first_sign_in_and_found_at_the_next() {
        let (_node, context) = crate::node::tests::opened().await;
        let people = People::new(context.clone());

        let first = people.principal("https://id.example", &verified("person-1")).await.unwrap();
        let again = people.principal("https://id.example", &verified("person-1")).await.unwrap();

        assert_eq!(first, again);
        let principal: PrincipalView = context.get(first).await.unwrap();
        assert_eq!((principal.display_name().unwrap(), principal.handle().unwrap()), ("Ada Lovelace".into(), "ada@example.com".into()));
    }

    #[tokio::test]
    async fn the_same_account_at_another_provider_is_another_person() {
        let (_node, context) = crate::node::tests::opened().await;
        let people = People::new(context);

        let here = people.principal("https://id.example", &verified("person-1")).await.unwrap();
        let elsewhere = people.principal("https://id.elsewhere.example", &verified("person-1")).await.unwrap();
        let other = people.principal("https://id.example", &verified("person-2")).await.unwrap();

        assert_ne!(here, elsewhere);
        assert_ne!(here, other);
    }
}
