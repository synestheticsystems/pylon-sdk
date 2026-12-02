use super::SignedStatement;
use crate::connection::envelope::malformed;
use crate::{authority::ApplicationKey, EnvelopeRefused, Name};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::{
    envelope::{Envelope, Identity, Signature},
    identity::{KeyOwnership, Principal, PrincipalKind},
};
use iroh_base::SecretKey;
use koinon_commons::authority::{HostName, Hosting};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedApplication {
    pub application: EntityId,
    pub name: Name,
    pub key: ApplicationKey,
    pub address: String,
}
impl HostedApplication {
    pub const MAX_NAME_CHARS: usize = 40;
    pub fn endorse(&self, registry: EntityId, key: &SecretKey) -> Result<SignedStatement, EnvelopeRefused> {
        if key.public() != *self.key.public_key() {
            return Err(malformed("endorsement key differs from declared ownership"));
        }
        self.check_name().map_err(malformed)?;
        let signer = Identity::Ed25519(*key.public().as_bytes());
        let mut envelope = Envelope::of(
            self.application,
            (
                Principal { kind: PrincipalKind::Application, handle: self.address.clone(), display_name: self.name.as_str().into() },
                KeyOwnership { key: ankurah_commons::property::Identity::Ed25519(*key.public().as_bytes()) },
                Hosting {
                    registry: Ref::new(registry),
                    name: koinon_commons::name::Name::new(self.name.as_str()).map_err(malformed)?,
                    address: HostName::from_typed(&self.address).map_err(malformed)?,
                },
            ),
        )
        .map_err(malformed)?;
        envelope.add_signature(&signer, &Signature::Ed25519(key.sign(&envelope.signed_bytes(&signer)).to_bytes())).map_err(malformed)?;
        Ok(SignedStatement::of(&envelope))
    }
    /// Discovery is a signed offer for the person's approval, not a grant or an imported ownership event.
    pub fn check(endorsement: &SignedStatement, registry: EntityId) -> Result<Self, Unendorsed> {
        let envelope = endorsement.envelope()?;
        let application = envelope.entity_id().ok_or_else(|| malformed("hosting lacks application entity id"))?;
        let (principal, ownership, hosting) = envelope.get::<(Principal, KeyOwnership, Hosting)>().map_err(EnvelopeRefused::from)?;
        let ankurah_commons::property::Identity::Ed25519(bytes) = ownership.key;
        if !envelope.is_signed_by(&Identity::Ed25519(bytes)) {
            return Err(Unendorsed::BadSignature);
        }
        if hosting.registry.id() != registry {
            return Err(Unendorsed::OtherRegistry);
        }
        if principal.kind != PrincipalKind::Application || principal.display_name != hosting.name.as_str() {
            return Err(malformed("hosting conflicts with application principal").into());
        }
        let answer = Self {
            application,
            name: Name::new(hosting.name.as_str()).map_err(malformed)?,
            key: ApplicationKey::new(iroh_base::PublicKey::from_bytes(&bytes).map_err(malformed)?),
            address: hosting.address.as_str().into(),
        };
        answer.check_name().map_err(|error| Unendorsed::Unreadable(malformed(error)))?;
        Ok(answer)
    }
    pub fn check_name(&self) -> Result<(), UnfitName> {
        use unicode_general_category::{get_general_category, GeneralCategory as C};
        let text = self.name.as_str();
        let chars = text.chars().count();
        if chars > Self::MAX_NAME_CHARS {
            return Err(UnfitName::TooLong { chars });
        }
        for c in text.chars() {
            if matches!(get_general_category(c), C::Control | C::Format | C::LineSeparator | C::ParagraphSeparator)
                || matches!(c, '?' | '(' | ')')
            {
                return Err(UnfitName::Character(c as u32));
            }
        }
        if !text.chars().any(|c| !c.is_whitespace()) {
            return Err(UnfitName::Invisible);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unendorsed {
    #[error("the declared ownership key did not sign the hosting")]
    BadSignature,
    #[error(transparent)]
    Unreadable(#[from] EnvelopeRefused),
    #[error("the application endorsed another registry")]
    OtherRegistry,
}
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnfitName {
    #[error("the application's name has {chars} characters, more than a question shows")]
    TooLong { chars: usize },
    #[error("the application's name holds U+{0:04X}, which a question does not show")]
    Character(u32),
    #[error("the application's name shows nothing")]
    Invisible,
}
