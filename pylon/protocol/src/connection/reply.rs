//! What a side answers a request with: the answer the request names, or a refusal.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{EnvelopeRefused, InEnvelope};

/// The one frame that answers a request: the answer its variant names, or why the side
/// that was asked did not give it. Under version 1 it is JSON, by these names. Under version 2 and
/// on the direct path it is an envelope: the Commons' `Refusal`, which an asker looks for first, or
/// else the components of the answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply<A> {
    Answer(A),
    Refusal(Refusal),
    #[serde(skip)]
    NotUnderstood {
        components: Vec<ankurah::EntityId>,
    },
}

/// A reply, read from the bytes of its frame: a refusal when it holds the Commons' `Refusal`, and
/// otherwise the answer.
impl<A: InEnvelope> InEnvelope for Reply<A> {
    fn envelope_with_id(&self, id: ankurah_commons::property::Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        use ankurah_commons::{
            property::RefList,
            requests::{NotUnderstood, Refusal as R},
        };
        match self {
            Self::Answer(answer) => answer.envelope_with_id(id),
            Self::Refusal(refusal) => super::envelope::answer(id, R { code: refusal.code.to_string(), message: refusal.message.clone() }),
            Self::NotUnderstood { components } => super::envelope::answer(
                id,
                (
                    R { code: "not_understood".into(), message: "required components are not understood".into() },
                    NotUnderstood { components: RefList(components.clone()) },
                ),
            ),
        }
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        use ankurah_commons::requests::{NotUnderstood, Refusal as R};
        let envelope = super::envelope::decode(received)?;
        if envelope.has::<R>() {
            let (refusal, unknown): (R, Option<NotUnderstood>) = super::envelope::read_answer(received)?;
            if refusal.code == "not_understood" {
                return Ok(Self::NotUnderstood {
                    components: unknown.ok_or_else(|| super::envelope::malformed("not_understood lacks component ids"))?.components.0,
                });
            }
            if unknown.is_some() {
                return Err(EnvelopeRefused::Contradictory);
            }
            let code = serde_json::from_value(serde_json::Value::String(refusal.code)).map_err(super::envelope::malformed)?;
            Ok(Self::Refusal(Refusal { code, message: refusal.message }))
        } else {
            A::read(received).map(Self::Answer)
        }
    }
}
impl<A> Reply<A> {
    pub fn from_envelope_refusal(error: EnvelopeRefused) -> Self {
        match error {
            EnvelopeRefused::NotUnderstood { components } => Self::NotUnderstood { components },
            other => Self::Refusal(Refusal { code: RefusalCode::BadRequest, message: other.to_string() }),
        }
    }
}

/// The answer to a request that asks for nothing back: the side asked has done what it was
/// asked. Under version 2 and on the direct path it is the Commons' `Done`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acknowledged {}

impl InEnvelope for Acknowledged {
    fn envelope_with_id(&self, id: ankurah_commons::property::Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        super::envelope::encode(ankurah_commons::requests::Response { request_id: id })
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        super::envelope::decode(received)?.get::<ankurah_commons::requests::Response>()?;
        Ok(Self {})
    }
}

/// Why a side did not do what it was asked, so that the asker can act on it. A print that
/// was taken and failed is not refused: its [`crate::JobReport`] says how it failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct Refusal {
    pub code: RefusalCode,
    /// What a person reads of the refusal.
    pub message: String,
}

/// What kind of refusal, so that the asker can act on it without reading its message. A
/// server passes a station's refusal on to the caller that sent the request unchanged, as
/// the [`crate::rest::ApiErrorCode`] of the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    /// The asker must be signed in for what it asked, and is not: the server holds no open
    /// grant for the station's key, a registration came on a connection where no sign-in
    /// was accepted, or the station is not signed in to the server that asks it to print or
    /// weigh.
    NotSignedIn,
    /// The ID token of a station's sign-in fails the server's checks of its signature,
    /// issuer, audience, expiry and nonce, as one issued for a sign-in to another server does,
    /// or the server has accepted it once already. The person signs in again.
    CredentialRefused,
    /// The asker is known, and may not ask this.
    NotAuthorized,
    /// The request names a device or a job that the side asked does not hold.
    NotFound,
    /// The device is known, and cannot take the work now, such as a printer whose print
    /// system refuses work or a scale that is not plugged in.
    DeviceUnavailable,
    /// The request does not read as one this side understands, or breaks a rule of the
    /// protocol.
    BadRequest,
    /// The device cannot do what was asked: a print on a scale, a weigh on a printer, or a
    /// document in a format that the printer's `document_formats` do not list.
    Unsupported,
    /// The side asked failed at its own part, such as writing to its store, so the request
    /// may or may not have taken effect. The asker repeats it as it was, under the same id.
    InternalFailure,
}

/// Writes the code as its JSON carries it.
impl fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pushed;
    use serde_json::json;

    #[test]
    fn a_reply_tells_an_answer_from_a_refusal_by_its_key() {
        let answer: Reply<Pushed> = Reply::Answer(Pushed { count: 3 });
        assert_eq!(serde_json::to_value(&answer).unwrap(), json!({ "answer": { "count": 3 } }));

        let refusal: Reply<Pushed> =
            Reply::Refusal(Refusal { code: RefusalCode::NotSignedIn, message: "this station is not signed in here".into() });
        assert_eq!(
            serde_json::to_value(&refusal).unwrap(),
            json!({ "refusal": { "code": "not_signed_in", "message": "this station is not signed in here" } })
        );
    }

    #[test]
    fn an_acknowledgement_is_an_empty_object() {
        assert_eq!(serde_json::to_value(Acknowledged {}).unwrap(), json!({}));
        assert_eq!(serde_json::to_value(Reply::Answer(Acknowledged {})).unwrap(), json!({ "answer": {} }));
    }

    #[test]
    fn every_refusal_code_has_this_json_name_and_prints_as_it() {
        let codes = [
            (RefusalCode::NotSignedIn, "not_signed_in"),
            (RefusalCode::CredentialRefused, "credential_refused"),
            (RefusalCode::NotAuthorized, "not_authorized"),
            (RefusalCode::NotFound, "not_found"),
            (RefusalCode::DeviceUnavailable, "device_unavailable"),
            (RefusalCode::BadRequest, "bad_request"),
            (RefusalCode::Unsupported, "unsupported"),
            (RefusalCode::InternalFailure, "internal_failure"),
        ];
        for (code, name) in codes {
            assert_eq!(serde_json::to_value(code).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<RefusalCode>(json!(name)).unwrap(), code);
            assert_eq!(code.to_string(), name);
        }
    }

    #[test]
    fn a_refusal_reads_as_its_code_and_its_message() {
        let refusal = Refusal { code: RefusalCode::NotFound, message: "no such device".into() };
        assert_eq!(refusal.to_string(), "not_found: no such device");
    }
}
