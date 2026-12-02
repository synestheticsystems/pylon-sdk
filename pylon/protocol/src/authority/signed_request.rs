use crate::connection::envelope::{decode, malformed, operation};
use crate::{Asked, AskedPrint, EnvelopeRefused, InEnvelope, MAX_DOCUMENT_LEN};
use ankurah::{property::Ref, EntityId};
use ankurah_commons::{
    envelope::{ContentRef, Envelope, EnvelopeComponent, Identity, Signature},
    property::{Timestamp, Ulid},
    records::Expiry,
    requests::Request,
};
use iroh_base::{PublicKey, SecretKey};
use koinon_commons::{
    authority::ForApplication,
    devices::operations::DoListDevices,
    jobs::{
        operations::{DoPrint, DoWeigh},
        Copies, ForDevice, JobLabel, PrintJob,
    },
    registry::{ForGrant, StationAssignment},
};

/// A top-level signed envelope, retaining its exact received bytes. This is not a component.
#[derive(Debug, Clone)]
pub struct SignedRequest(Envelope);
impl PartialEq for SignedRequest {
    fn eq(&self, rhs: &Self) -> bool {
        self.0.bytes() == rhs.0.bytes()
    }
}
impl Eq for SignedRequest {}
impl SignedRequest {
    pub const MAX_LIFE_MS: i64 = 10 * 60 * 1000;
    pub const CLOCK_SKEW_MS: i64 = 30_000;
    /// Unauthenticated selectors, used only to find the local records whose ownership is checked next.
    pub fn application(&self) -> Result<EntityId, EnvelopeRefused> {
        Ok(self.0.get_and_not_understood::<ForApplication>()?.0.application.id())
    }
    pub fn grant(&self) -> Result<EntityId, EnvelopeRefused> {
        Ok(self.0.get_and_not_understood::<ForGrant>()?.0.grant.id())
    }
    pub fn station(&self) -> Result<EntityId, EnvelopeRefused> {
        Ok(self.0.get_and_not_understood::<StationAssignment>()?.0.station.id())
    }
    pub fn request_id(&self) -> Result<Ulid, EnvelopeRefused> {
        Ok(self.0.get_and_not_understood::<Request>()?.0.request_id)
    }
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }
}
impl InEnvelope for SignedRequest {
    fn envelope_with_id(&self, _: Ulid) -> Result<Vec<u8>, EnvelopeRefused> {
        Ok(self.bytes().to_vec())
    }
    fn read(received: &[u8]) -> Result<Self, EnvelopeRefused> {
        let envelope = decode(received)?;
        let op = operation(&envelope)?;
        if ![DoPrint::id(), DoWeigh::id(), DoListDevices::id()].contains(&op) {
            return Err(EnvelopeRefused::Contradictory);
        }
        Ok(Self(envelope))
    }
}
/// Signs the named principal's request under a locally replicated grant, for exactly one station.
pub fn sign_request(
    asked: &Asked,
    application: EntityId,
    grant: EntityId,
    station: EntityId,
    expires_ms: i64,
    key: &SecretKey,
) -> Result<SignedRequest, EnvelopeRefused> {
    let common = (
        Request { request_id: Ulid::new() },
        ForApplication { application: Ref::new(application) },
        ForGrant { grant: Ref::new(grant) },
        StationAssignment { station: Ref::new(station) },
        Expiry { expires: Timestamp::from_unix_millis(expires_ms) },
    );
    let mut envelope = match asked {
        Asked::Print(print) => {
            if print.document_len > MAX_DOCUMENT_LEN {
                return Err(malformed("document exceeds its limit"));
            }
            Envelope::new((
                common,
                DoPrint {},
                ForDevice { device: Ref::new(print.device) },
                JobLabel { name: print.name.clone(), asked_by: print.asked_by.clone() },
                PrintJob {
                    job_id: print.job.clone(),
                    document_format: print.document_format.clone(),
                    copies: Copies::new(print.copies.get()).map_err(malformed)?,
                    document: ContentRef { sha256: print.document_sha256, length: print.document_len },
                },
            ))
        }
        Asked::Weigh { device } => Envelope::new((common, DoWeigh {}, ForDevice { device: Ref::new(*device) })),
        Asked::ListDevices => Envelope::new((common, DoListDevices {})),
    }
    .map_err(malformed)?;
    let signer = Identity::Ed25519(*key.public().as_bytes());
    let signature = Signature::Ed25519(key.sign(&envelope.signed_bytes(&signer)).to_bytes());
    envelope.add_signature(&signer, &signature).map_err(malformed)?;
    Ok(SignedRequest(envelope))
}

/// The expected key comes from the named principal's validated local KeyOwnership record.
/// The caller must additionally validate the grant chain, permissions, target and Closed state.
pub fn check_signed_request(
    request: &SignedRequest,
    expected_key: &PublicKey,
    station: EntityId,
    now_ms: i64,
) -> Result<Asked, SignedRequestRefused> {
    let envelope = &request.0;
    if !envelope.is_signed_by(&Identity::Ed25519(*expected_key.as_bytes())) {
        return Err(SignedRequestRefused::BadSignature);
    }
    type Common = (Request, ForApplication, ForGrant, StationAssignment, Expiry);
    let op = operation(envelope)?;
    let (common, asked) = if op == DoPrint::id() {
        let (common, _, device, label, print) =
            envelope.get::<(Common, DoPrint, ForDevice, Option<JobLabel>, PrintJob)>().map_err(EnvelopeRefused::from)?;
        if print.document.length > MAX_DOCUMENT_LEN {
            return Err(EnvelopeRefused::Malformed { reason: "document exceeds its limit".into() }.into());
        }
        let name = label.as_ref().map(|l| l.name.clone()).unwrap_or_else(|| print.job_id.clone());
        (
            common,
            Asked::Print(AskedPrint {
                job: print.job_id,
                device: device.device.id(),
                name,
                asked_by: label.and_then(|l| l.asked_by),
                document_format: print.document_format,
                copies: std::num::NonZeroU32::new(print.copies.get()).expect("Copies is positive"),
                document_sha256: print.document.sha256,
                document_len: print.document.length,
            }),
        )
    } else if op == DoWeigh::id() {
        let (common, _, device) = envelope.get::<(Common, DoWeigh, ForDevice)>().map_err(EnvelopeRefused::from)?;
        (common, Asked::Weigh { device: device.device.id() })
    } else if op == DoListDevices::id() {
        let (common, _) = envelope.get::<(Common, DoListDevices)>().map_err(EnvelopeRefused::from)?;
        (common, Asked::ListDevices)
    } else {
        return Err(EnvelopeRefused::Contradictory.into());
    };
    if common.3.station.id() != station {
        return Err(SignedRequestRefused::OtherStation);
    }
    let expires_ms = common.4.expires.unix_millis();
    if (expires_ms as i128) + (SignedRequest::CLOCK_SKEW_MS as i128) < now_ms as i128 {
        return Err(SignedRequestRefused::Expired { expires_ms });
    }
    if expires_ms as i128 > now_ms as i128 + SignedRequest::MAX_LIFE_MS as i128 + SignedRequest::CLOCK_SKEW_MS as i128 {
        return Err(SignedRequestRefused::TooLong { expires_ms });
    }
    Ok(asked)
}
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignedRequestRefused {
    #[error("the named application's key did not sign this request")]
    BadSignature,
    #[error(transparent)]
    Unreadable(#[from] EnvelopeRefused),
    #[error("the request was signed for another station")]
    OtherStation,
    #[error("the request expired at {expires_ms} milliseconds since 1970")]
    Expired { expires_ms: i64 },
    #[error("the request's expiry {expires_ms} exceeds the allowed lifetime")]
    TooLong { expires_ms: i64 },
}
