//! What a request asks of a station's devices, with the authority it carries: the same on the
//! registry's held connection and on the direct path, so that the station makes one check of
//! every such request.

use std::num::NonZeroU32;

use crate::authority::SignedRequest;
use ankurah::EntityId;
use koinon_commons::mime_type::MimeType;

/// A signed top-level request. Its named principal and grant are checked against local records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobRequest {
    Signed(SignedRequest),
}

/// The operation read from a verified top-level request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// A print: the Commons' `Print` request. Answered with the job's [`crate::JobReport`].
    Print(AskedPrint),
    /// A reading of the scale whose record is `device`: the Commons' `Weigh` request, with the
    /// scale's `ForDevice`. Answered with a [`crate::Weight`]. It names no job, and the station
    /// keeps nothing of it, so a repeat reads the scale again.
    Weigh { device: EntityId },
    /// A listing of the devices the request's authority reaches, so that a party learns the ids
    /// of the devices it may use with no registry to ask: the Commons' `ListDevices` request.
    /// Answered with a [`crate::DeviceListing`]. It changes nothing, so a repeat lists the devices
    /// the authority reaches then.
    ListDevices,
}

/// A signed print description. The attachment follows the envelope and is checked
/// against its length and SHA-256 only after local grant authorization. Job identity
/// is scoped to the stable requester principal, so grant renewal cannot print it twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedPrint {
    /// The sender's id for the job: its `JobId`.
    pub job: String,
    /// The printer's record: its `ForDevice`.
    pub device: EntityId,
    /// What the sender calls the job, by which a person recognises it in a list: its `JobLabel`.
    pub name: String,
    /// Who asked for the job, in the sender's own terms, passed on and never checked: its
    /// `JobLabel` too.
    pub asked_by: Option<String>,
    /// The document's MIME type, which the printer's `document_formats` must list: its
    /// `PrintJob`'s, as are the copies and the hash.
    pub document_format: MimeType,
    pub copies: NonZeroU32,
    /// The SHA-256 of the document's bytes, which the document must hash to once it arrives.
    pub document_sha256: [u8; 32],
    /// How many bytes the document has, at most [`crate::MAX_DOCUMENT_LEN`]: its
    /// `DocumentFollows`.
    pub document_len: u64,
}
