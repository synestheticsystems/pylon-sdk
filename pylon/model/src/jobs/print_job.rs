use ankurah::Component;
use koinon_commons::mime_type::MimeType;
use serde::{Deserialize, Serialize};

/// That the job on this entity prints a document. What it prints is set when the job is
/// taken and never changes: a repeat of the request is compared with it, and a request
/// under the same id that asks for something else is refused.
///
/// The document itself is not kept. A server passes a job on only to a station connected to
/// it at that moment, and refuses the job when the station is not, so it never holds a
/// document to send later; the caller repeats the request once the station is back.
#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "print_job.evpack")]
#[component(no_ffi)]
pub struct PrintJob {
    /// The document's MIME type, such as `application/pdf`, or `application/x-zpl2` for a label
    /// in the printer's own language. A job in a format its printer's `document_formats` do
    /// not list is refused.
    #[active_type(LWW)]
    pub document_format: MimeType,
    /// How many copies, at least one.
    pub copies: i64,
    /// The SHA-256 of the document, in lower-case hex. With the device, the document's format
    /// and the copies it tells a repeated request from a different job under the same id.
    #[active_type(LWW)]
    pub document_hash: String,
}
