use std::fmt;

use serde::{Deserialize, Serialize};

use crate::RefusalCode;

/// Why the server did not carry out a request to its HTTP API: the body of every answer
/// whose status is not 200.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: ApiErrorCode,
    /// What a person reads of the error.
    pub message: String,
}

/// What kind of error, so that the web app and a caller can act on it without reading its
/// message: a station's [`RefusalCode`], which the server passes on unchanged under the same
/// name, or one of the API's own. Each code answers with one HTTP status, which
/// [`ApiErrorCode::http_status`] gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    /// The request carries no credential, and the route takes one.
    NoCredential,
    /// The server does not accept the credential: an API key it does not know or has
    /// revoked, or a session token it did not sign or that has expired; or, for a session,
    /// an ID token that fails its checks or that it has accepted before.
    CredentialRefused,
    /// The credential is accepted, and may not do this: a caller's key that asks for what
    /// only a person may, or a person who is not a member where they ask.
    NotAuthorized,
    /// The request names a scope, a key, a device or a job that the credential does not reach,
    /// or a device whose station is no longer signed in to this server.
    NotFound,
    /// The device's station is not connected to the server now, so the server passed it no
    /// work. Nothing was done: the request may be repeated as it was.
    StationNotConnected,
    /// The device's station says it is not signed in to this server, though the server holds
    /// a grant for it: a person signs the station in again.
    NotSignedIn,
    /// The device is known, and cannot take the work now, such as a printer whose print
    /// system refuses work or a scale that is not plugged in.
    DeviceUnavailable,
    /// The request does not read as one the route takes, or breaks one of its rules.
    BadRequest,
    /// The device cannot do what was asked: a print on a scale, a weigh on a printer, or a
    /// document in a format that the printer's `document_formats` do not list.
    Unsupported,
    /// The server, or the station, failed at its own part, such as writing to its store, so
    /// the request may or may not have taken effect. A print repeated under the same job id
    /// prints at most once.
    InternalFailure,
}

impl ApiErrorCode {
    /// The HTTP status of an answer with this code.
    pub fn http_status(self) -> u16 {
        match self {
            ApiErrorCode::BadRequest => 400,
            ApiErrorCode::NoCredential | ApiErrorCode::CredentialRefused => 401,
            ApiErrorCode::NotAuthorized => 403,
            ApiErrorCode::NotFound => 404,
            ApiErrorCode::NotSignedIn => 409,
            ApiErrorCode::Unsupported => 422,
            ApiErrorCode::InternalFailure => 500,
            ApiErrorCode::StationNotConnected | ApiErrorCode::DeviceUnavailable => 503,
        }
    }
}

/// A station's refusal, as the server passes it on to the web app or a caller.
impl From<RefusalCode> for ApiErrorCode {
    fn from(code: RefusalCode) -> Self {
        match code {
            RefusalCode::NotSignedIn => ApiErrorCode::NotSignedIn,
            RefusalCode::CredentialRefused => ApiErrorCode::CredentialRefused,
            RefusalCode::NotAuthorized => ApiErrorCode::NotAuthorized,
            RefusalCode::NotFound => ApiErrorCode::NotFound,
            RefusalCode::DeviceUnavailable => ApiErrorCode::DeviceUnavailable,
            RefusalCode::BadRequest => ApiErrorCode::BadRequest,
            RefusalCode::Unsupported => ApiErrorCode::Unsupported,
            RefusalCode::InternalFailure => ApiErrorCode::InternalFailure,
        }
    }
}

/// Writes the code as its JSON carries it.
impl fmt::Display for ApiErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_api_error_has_this_json_shape() {
        let error = ApiError { code: ApiErrorCode::NotFound, message: "no device has this id".into() };
        let value = json!({ "code": "not_found", "message": "no device has this id" });
        assert_eq!(serde_json::to_value(&error).unwrap(), value);
        assert_eq!(serde_json::from_value::<ApiError>(value).unwrap(), error);
    }

    #[test]
    fn every_code_has_this_json_name_and_this_http_status() {
        let codes = [
            (ApiErrorCode::NoCredential, "no_credential", 401),
            (ApiErrorCode::CredentialRefused, "credential_refused", 401),
            (ApiErrorCode::NotAuthorized, "not_authorized", 403),
            (ApiErrorCode::NotFound, "not_found", 404),
            (ApiErrorCode::StationNotConnected, "station_not_connected", 503),
            (ApiErrorCode::NotSignedIn, "not_signed_in", 409),
            (ApiErrorCode::DeviceUnavailable, "device_unavailable", 503),
            (ApiErrorCode::BadRequest, "bad_request", 400),
            (ApiErrorCode::Unsupported, "unsupported", 422),
            (ApiErrorCode::InternalFailure, "internal_failure", 500),
        ];
        for (code, name, status) in codes {
            assert_eq!(serde_json::to_value(code).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<ApiErrorCode>(json!(name)).unwrap(), code);
            assert_eq!(code.to_string(), name);
            assert_eq!(code.http_status(), status, "{name}");
        }
    }

    // A caller reads a station's refusal by the name the station gave it.
    #[test]
    fn a_stations_refusal_passes_to_a_caller_under_its_own_name() {
        let refusals = [
            RefusalCode::NotSignedIn,
            RefusalCode::CredentialRefused,
            RefusalCode::NotAuthorized,
            RefusalCode::NotFound,
            RefusalCode::DeviceUnavailable,
            RefusalCode::BadRequest,
            RefusalCode::Unsupported,
            RefusalCode::InternalFailure,
        ];
        for refusal in refusals {
            assert_eq!(ApiErrorCode::from(refusal).to_string(), refusal.to_string());
        }
    }
}
