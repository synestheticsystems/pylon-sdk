//! How the API answers a request it does not carry out, and how it reads a request's JSON body:
//! every failure is an `ApiError`, with the status of its code, so that the web app and callers
//! read one shape whatever went wrong.

use std::fmt::Display;

use axum::{
    extract::{FromRequest, Request},
    http::{header::WWW_AUTHENTICATE, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use koinon_pylon_protocol::rest::{ApiError, ApiErrorCode};
use serde::de::DeserializeOwned;
use tracing::error;

/// A request the API did not carry out, and why.
#[derive(Debug)]
pub(crate) struct ApiFailure(pub ApiError);

impl ApiFailure {
    pub fn new(code: ApiErrorCode, message: impl Into<String>) -> Self {
        ApiFailure(ApiError { code, message: message.into() })
    }

    /// A request the server failed at its own part of, which it logs.
    pub fn internal(error: impl Display) -> Self {
        error!(%error, "the server failed to carry out a request to its API");
        ApiFailure::new(
            ApiErrorCode::InternalFailure,
            "The server failed at its own part, so the request may or may not have taken effect. Repeat it as it was.",
        )
    }
}

impl From<ApiError> for ApiFailure {
    fn from(error: ApiError) -> Self {
        ApiFailure(error)
    }
}

impl IntoResponse for ApiFailure {
    fn into_response(self) -> Response {
        // Every code's status is one HTTP defines.
        let status = StatusCode::from_u16(self.0.code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let asks_for_credential = matches!(self.0.code, ApiErrorCode::NoCredential | ApiErrorCode::CredentialRefused);
        let mut response = (status, Json(self.0)).into_response();
        if asks_for_credential {
            response.headers_mut().insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

/// A request's JSON body, read as `T`. A body that does not read is refused as a bad request,
/// in the API's own shape, rather than in axum's words.
pub(crate) struct Body<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = ApiFailure;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiFailure> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(body)) => Ok(Body(body)),
            Err(rejection) => Err(ApiFailure::new(ApiErrorCode::BadRequest, rejection.body_text())),
        }
    }
}
