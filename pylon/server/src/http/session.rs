//! The route by which the web app trades a person's ID token for a session of the server's own.

use std::sync::Arc;

use axum::{extract::State, Json};
use koinon_pylon_protocol::rest::{ApiErrorCode, Session, SessionRequest};

use super::{
    failure::{ApiFailure, Body},
    Api,
};
use crate::sign_in::SignInError;

/// `POST` a sign-in: answered with a session for the person the ID token names.
pub(super) async fn create(State(api): State<Arc<Api>>, Body(request): Body<SessionRequest>) -> Result<Json<Session>, ApiFailure> {
    match api.sign_in.session(&request.id_token, &request.nonce).await {
        Ok(session) => Ok(Json(session)),
        Err(SignInError::Refused(reason)) => {
            Err(ApiFailure::new(ApiErrorCode::CredentialRefused, format!("The sign-in was not accepted: {reason}. Sign in again.")))
        }
        Err(other) => Err(ApiFailure::internal(other)),
    }
}
