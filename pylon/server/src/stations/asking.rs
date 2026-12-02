//! Asking a station: the server's requests to print and to weigh, each sent on a stream of its
//! own down the connection the station dialled, and answered on it.

use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError};
use koinon_pylon_protocol::{read_frame, write_frame, FrameError, Reply, RequestToStation, MAX_REPLY_LEN, MAX_REQUEST_TO_STATION_LEN};
use serde::de::DeserializeOwned;

/// How long the server waits for a station's answer, from opening the request's stream: longer
/// than a print system takes to take or refuse a job, so that a slow printer is reported by its
/// station, with the job's report, before the server gives up on the answer.
const STATION_WAIT: Duration = Duration::from_secs(45);

/// Why a station's answer did not come.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AskError {
    /// No stream could be opened, so the station was asked nothing.
    #[error("the station's connection is gone: {0}")]
    NotAsked(#[source] ConnectionError),
    /// The request does not fit a frame, so nothing of it was sent.
    #[error("the request is too long to send: {0}")]
    TooLong(#[source] FrameError),
    /// The request went, in whole or in part, and its answer did not come back: the station may
    /// or may not have done what it was asked.
    #[error("the station's answer was lost: {0}")]
    AnswerLost(String),
    #[error("the station did not answer within {} seconds", STATION_WAIT.as_secs())]
    NoAnswerInTime,
}

/// Sends `request` to the station on `connection` and reads its reply.
pub(crate) async fn ask<A: DeserializeOwned>(connection: &Connection, request: &RequestToStation) -> Result<Reply<A>, AskError> {
    let exchange = async {
        let (mut send, mut recv) = connection.open_bi().await.map_err(AskError::NotAsked)?;
        write_frame(&mut send, request, MAX_REQUEST_TO_STATION_LEN).await.map_err(|error| match error {
            FrameError::TooLarge { .. } => AskError::TooLong(error),
            other => AskError::AnswerLost(other.to_string()),
        })?;
        send.finish().map_err(|error| AskError::AnswerLost(error.to_string()))?;
        read_frame(&mut recv, MAX_REPLY_LEN).await.map_err(|error| AskError::AnswerLost(error.to_string()))
    };
    tokio::time::timeout(STATION_WAIT, exchange).await.map_err(|_| AskError::NoAnswerInTime)?
}

/// A signed request or a separate event transfer on the version-two connection. Documents
/// follow the bounded envelope as raw bytes through EOF, after the station can check authority.
pub(crate) async fn ask_v2<A: koinon_pylon_protocol::InEnvelope>(
    connection: &Connection,
    request: &koinon_pylon_protocol::RequestFromRegistry,
    document: Option<&[u8]>,
) -> Result<Reply<A>, AskError> {
    use koinon_pylon_protocol::{
        read_frame_bytes, request_id, response_id, write_frame_bytes, InEnvelope, MAX_DOCUMENT_LEN, MAX_ENVELOPE_TO_STATION_LEN,
    };
    let bytes = request.envelope().map_err(|error| AskError::AnswerLost(error.to_string()))?;
    let correlation = request_id(&bytes).map_err(|error| AskError::AnswerLost(error.to_string()))?;
    if bytes.len() > MAX_ENVELOPE_TO_STATION_LEN {
        return Err(AskError::TooLong(FrameError::TooLarge { len: bytes.len(), limit: MAX_ENVELOPE_TO_STATION_LEN }));
    }
    if let Some(document) = document {
        if document.len() > MAX_DOCUMENT_LEN as usize {
            return Err(AskError::TooLong(FrameError::TooLarge { len: document.len(), limit: MAX_DOCUMENT_LEN as usize }));
        }
    }
    let exchange = async {
        let (mut send, mut recv) = connection.open_bi().await.map_err(AskError::NotAsked)?;
        write_frame_bytes(&mut send, &bytes, MAX_ENVELOPE_TO_STATION_LEN).await.map_err(|error| AskError::AnswerLost(error.to_string()))?;
        if let Some(document) = document {
            send.write_all(document).await.map_err(|error| AskError::AnswerLost(error.to_string()))?;
        }
        send.finish().map_err(|error| AskError::AnswerLost(error.to_string()))?;
        let answer = read_frame_bytes(&mut recv, MAX_REPLY_LEN).await.map_err(|error| AskError::AnswerLost(error.to_string()))?;
        if response_id(&answer).map_err(|error| AskError::AnswerLost(error.to_string()))? != correlation {
            return Err(AskError::AnswerLost("response correlation differs".into()));
        }
        Reply::<A>::read(&answer).map_err(|error| AskError::AnswerLost(error.to_string()))
    };
    tokio::time::timeout(STATION_WAIT, exchange).await.map_err(|_| AskError::NoAnswerInTime)?
}
