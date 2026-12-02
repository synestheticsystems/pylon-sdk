//! Frames, which delimit one message on a stream: a 4-byte big-endian length, then that many bytes
//! of the message, JSON under version 1 and an envelope of the Koinon Commons' components under
//! version 2 and on the direct path. Each kind of message has its own limit, which its writer and
//! its reader both apply, so that a message too long for its reader is refused before it is sent.

use serde::{de::DeserializeOwned, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The longest frame of a request a server sends a station under version 1, a
/// [`crate::RequestToStation`], in bytes: 64 MiB, because a print carries its document in its
/// request. The document travels as base64 text, which takes four bytes for every three, and the
/// request's other fields share the frame, so a document of a little under 48 MiB fits. A station
/// reads such a frame only from a server it dialled itself.
pub const MAX_REQUEST_TO_STATION_LEN: usize = 64 * 1024 * 1024;

/// The longest frame of an envelope a station reads as a request, in bytes: 64 KiB, for a
/// [`crate::RequestFromRegistry`] from its registry and a [`crate::DirectRequest`] from a party
/// alike. No such request carries a document in its envelope, only the document's length and its
/// SHA-256, so that a station checks the request's authority on this small frame before it takes
/// in anything larger from a sender it may not yet know.
pub const MAX_ENVELOPE_TO_STATION_LEN: usize = 64 * 1024;

/// The longest document a print carries after its request's envelope, under version 2 and on the
/// direct path, in bytes: 48 MiB, about the longest a print under version 1 carries in its frame.
/// The document follows its request's frame on the same stream as bare bytes, exactly as many as
/// the request declares, and a station refuses a request that declares more before it reads any of
/// them.
pub const MAX_DOCUMENT_LEN: u64 = 48 * 1024 * 1024;

/// The longest frame of a [`crate::RequestToServer`], in bytes: 1 MiB. Serde holds such a
/// request whole, as a tree of values, before it reads its fields, and for a push of events
/// that tree takes about twenty times the frame's length, so this limit is what bounds the
/// memory a server spends on each request a station sends. A station whose events take more
/// pushes them in several requests.
pub const MAX_REQUEST_TO_SERVER_LEN: usize = 1024 * 1024;

/// The longest frame of a [`crate::RequestToRegistry`], in bytes: 1 MiB, which bounds the memory
/// a registry spends on each request a station sends, since it reads an envelope where it lies and
/// builds no tree of its values beside it. A station whose events take more pushes them in several
/// requests.
pub const MAX_REQUEST_TO_REGISTRY_LEN: usize = 1024 * 1024;

/// The longest frame of a [`crate::Reply`], either way and under every version, in bytes: 1 MiB.
/// No answer carries a document; the largest is a registry's catalog.
pub const MAX_REPLY_LEN: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("the stream failed while a frame was in transit")]
    Io(#[from] std::io::Error),
    #[error("a frame of {len} bytes exceeds the {limit}-byte limit")]
    TooLarge { len: usize, limit: usize },
    #[error("the frame is not the JSON message expected here")]
    Json(#[from] serde_json::Error),
}

/// Writes `body`, a message's bytes, as one frame: their length as 4 bytes, big-endian, then the
/// bytes. A body longer than `limit`, the limit of its kind of message, is refused before
/// anything is written.
pub async fn write_frame_bytes<W: AsyncWrite + Unpin>(writer: &mut W, body: &[u8], limit: usize) -> Result<(), FrameError> {
    // No length prefix says more than its four bytes can.
    let limit = limit.min(u32::MAX as usize);
    if body.len() > limit {
        return Err(FrameError::TooLarge { len: body.len(), limit });
    }
    writer.write_all(&(body.len() as u32).to_be_bytes()).await?;
    writer.write_all(body).await?;
    Ok(())
}

/// Reads one frame, and nothing after it, and gives its body as the bytes arrived: what a receiver
/// reads an envelope from, and checks the signatures it carries over. A frame that declares more
/// than `limit` bytes, the limit of the kind of message expected, is refused before its body is
/// read. The body is held as it arrives, so that a declared length alone cannot make the reader
/// set memory aside.
pub async fn read_frame_bytes<R: AsyncRead + Unpin>(reader: &mut R, limit: usize) -> Result<Vec<u8>, FrameError> {
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > limit {
        return Err(FrameError::TooLarge { len, limit });
    }
    let mut body = Vec::new();
    reader.take(len as u64).read_to_end(&mut body).await?;
    if body.len() < len {
        return Err(FrameError::Io(std::io::ErrorKind::UnexpectedEof.into()));
    }
    Ok(body)
}

/// Writes `message` as one frame of JSON, as version 1 writes every message. A message whose JSON
/// is longer than `limit`, the limit of its kind of message, is refused before anything is
/// written.
pub async fn write_frame<W, T>(writer: &mut W, message: &T, limit: usize) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize + ?Sized,
{
    write_frame_bytes(writer, &serde_json::to_vec(message)?, limit).await
}

/// Reads one frame of JSON and the message it holds, and nothing after it, as version 1 reads
/// every message: [`read_frame_bytes`], then the JSON.
pub async fn read_frame<R, T>(reader: &mut R, limit: usize) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    Ok(serde_json::from_slice(&read_frame_bytes(reader, limit).await?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RequestToServer, RequestToStation};
    use koinon_commons::mime_type::MimeType;
    use std::{io::ErrorKind, num::NonZeroU32};

    /// A limit small enough to reach in a test.
    const LIMIT: usize = 16;

    #[tokio::test]
    async fn a_message_crosses_a_frame_unchanged_and_what_follows_the_frame_stays_unread() {
        let request = RequestToServer::Hello {};
        let mut wire = Vec::new();
        write_frame(&mut wire, &request, MAX_REQUEST_TO_SERVER_LEN).await.unwrap();
        wire.extend_from_slice(b"after");

        let mut reader = wire.as_slice();
        let read: RequestToServer = read_frame(&mut reader, MAX_REQUEST_TO_SERVER_LEN).await.unwrap();

        assert_eq!(read, request);
        assert_eq!(reader, b"after");
    }

    // A receiver checks a signature over the bytes a frame carried, so the bytes it reads must be
    // those that were sent, whatever they are, and none of what follows.
    #[tokio::test]
    async fn a_frames_body_arrives_as_the_bytes_that_were_sent_and_what_follows_stays_unread() {
        let body: Vec<u8> = (0..=255).collect();
        let mut wire = Vec::new();
        write_frame_bytes(&mut wire, &body, body.len()).await.unwrap();
        wire.extend_from_slice(b"after");

        let mut reader = wire.as_slice();
        assert_eq!(read_frame_bytes(&mut reader, body.len()).await.unwrap(), body);
        assert_eq!(reader, b"after");
    }

    #[tokio::test]
    async fn the_length_is_four_bytes_big_endian_before_the_json() {
        let mut wire = Vec::new();
        write_frame(&mut wire, "label", LIMIT).await.unwrap();
        assert_eq!(wire, b"\0\0\0\x07\"label\"");
    }

    #[tokio::test]
    async fn a_frame_of_exactly_the_limit_crosses() {
        // The JSON of a string is its characters between two quotation marks.
        let text = "x".repeat(LIMIT - 2);
        let mut wire = Vec::new();
        write_frame(&mut wire, &text, LIMIT).await.unwrap();
        assert_eq!(wire.len(), 4 + LIMIT);

        let read: String = read_frame(&mut wire.as_slice(), LIMIT).await.unwrap();

        assert_eq!(read, text);
    }

    #[tokio::test]
    async fn a_message_over_the_limit_is_refused_with_nothing_written() {
        let mut wire = Vec::new();

        let refused = write_frame(&mut wire, &"x".repeat(LIMIT - 1), LIMIT).await;

        assert!(matches!(refused, Err(FrameError::TooLarge { len, limit: LIMIT }) if len == LIMIT + 1), "{refused:?}");
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn a_declared_length_over_the_limit_is_refused_before_the_body_is_read() {
        let mut wire = ((LIMIT + 1) as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(b"\"body\"");
        let mut reader = wire.as_slice();

        let refused: Result<String, _> = read_frame(&mut reader, LIMIT).await;

        assert!(matches!(refused, Err(FrameError::TooLarge { len, limit: LIMIT }) if len == LIMIT + 1), "{refused:?}");
        assert_eq!(reader, b"\"body\"");
    }

    #[tokio::test]
    async fn a_stream_that_ends_inside_a_frame_fails_as_a_stream() {
        let mut wire = Vec::new();
        write_frame(&mut wire, "label", LIMIT).await.unwrap();
        wire.pop();

        let cut: Result<String, _> = read_frame(&mut wire.as_slice(), LIMIT).await;

        assert!(matches!(&cut, Err(FrameError::Io(error)) if error.kind() == ErrorKind::UnexpectedEof), "{cut:?}");
    }

    #[tokio::test]
    async fn a_frame_that_holds_another_message_is_a_json_error() {
        let mut wire = Vec::new();
        write_frame(&mut wire, "not a request", LIMIT).await.unwrap();

        let read: Result<RequestToServer, _> = read_frame(&mut wire.as_slice(), LIMIT).await;

        assert!(matches!(read, Err(FrameError::Json(_))), "{read:?}");
    }

    /// A print of a document of `len` bytes, with the longest ids a server sends.
    fn print_of(len: usize) -> RequestToStation {
        RequestToStation::Print {
            job: "Vb3P0kq1nXuYk0fJ8m2cQe9Zs4tH6aLwR7dN5yG1xUo".into(),
            device: "lZ0qJm3vXcT8sR2bW6nK9eY4fH1uA7pD5gI0oL3kM8w".into(),
            name: "label 42".into(),
            asked_by: Some("packer-7".into()),
            document_format: MimeType::new("application/pdf").unwrap(),
            copies: NonZeroU32::MIN,
            document: vec![0; len],
        }
    }

    #[tokio::test]
    async fn a_document_of_a_little_under_48_mib_fits_a_request_to_a_station_and_one_of_48_mib_does_not() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &print_of(48 * 1024 * 1024 - 1024), MAX_REQUEST_TO_STATION_LEN).await.unwrap();

        let refused = write_frame(&mut Vec::new(), &print_of(48 * 1024 * 1024), MAX_REQUEST_TO_STATION_LEN).await;

        assert!(matches!(refused, Err(FrameError::TooLarge { limit: MAX_REQUEST_TO_STATION_LEN, .. })), "{refused:?}");
    }
}
