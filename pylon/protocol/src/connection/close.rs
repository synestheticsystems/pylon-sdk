//! Why a server closes a station's connection, which it tells the station by the code it closes
//! the connection with.

/// Why a server closed a station's connection, so that the station can act on it without reading
/// the words the close carries for a person: the application error code the connection is closed
/// with. A station closes its own connections with code 0, which gives no reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum CloseCode {
    /// The station dialled the server again, and its newer connection took this one's place,
    /// since the server keeps one connection for each station's key. The station has nothing to
    /// do: it holds the newer connection already.
    Replaced = 1,
    /// No person's sign-in was accepted on the connection, nor did the server hold a grant for
    /// the station's key, within the time the server gives a connection to do either. A station
    /// that is not signed in dials only to sign a person in, so the person signs in again.
    NotSignedInInTime = 2,
    /// The server failed at its own part, as when its store could not say whether the station's
    /// key holds a grant. Nothing the station sent caused it, and the station dials again.
    InternalFailure = 3,
}

impl CloseCode {
    /// The code a connection is closed with.
    pub const fn code(self) -> u32 {
        self as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A station reads a close by its number, so a number changed is a close it misreads.
    #[test]
    fn every_close_code_has_this_number() {
        let codes = [(CloseCode::Replaced, 1), (CloseCode::NotSignedInInTime, 2), (CloseCode::InternalFailure, 3)];
        for (close, code) in codes {
            assert_eq!(close.code(), code, "{close:?}");
        }
    }
}
