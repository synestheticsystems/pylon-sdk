use std::fmt;

use sha2::{Digest, Sha256};

use crate::key_text::lower_hex;

/// The one-time secret of an [`super::Invitation`]: 16 bytes the station draws at random when its
/// person makes the invitation. A computer that presents them proves it was handed the invitation,
/// since no one could guess 128 random bits; the station keeps only their SHA-256
/// ([`InvitationSecret::sha256_text`]), so that its records reveal no secret that would claim an
/// invitation still open. A claim carries its 16 bytes. Its debug form shows none of it, so that no
/// log holds a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct InvitationSecret([u8; InvitationSecret::LEN]);

impl InvitationSecret {
    /// How many bytes a secret has.
    pub const LEN: usize = 16;

    /// The secret of these bytes, which the station draws from the system's source of randomness.
    pub fn from_bytes(bytes: [u8; InvitationSecret::LEN]) -> Self {
        InvitationSecret(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; InvitationSecret::LEN] {
        &self.0
    }

    /// The SHA-256 of the secret's bytes, as 64 lower-case hexadecimal digits: what the station
    /// keeps of an invitation's secret, and finds the invitation by when a computer claims it.
    pub fn sha256_text(&self) -> String {
        lower_hex(&Sha256::digest(self.0))
    }
}

impl fmt::Debug for InvitationSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitationSecret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The station finds an invitation by this text alone, so it must be the secret's SHA-256 and
    // nothing of the secret itself.
    #[test]
    fn what_the_station_keeps_is_the_sha256_of_the_secret() {
        let secret = InvitationSecret::from_bytes(*b"0123456789abcdef");

        assert_eq!(secret.sha256_text(), "9f9f5111f7b27a781f1f1ddde5ebc2dd2b796bfc7365c9c28b548e564176929f");
        assert!(!format!("{secret:?}").contains("30313233"), "the debug form shows none of the secret");
    }
}
