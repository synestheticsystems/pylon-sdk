use data_encoding::BASE32_NOPAD;
use iroh_base::PublicKey;

use super::InvitationSecret;
use crate::authority::EndpointKey;

/// An invitation to pair a computer with a station directly, which the station's person makes and
/// passes on: the station's key, which the computer dials and its connection proves, so that it
/// knows it reached that station and no other, and the one-time secret it presents to claim the
/// invitation. Nothing else: no relay, since every Pylon app is built knowing the relays a station
/// may be homed on, and no address, since a party finds a station by its key. So an invitation
/// stays short, and says nothing that could go stale before it is used.
///
/// A person passes it on as its text ([`Invitation::text`]), which they paste into Pylon, or as its
/// link in Pylon's own URL scheme ([`Invitation::link`]), which opens Pylon at the invitation; the
/// first version gives it no web address and no QR code. What an invitation holds, and these two
/// forms of it, are the forms this protocol accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub station: EndpointKey,
    pub secret: InvitationSecret,
}

impl Invitation {
    /// What a link to an invitation begins with: the URL scheme macOS opens Pylon for, as it does
    /// for the return from a sign-in, then the path of an invitation.
    pub const LINK_PREFIX: &'static str = "group.koinon.pylon:/pair/";

    /// The number of the form the text writes an invitation in, its first byte, so that a later
    /// form is told apart from this one rather than misread.
    const FORM: u8 = 1;

    /// How many bytes the text writes: the form's number, the station's key, then the secret.
    const BYTES: usize = 1 + 32 + InvitationSecret::LEN;

    /// The invitation's text: the number of its form, 1, then the station's key's 32 bytes, then
    /// the secret's 16, in RFC 4648 base32, in lower case and without padding: 79 letters and
    /// digits from 2 to 7, which survive being copied, pasted and written out by hand.
    pub fn text(&self) -> String {
        let mut bytes = Vec::with_capacity(Self::BYTES);
        bytes.push(Self::FORM);
        bytes.extend_from_slice(self.station.public_key().as_bytes());
        bytes.extend_from_slice(self.secret.as_bytes());
        BASE32_NOPAD.encode(&bytes).to_ascii_lowercase()
    }

    /// The invitation's link: [`Invitation::LINK_PREFIX`], then its text.
    pub fn link(&self) -> String {
        format!("{}{}", Self::LINK_PREFIX, self.text())
    }

    /// Reads an invitation as a person pasted it, or as a link to it opened Pylon: its text, or its
    /// link, with any white space a message put into it taken out, and with its letters in either
    /// case, as a mail program may change them.
    pub fn read(given: &str) -> Result<Invitation, NotAnInvitation> {
        let compact: String = given.chars().filter(|character| !character.is_whitespace()).collect();
        let prefix = Self::LINK_PREFIX.len();
        let text = match compact.get(..prefix) {
            Some(start) if start.eq_ignore_ascii_case(Self::LINK_PREFIX) => &compact[prefix..],
            _ => compact.as_str(),
        };
        let bytes = BASE32_NOPAD.decode(text.to_ascii_uppercase().as_bytes()).map_err(|_| NotAnInvitation::Unreadable)?;
        let bytes: [u8; Self::BYTES] = bytes.try_into().map_err(|_| NotAnInvitation::Unreadable)?;
        if bytes[0] != Self::FORM {
            return Err(NotAnInvitation::OtherForm { form: bytes[0] });
        }
        let key: [u8; 32] = std::array::from_fn(|index| bytes[1 + index]);
        let station = PublicKey::from_bytes(&key).map_err(|_| NotAnInvitation::NotAKey)?;
        let secret = InvitationSecret::from_bytes(std::array::from_fn(|index| bytes[33 + index]));
        Ok(Invitation { station: EndpointKey::new(station), secret })
    }
}

/// Why a text is not an invitation Pylon reads. None of them repeats the text, which may hold
/// most of a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotAnInvitation {
    /// The text is not the base32 of an invitation's bytes, as when part of it was cut off.
    #[error("this is not an invitation to pair with a station: check that you copied all of it")]
    Unreadable,
    /// The text writes an invitation in a form this Pylon does not read, as a later Pylon may.
    #[error("this invitation is of a form this Pylon does not read: update Pylon, then open it again")]
    OtherForm { form: u8 },
    /// The bytes where the station's key belongs are no key.
    #[error("this invitation names no station's key")]
    NotAKey,
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_base::SecretKey;

    fn invitation() -> Invitation {
        Invitation { station: EndpointKey::new(SecretKey::from_bytes(&[5; 32]).public()), secret: InvitationSecret::from_bytes([0xab; 16]) }
    }

    // The text is what a person carries from one computer to the other, so its form is fixed:
    // a change to it is an invitation an earlier Pylon cannot read.
    #[test]
    fn an_invitation_is_79_lower_case_letters_and_digits_of_its_form_key_and_secret() {
        let invitation = invitation();
        let text = invitation.text();

        assert_eq!(text.len(), 79);
        assert!(text.bytes().all(|character| character.is_ascii_lowercase() || (b'2'..=b'7').contains(&character)), "{text}");
        let bytes = BASE32_NOPAD.decode(text.to_ascii_uppercase().as_bytes()).unwrap();
        assert_eq!(bytes[0], 1);
        assert_eq!(&bytes[1..33], invitation.station.public_key().as_bytes());
        assert_eq!(&bytes[33..], invitation.secret.as_bytes());
    }

    #[test]
    fn an_invitation_reads_back_from_its_text_or_its_link_however_a_message_wrapped_it() {
        let invitation = invitation();
        let text = invitation.text();
        let wrapped = format!("  {}\n{} ", &text[..40], text[40..].to_ascii_uppercase());

        for given in [text.clone(), invitation.link(), wrapped, invitation.link().to_ascii_uppercase()] {
            assert_eq!(Invitation::read(&given), Ok(invitation.clone()), "{given}");
        }
        assert!(invitation.link().starts_with("group.koinon.pylon:/pair/"));
    }

    #[test]
    fn a_cut_short_or_later_form_of_invitation_is_refused_and_says_which() {
        let text = invitation().text();
        let mut later = BASE32_NOPAD.decode(text.to_ascii_uppercase().as_bytes()).unwrap();
        later[0] = 2;

        assert_eq!(Invitation::read(&text[..60]), Err(NotAnInvitation::Unreadable));
        assert_eq!(Invitation::read(""), Err(NotAnInvitation::Unreadable));
        assert_eq!(Invitation::read(&BASE32_NOPAD.encode(&later)), Err(NotAnInvitation::OtherForm { form: 2 }));
    }
}
