//! How a person pairs another computer with a station directly, with no sign-in, no registry and
//! no Koinon service: the second of the two ways a station comes to trust an application, the
//! first being a registry's sign-in. The computer's own key is then the application, which signs
//! the computer's own requests and nothing else.
//!
//! At the station, its person chooses the devices to share and makes an [`Invitation`], which they
//! pass on as a short text or a link. The computer that has it dials the station by the key in it
//! and claims it on the direct path ([`crate::DirectRequest::ClaimInvitation`]) with the one-time
//! secret in it. The station records the computer's key, which the connection proved, with the
//! devices its person offered, closes the invitation to any other claim, and answers with what the
//! computer may now use ([`crate::Paired`]). On one network this needs no relay and no internet;
//! across networks it needs one relay of either set every Pylon app is built with, which the
//! invitation does not name ([`crate::discovery::KOINON_RELAYS`]).

mod invitation;
mod invitation_secret;

pub use invitation::{Invitation, NotAnInvitation};
pub use invitation_secret::InvitationSecret;
