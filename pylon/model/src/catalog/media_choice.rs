use ankurah::Component;
use ankurah_commons::property::measure::Distance;
use serde::{Deserialize, Serialize};

/// A stock that this server offers to the person who says what a printer is loaded with.
/// A station asks its server for the list, and the person's pick is copied into the `Media`
/// on the printer's entity.
///
/// Who added it is the Ankurah Commons' `Created`, and its withdrawal `Closed`, on the same
/// entity. A stock the server started with was added by no one and carries no `Created`.
#[derive(Component, Debug, Clone, Serialize, Deserialize)]
#[component(mint = "media_choice.evpack")]
#[component(no_ffi)]
pub struct MediaChoice {
    /// What people call the stock, such as "4x6".
    #[active_type(LWW)]
    pub name: String,
    /// Greater than zero, in metres.
    pub width: Distance,
    /// Greater than zero, in metres. None for continuous stock, which has no fixed length.
    #[active_type(LWW)]
    pub height: Option<Distance>,
}
